;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.review-test
  "tik review offers a ticket only when the reviewer alone completes its
  next stage: every missing reason is the reviewer's signature on a
  recorded fact or a fact the reviewer passes, and the dry run lands the
  stage without losing one. The end-to-end cases run the command against
  a store with a real key."
  (:require [briko.json :as json]
            [briko.process.fake :as pfake]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.dag :as dag]
            [tik.delegation :as d]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.pq-keys :as pq-keys]
            [tik.review :as review]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.time Instant)))

(def ^:private t (Instant/parse "2026-11-19T12:00:00Z"))

(def ^:private change
  {:process/id :change :process/version 1
   :process/roles {:maintainer {:members ["seb"]}}
   :process/facts {[:merge :commit] [:string {:min 7}]
                   [:review :verdict] [:enum :approved :follow-up]
                   [:note] :string}
   :process/stages
   [{:stage/id :merged :guards [[:fact [:merge :commit]]]}
    {:stage/id :reviewed :after [:merged] :stage/sticky? true
     :guards [[:fact [:review :verdict]]
              [:signed-by :maintainer [:review :verdict]]
              [:signed-by :maintainer [:merge :commit]]]}]})

(def ^:private roles {:maintainer {:members ["seb"]}})

(def ^:private tid (java.util.UUID/fromString "018f2f6e-7c1a-7000-8000-000000000001"))

(defn- log
  "A ticket's events: the create, then each [actor op path value] in order."
  [& steps]
  (reduce (fn [evs [i [who op path value]]]
            (let [arg {:ticket tid :actor who :parents #{(:event/id (peek evs))}
                       :at (Instant/parse (format "2026-11-19T10:%02d:00Z" (inc i)))
                       :path path}]
              (conj evs (case op
                          :set (event/assert-fact (assoc arg :value value))
                          :dispute (event/dispute-fact (assoc arg :reason value))))))
          [(event/create-ticket {:ticket tid :actor "claude" :title "x"
                                 :at (Instant/parse "2026-11-19T10:00:00Z")
                                 :process :change})]
          (map-indexed vector steps)))

(def ^:private merged (log ["claude" :set [:merge :commit] "46db877"]))

(def ^:private verdict {[:review :verdict] :approved})

(deftest the_reviewer_re_signs_the_recorded_commit_and_adds_the_verdict
  (let [{:keys [stage steps]} (review/plan change merged t roles "seb" verdict)]
    (is (= :reviewed stage))
    (is (= #{[[:review :verdict] :approved] [[:merge :commit] "46db877"]}
           (set steps)))))

(deftest a_stage_missing_a_value_nobody_passed_is_not_offered
  (is (nil? (review/plan change merged t roles "seb" {}))))

(deftest someone_outside_the_role_is_offered_nothing
  (is (nil? (review/plan change merged t roles "claude" verdict))))

(deftest a_reason_beyond_the_reviewer_keeps_the_ticket_back
  (testing "an unmerged change misses a commit the reviewer cannot supply"
    (is (nil? (review/plan change (log) t roles "seb" verdict))))
  (testing "a disputed commit needs a judgment, not a re-signature"
    (is (nil? (review/plan change
                           (log ["claude" :set [:merge :commit] "46db877"]
                                ["mari" :dispute [:merge :commit] "wrong commit"])
                           t roles "seb" verdict)))))

(deftest a_plan_that_would_lose_a_stage_is_not_offered
  (let [proc (update change :process/stages conj
                     {:stage/id :awaiting :after [:merged]
                      :guards [[:not [:fact [:review :verdict]]]]})]
    (is (nil? (review/plan proc merged t roles "seb" verdict)))))

(deftest a_reviewed_ticket_waits_for_nothing
  (let [done (log ["claude" :set [:merge :commit] "46db877"]
                  ["seb" :set [:merge :commit] "46db877"]
                  ["seb" :set [:review :verdict] :approved])]
    (is (nil? (review/plan change done t roles "seb" verdict)))))

;; ------------------------------------------------- nested alternatives

(def ^:private booking
  "A process shaped like a booking's approval: the signatures a kind needs
  sit inside :or branches chosen by [:entry :kind], one of them nested a
  level deeper, and one signs a vector value."
  {:process/id :booking :process/version 1
   :process/roles {:maintainer {:members ["seb"]}}
   :process/facts {[:entry :kind] [:enum :advance :expense :settlement]
                   [:receipt :sha256] :string
                   [:supporting :sha256] [:vector {:min 1} :string]
                   [:invoice :link] :string
                   [:amount :net] :string
                   [:payment :mode] [:enum :private :payable]
                   [:review :verdict] [:enum :approved :changes-requested]}
   :process/stages
   [{:stage/id :declared :guards [[:fact [:entry :kind]]]}
    {:stage/id :approved :after [:declared]
     :guards [[:fact= [:review :verdict] :approved]
              [:signed-by :maintainer [:review :verdict]]
              [:or [:fact= [:entry :kind] :settlement]
                   [:and [:signed-by :maintainer [:receipt :sha256]]
                         [:signed-by :maintainer [:payment :mode]]
                         [:or [:not [:fact [:supporting :sha256]]]
                              [:signed-by :maintainer [:supporting :sha256]]]
                         [:or [:fact= [:payment :mode] :private]
                              [:and [:fact= [:payment :mode] :payable]
                                    [:signed-by :maintainer [:invoice :link]]]]]]
              [:or [:and [:fact= [:entry :kind] :expense]
                         [:signed-by :maintainer [:amount :net]]]
                   [:and [:fact= [:entry :kind] :advance]
                         [:signed-by :maintainer [:invoice :link]]]
                   [:and [:fact= [:entry :kind] :settlement]
                         [:signed-by :maintainer [:invoice :link]]]]]}]})

(def ^:private supporting ["f72554dc" "0a1b2c3d"])

(defn- declared
  "A booking of `kind` paid privately, as claude declared it."
  [kind]
  (log ["claude" :set [:entry :kind] kind]
       ["claude" :set [:receipt :sha256] "76fe5ea0"]
       ["claude" :set [:supporting :sha256] supporting]
       ["claude" :set [:invoice :link] "inv-apple-1"]
       ["claude" :set [:payment :mode] :private]))

(deftest the_reviewer_re_signs_facts_named_inside_alternatives
  (let [{:keys [stage steps]} (review/plan booking (declared :advance) t roles "seb" verdict)]
    (is (= :approved stage))
    (is (= #{[[:review :verdict] :approved]
             [[:receipt :sha256] "76fe5ea0"]
             [[:payment :mode] :private]
             [[:supporting :sha256] supporting]
             [[:invoice :link] "inv-apple-1"]}
           (set steps)))
    (testing "a fact two alternatives name is signed once"
      (is (= 1 (count (filter #(= [:invoice :link] (first %)) steps)))))))

(deftest an_alternative_that_needs_a_fact_nobody_recorded_is_not_offered
  (testing "an expense needs a net amount that is not on record"
    (is (nil? (review/plan booking (declared :expense) t roles "seb" verdict))))
  (testing "the same booking is offered once the reviewer passes the amount"
    (let [{:keys [steps]} (review/plan booking (declared :expense) t roles "seb"
                                       (assoc verdict [:amount :net] "1713.45"))]
      (is (some #{[[:amount :net] "1713.45"]} steps)))))

;; ------------------------------------------------------------ end to end

(defn- store-with-key!
  "A store holding the change process, with seb's key registered in
  actors. Returns [root key-file]."
  []
  (let [root (h/temp-dir! "tik-review")
        key (io/file root "seb_key")]
    (.mkdirs (io/file root "tickets"))
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "change.edn")
          (pr-str (assoc change :lint {:runbooks :off}
                         :process/purpose "one change, merged and reviewed")))
    (spit (io/file root "actors")
          (str "seb namespaces=\"tik-*\" " (h/keygen! key {:comment "seb"}) "\n"))
    (h/signs-no-definitions! root)
    [root key]))

(defn- run
  "Run tik with `args` against the store at `root` as `who`, without colour or a signing key."
  [root who & args]
  (apply h/run-tik! {:root root :dir root :actor who :env {"NO_COLOR" "1" "TIK_KEY" ""}} args))

(deftest review_lists_signs_and_then_finds_nothing
  (let [[root key] (store-with-key!)
        id (str/trim (first (str/split-lines (:out (run root "claude" "new" "change" "--title" "a change")))))
        _ (h/tik! {:root root :dir root :actor "claude"} "set" id "merge.commit=46db877")
        listed (:out (run root "seb" "review" "review.verdict=approved" "--list"))]
    (testing "the list names the definition and the ticket with every value it signs"
      (is (str/includes? listed "definition change"))
      (is (str/includes? listed (subs id 0 8)))
      (is (str/includes? listed "merge.commit = \"46db877\""))
      (is (str/includes? listed "review.verdict = :approved")))
    (testing "a filter for another ticket leaves this one out"
      (is (not (str/includes? (:out (run root "seb" "review" "review.verdict=approved"
                                         "ffffffff" "--list"))
                              (subs id 0 8)))))
    (testing "--list signs nothing"
      (is (str/includes? (:out (run root "seb" "status" id)) "stage:   merged")))
    (let [r (run root "seb" "review" "review.verdict=approved" "--yes" "--key" key)]
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:out r) "published change"))
      (is (str/includes? (:out r) (str "approved change " (subs id 0 8) " → reviewed"))))
    (testing "the stage derives from seb's signatures, and the store verifies"
      (let [status (:out (run root "seb" "status" id))]
        (is (str/includes? status "stage:   reviewed"))
        (is (str/includes? status "[:merge :commit] = \"46db877\" (by seb)")))
      (is (zero? (:exit (run root "seb" "verify")))))
    (is (str/includes? (:out (run root "seb" "review" "review.verdict=approved" "--list"))
                       "nothing waits for seb"))))

(deftest yes_before_an_id_keeps_the_id_as_the_filter
  (let [[root key] (store-with-key!)
        _ (run root "seb" "review" "--yes" "--key" key)
        mint (fn [title]
               (let [id (str/trim (first (str/split-lines (:out (run root "claude" "new" "change" "--title" title)))))]
                 (h/tik! {:root root :dir root :actor "claude"} "set" id "merge.commit=46db877")
                 id))
        a (mint "first change")
        b (mint "second change")
        r (run root "seb" "review" "review.verdict=approved" "--yes" (subs a 0 8) "--key" key)]
    (is (zero? (:exit r)) (:err r))
    (is (str/includes? (:out r) (str "approved change " (subs a 0 8) " → reviewed")))
    (is (not (str/includes? (:out r) (subs b 0 8))))
    (is (str/includes? (:out (run root "seb" "status" a)) "stage:   reviewed"))
    (is (str/includes? (:out (run root "seb" "status" b)) "stage:   merged")
        "the ticket the filter left out stays unsigned")))

(deftest a_pin_signs_its_item_only_while_it_is_unchanged
  (let [[root key] (store-with-key!)
        mint (fn [title]
               (let [id (str/trim (first (str/split-lines (:out (run root "claude" "new" "change" "--title" title)))))]
                 (h/tik! {:root root :dir root :actor "claude"} "set" id "merge.commit=46db877")
                 id))
        a (mint "first change")
        b (mint "second change")
        pin-of (fn [id] (str id "@" (review/heads-pin (dag/heads (store/events (fstore/file-store root) id)))))
        def-pin (fn [] (let [listed (json/parse-string (:out (run root "seb" "review" "--list" "--format" "json")))]
                         (review/pin {:process "change"
                                      :hash (get-in listed ["definitions" 0 "hash"])})))
        pinned-a (pin-of a)
        defp (def-pin)]
    (testing "a definition pin lists the definition and none of its tickets"
      (let [out (:out (run root "seb" "review" "review.verdict=approved" "--list" defp))]
        (is (str/includes? out "definition change"))
        (is (not (str/includes? out (subs a 0 8))))
        (is (not (str/includes? out (subs b 0 8))))))
    (h/tik! {:root root :dir root :actor "claude"} "set" a "merge.commit=46db878")
    (testing "a ticket that moved after its pin was taken is not signed"
      (let [r (run root "seb" "review" "review.verdict=approved" "--yes" "--key" key defp pinned-a (pin-of b))]
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) (str "approved change " (subs b 0 8) " → reviewed")))
        (is (not (str/includes? (:out r) (subs a 0 8))))
        (is (str/includes? (:out (run root "seb" "status" a)) "stage:   merged"))))))

(deftest review_without_the_verdict_offers_only_the_definition
  (let [[root _] (store-with-key!)
        id (str/trim (first (str/split-lines (:out (run root "claude" "new" "change" "--title" "a change")))))
        _ (h/tik! {:root root :dir root :actor "claude"} "set" id "merge.commit=46db877")
        out (:out (run root "seb" "review" "--list"))]
    (is (str/includes? out "definition change"))
    (is (not (str/includes? out (subs id 0 8))))))

(deftest publishing_a_definition_needs_a_key
  (let [[root _] (store-with-key!)
        r (run root "seb" "review" "--yes")]
    (is (= 1 (:exit r)))
    (is (str/includes? (:err r) "needs a key"))))

;; ------------------------------------------------------------ batch (ADR 0037)

(deftest a_ticket_whose_heads_moved_since_the_list_is_named
  (let [a (random-uuid) b (random-uuid)
        shown [{:id a :heads #{"sha256-1"}} {:id b :heads #{"sha256-2"}}]]
    (is (= [] (review/moved shown {a #{"sha256-1"} b #{"sha256-2"}})))
    (is (= [b] (review/moved shown {a #{"sha256-1"} b #{"sha256-3"}})))
    (testing "a new sibling head is a move too"
      (is (= [a] (review/moved shown {a #{"sha256-1" "sha256-9"} b #{"sha256-2"}}))))))

(defn- with-registry!
  "Copy the identity-registry process into `root` and mint its ticket."
  [root key]
  (io/copy (io/file (System/getProperty "user.dir") "processes" "identity-registry.edn")
           (io/file root "processes" "identity-registry.edn"))
  (str/trim (:out (h/tik! {:root root :dir root :actor "seb" :env {"TIK_KEY" (str key)}}
                          "new" "identity-registry" "--title" "registry"))))

(defn- two-merged-changes!
  "Mint two change tickets as claude, each with a merge commit; returns their ids."
  [root]
  (vec (for [title ["one" "two"]]
         (let [id (str/trim (first (str/split-lines
                                    (:out (run root "claude" "new" "change" "--title" title)))))]
           (h/tik! {:root root :dir root :actor "claude"} "set" id "merge.commit=46db877")
           id))))

(deftest batch_review_signs_one_delegation_and_the_verdicts_with_a_throwaway_key
  (let [[root key] (store-with-key!)
        registry (with-registry! root key)
        ids (two-merged-changes! root)
        _ (run root "seb" "review" "--yes" "--key" key "change")
        r (run root "seb" "review" "review.verdict=approved" "--yes" "--batch"
               "--registry" registry "--key" key)]
    (is (zero? (:exit r)) (:err r))
    (is (re-find #"delegated 2 ticket\(s\) to a throwaway key" (:out r)) (:out r))
    (doseq [id ids]
      (testing (str "ticket " id " derives reviewed from seb's delegated signatures")
        (is (str/includes? (:out (run root "seb" "status" id)) "stage:   reviewed"))))
    (testing "the registry holds the one delegation seb signed"
      (is (= 1 (count (d/delegations
                       (vec (store/events (fstore/file-store (str root))
                                          (java.util.UUID/fromString registry)))))))
      (is (str/includes? (:out (run root "seb" "verify")) "verify: PASS")))
    (let [out (:out (run root "seb" "verify" (first ids)))]
      (is (re-find #"signed by seb \(delegated by sha256-" out) out))
    (testing "the throwaway key is gone"
      (is (empty? (filter #(str/starts-with? (.getName ^java.io.File %) "briko-ssh-sign")
                          (file-seq (h/temp-root!))))))))

(deftest a_throwaway_key_that_cannot_be_made_signs_nothing
  (let [[root key] (store-with-key!)
        registry (with-registry! root key)
        _ (two-merged-changes! root)
        _ (run root "seb" "review" "--yes" "--key" key "change")
        runner (pfake/runner [[#(and (= "ssh-keygen" (first %)) (some #{"-t"} %))
                               {:exit 1 :err "PRNG is not seeded"}]])
        before (count (store/events (fstore/file-store (str root)) (java.util.UUID/fromString registry)))
        r (h/with-cli-root root
            #(cli/run-argv ["review" "review.verdict=approved" "--yes" "--batch" "--actor" "seb"
                            "--registry" registry "--key" (str key)]
                           {:runner runner}))]
    (is (= 1 (:exit r)))
    (is (re-find #"could not make the throwaway key: .*PRNG is not seeded" (:err r)) (:err r))
    (is (= [["-C" "tik-batch"]] (keep #(seq (take 2 (drop-while (fn [a] (not= "-C" a)) (:argv %))))
                                      (pfake/calls runner)))
        "the throwaway key is named for the batch")
    (is (= before (count (store/events (fstore/file-store (str root)) (java.util.UUID/fromString registry))))
        "no delegation was written")))

(deftest batch_review_meets_a_post_quantum_signature_policy
  ;; under signatures.edn every verdict also carries an ML-DSA-65
  ;; signature by the reviewer's own key, so the post-quantum half needs
  ;; no delegation and a forged throwaway Ed25519 key alone cannot pass
  (let [[root seb-key] (store-with-key!)
        claude-key (io/file root "claude_key")
        _ (spit (io/file root "actors")
                (str "claude namespaces=\"tik-*\" " (h/keygen! claude-key {:comment "claude"}) "\n")
                :append true)
        pq (into {} (for [who ["seb" "claude"]
                          :let [k (pq-keys/jdk-key) f (io/file root (str who ".pq.pem"))]]
                      (do (spit f (:pem k)) [who {:file (str f) :b64 (:public-key-b64 k)}])))
        _ (spit (io/file root "pq-signers")
                (str/join (for [[who {:keys [b64]}] pq] (str who " namespaces=\"tik-*\" ml-dsa-65 " b64 "\n"))))
        _ (spit (io/file root "signatures.edn")
                "{:require #{:ssh-ed25519 :ml-dsa-65} :from #inst \"2000-01-01T00:00:00Z\"}")
        env (fn [who key & {:keys [pq?] :or {pq? true}}]
              (cond-> {"NO_COLOR" "1" "TIK_KEY" (str key)} pq? (assoc "TIK_PQ_KEY" (get-in pq [who :file]))))
        as (fn [who key & args] (apply h/run-tik! {:root root :dir root :actor who :env (env who key)} args))
        _ (io/copy (io/file (System/getProperty "user.dir") "processes" "identity-registry.edn")
                   (io/file root "processes" "identity-registry.edn"))
        registry (str/trim (:out (as "seb" seb-key "new" "identity-registry" "--title" "registry")))
        ids (vec (for [title ["one" "two"]]
                   (let [id (str/trim (first (str/split-lines (:out (as "claude" claude-key "new" "change" "--title" title)))))]
                     (as "claude" claude-key "set" id "merge.commit=46db877")
                     id)))
        _ (as "seb" seb-key "review" "--yes" "--key" (str seb-key) "change")]
    (testing "without the reviewer's ML-DSA key the batch writes nothing and leaves no key behind"
      (let [batch-dirs #(set (filter (fn [^java.io.File f] (str/starts-with? (.getName f) "briko-ssh-sign"))
                                     (.listFiles (h/temp-root!))))
            before (batch-dirs)
            r (h/run-tik! {:root root :dir root :actor "seb" :env (env "seb" seb-key :pq? false)}
                          "review" "review.verdict=approved" "--yes" "--batch"
                          "--registry" registry "--key" (str seb-key))]
        (is (not (zero? (:exit r))))
        (is (str/includes? (:err r) "signatures.edn") (:err r))
        (is (= before (batch-dirs)) "the refused batch removed its throwaway key")
        (doseq [id ids]
          (is (not (str/includes? (:out (as "seb" seb-key "status" id)) "stage:   reviewed"))))))
    (let [r (as "seb" seb-key "review" "review.verdict=approved" "--yes" "--batch"
                "--registry" registry "--key" (str seb-key))]
      (is (zero? (:exit r)) (:err r)))
    (doseq [id ids
            :let [out (:out (as "seb" seb-key "verify" id))]]
      (is (str/includes? (:out (as "seb" seb-key "status" id)) "stage:   reviewed"))
      (is (str/includes? out "verify: PASS") out)
      (is (re-find #"signed by seb \(delegated by sha256-" out) out)
      (is (str/includes? out "every event meets signatures.edn") out))))

(deftest batch_review_needs_a_registry
  (let [[root key] (store-with-key!)
        _ (two-merged-changes! root)
        _ (run root "seb" "review" "--yes" "--key" key "change")
        r (run root "seb" "review" "review.verdict=approved" "--yes" "--batch" "--key" key)]
    (is (= 1 (:exit r)))
    (is (str/includes? (:err r) "identity-registry"))))
