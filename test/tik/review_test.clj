;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.review-test
  "tik review offers a ticket only when the reviewer alone completes its
  next stage: every missing reason is the reviewer's signature on a
  recorded fact or a fact the reviewer passes, and the dry run lands the
  stage without losing one. The end-to-end cases run the command against
  a store with a real key."
  (:require [briko.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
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
  "A store holding the change process, with seb's composite key granted
  tik-event and tik-process and seb's OpenSSH key registered in actors,
  and claude's composite key (the run's test key, which `run` signs
  with). Returns [root key-file publishing-key-file]: seb writes and
  publishes definitions with the same composite key."
  []
  (let [root (h/temp-dir! "tik-review")
        ssh (io/file root "seb_ssh")]
    (.mkdirs (io/file root "tickets"))
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "change.edn")
          (pr-str (assoc change :lint {:runbooks :off}
                         :process/purpose "one change, merged and reviewed")))
    (spit (io/file root "actors")
          (str "seb namespaces=\"tik-*\" " (h/keygen! ssh {:comment "seb"}) "\n"
               (h/composite-actors-line "seb" "seb" ["tik-event" "tik-process"]) "\n"
               (h/composite-actors-line "claude") "\n"))
    (h/signs-no-definitions! root)
    (let [k (:file (h/composite-key! "seb"))] [root k k])))

(defn- run
  "Run tik with `args` against the store at `root` as `who`, without
  colour, signing with the run's composite test key unless --key names
  another."
  [root who & args]
  (apply h/run-tik! {:root root :dir root :actor who :env {"NO_COLOR" "1"}} args))

(deftest review_lists_signs_and_then_finds_nothing
  (let [[root key publisher] (store-with-key!)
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
    (let [p (run root "seb" "review" "--yes" "--key" publisher)
          r (run root "seb" "review" "review.verdict=approved" "--yes" "--key" key)]
      (is (zero? (:exit p)) (:err p))
      (is (str/includes? (:out p) "published change"))
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:out r) (str "approved change " (subs id 0 8) " → reviewed"))))
    (testing "the stage derives from seb's signatures, and the store verifies"
      (let [status (:out (run root "seb" "status" id))]
        (is (str/includes? status "stage:   reviewed"))
        (is (str/includes? status "[:merge :commit] = \"46db877\" (by seb)")))
      (is (zero? (:exit (run root "seb" "verify")))))
    (is (str/includes? (:out (run root "seb" "review" "review.verdict=approved" "--list"))
                       "nothing waits for seb"))))

(deftest yes_before_an_id_keeps_the_id_as_the_filter
  (let [[root key publisher] (store-with-key!)
        _ (run root "seb" "review" "--yes" "--key" publisher)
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
  (let [[root key publisher] (store-with-key!)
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
      (let [p (run root "seb" "review" "--yes" "--key" publisher defp)
            r (run root "seb" "review" "review.verdict=approved" "--yes" "--key" key pinned-a (pin-of b))]
        (is (str/includes? (:out p) "published change") (:err p))
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) (str "approved change " (subs b 0 8) " → reviewed")))
        (is (not (str/includes? (:out r) (subs a 0 8))))
        (is (str/includes? (:out (run root "seb" "status" a)) "stage:   merged"))))))

(deftest review_without_the_verdict_offers_only_the_definition
  (let [[root _] (store-with-key!)
        id (str/trim (first (str/split-lines (:out (run root "claude" "new" "change" "--title" "a change")))))
        _ (h/tik! {:root root :dir root :actor "claude"} "set" id "merge.commit=46db877")
        out (:out (run root "seb" "review" "--list"))
        [signable stuck] (str/split out #"waits on you, cannot be batched" 2)]
    (is (str/includes? signable "definition change"))
    (is (not (str/includes? signable (subs id 0 8))))
    (is (str/includes? (str stuck) (subs id 0 8)) "it is named as waiting on the verdict")))

(deftest publishing_a_definition_needs_a_key
  (let [[root _] (store-with-key!)
        r (h/run-tik! {:root root :dir root :actor "seb" :env {"NO_COLOR" "1" "TIK_KEY" ""}} "review" "--yes")]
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
  (let [[root key publisher] (store-with-key!)
        registry (with-registry! root key)
        ids (two-merged-changes! root)
        _ (run root "seb" "review" "--yes" "--key" publisher)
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
    (testing "the delegation names a composite throwaway key"
      (let [[d] (d/delegations (vec (store/events (fstore/file-store (str root))
                                                  (java.util.UUID/fromString registry))))]
        (is (str/starts-with? (:public-key d) "mldsa87-p384 ") (:public-key d))
        (is (empty? (:problems d)))))
    (testing "every verdict carries one composite signature and no SSHSIG one"
      (doseq [id ids
              :let [names (map #(.getName ^java.io.File %) (.listFiles (h/events-dir root id)))]]
        (is (some #(str/includes? % ".csig.") names))
        (is (not-any? #(str/includes? % ".sig.") names))))
    (testing "the throwaway key is gone"
      (is (empty? (filter #(str/starts-with? (.getName ^java.io.File %) "tik-batch-key")
                          (file-seq (h/temp-root!))))))))

(deftest a_throwaway_key_that_cannot_be_made_signs_nothing
  (let [[root key publisher] (store-with-key!)
        registry (with-registry! root key)
        ids (two-merged-changes! root)
        _ (run root "seb" "review" "--yes" "--key" publisher)
        before (count (store/events (fstore/file-store (str root)) (java.util.UUID/fromString registry)))
        ;; a temp directory that does not exist, so no key directory can be made in it
        r (h/run-tik! {:root root :dir root :actor "seb" :env {"NO_COLOR" "1"}
                       :tmpdir (io/file (h/temp-dir! "no-tmp") "missing")}
                      "review" "review.verdict=approved" "--yes" "--batch"
                      "--registry" registry "--key" key)]
    (is (= 1 (:exit r)))
    ;; Under babashka the openssl backend verifies the composite
    ;; publication of the definition through the same missing temporary
    ;; directory, so the run stops there, before the key is made.
    (is (re-find #"could not make the throwaway key|no temporary directory can be created" (:err r))
        (:err r))
    (is (= before (count (store/events (fstore/file-store (str root)) (java.util.UUID/fromString registry))))
        "no delegation was written")
    (doseq [id ids]
      (is (str/includes? (:out (run root "seb" "status" id)) "stage:   merged")
          "and no verdict"))))

(deftest batch_review_under_a_post_quantum_signature_policy
  ;; under signatures.edn (ADR 0036) every verdict also carries an
  ;; ML-DSA-65 signature by the reviewer's own key. The policy also asks
  ;; for an ssh-ed25519 signature, which a composite throwaway key cannot
  ;; make, so until ADR 0055 ticket 11 removes signatures.edn a store
  ;; with one fails verification on every batch verdict
  (let [[root seb-key seb-publisher] (store-with-key!)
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
                   (let [id (str/trim (first (str/split-lines (:out (as "claude" (h/test-key) "new" "change" "--title" title)))))]
                     (as "claude" (h/test-key) "set" id "merge.commit=46db877")
                     id)))
        _ (as "seb" seb-key "review" "--yes" "--key" seb-publisher)]
    (testing "without the reviewer's ML-DSA key the batch writes nothing and leaves no key behind"
      (let [batch-dirs #(set (filter (fn [^java.io.File f] (str/starts-with? (.getName f) "tik-batch-key"))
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
      (is (re-find #"signed by seb \(delegated by sha256-" out) out)
      (is (re-find #"post-quantum signed by seb" out) out)
      (is (str/includes? out "verify: FAIL") out)
      (is (str/includes? out "ssh-ed25519") out))))

(deftest batch_review_needs_a_registry
  (let [[root key publisher] (store-with-key!)
        _ (two-merged-changes! root)
        _ (run root "seb" "review" "--yes" "--key" publisher)
        r (run root "seb" "review" "review.verdict=approved" "--yes" "--batch" "--key" key)]
    (is (= 1 (:exit r)))
    (is (str/includes? (:err r) "identity-registry"))))

;; ------------------------------------------------- more than one plan

(def ^:private feature
  "A process shaped like the store's feature: a recorded plan the
  maintainer approves, and a proposed abandon the maintainer confirms,
  with approval listed before the abandon."
  {:process/id :feature :process/version 1
   :process/roles {:maintainer {:members ["seb"]}}
   :process/facts {[:plan :initial] [:string {:min 3}]
                   [:abandoned :reason] [:string {:min 3}]
                   [:abandoned :by] [:enum :maintainer :author]
                   [:merge :commit] [:string {:min 7}]}
   :process/stages
   [{:stage/id :planned :guards [[:fact [:plan :initial]]]}
    {:stage/id :approved :after [:planned] :stage/sticky? true
     :guards [[:signed-by :maintainer [:plan :initial]]]}
    {:stage/id :merged :after [:approved] :stage/sticky? true
     :guards [[:fact [:merge :commit]]]}
    {:stage/id :abandon-proposed :guards [[:fact [:abandoned :reason]]]}
    {:stage/id :abandoned :after [:abandon-proposed] :stage/sticky? true
     :guards [[:or [:fact= [:abandoned :by] :maintainer]
               [:signed-by :maintainer [:abandoned :reason]]]]}]})

(defn- feature-log
  "A feature ticket's events: the create, then each [actor path value]."
  [& steps]
  (reduce (fn [evs [i [who path value]]]
            (conj evs (event/assert-fact
                       {:ticket tid :actor who :parents #{(:event/id (peek evs))}
                        :at (Instant/parse (format "2026-11-19T10:%02d:00Z" (inc i)))
                        :path path :value value})))
          [(event/create-ticket {:ticket tid :actor "claude" :title "x"
                                 :at (Instant/parse "2026-11-19T10:00:00Z")
                                 :process :feature})]
          (map-indexed vector steps)))

(def ^:private beside-abandon
  (feature-log ["claude" [:plan :initial] "sha256-plan"]
               ["claude" [:abandoned :reason] "no longer needed"]))

(deftest an_approval_beside_a_proposed_abandon_is_a_choice
  (let [ps (review/plans feature beside-abandon t roles "seb" {})
        groups (review/distinct-plans ps)]
    (is (= #{:approved :abandoned} (set (map :stage ps))))
    (is (= [:abandoned :approved] (map :stage groups)) "the settling plan comes first")
    (is (= [true false] (map :settles? groups)))
    (is (= [[[:abandoned :reason] "no longer needed"]] (:steps (first groups))))
    (is (nil? (review/plan feature beside-abandon t roles "seb" {}))
        "plan never picks one of two distinct plans")))

(deftest twin_stages_one_signature_completes_are_one_plan
  (let [proc (update feature :process/stages conj
                     {:stage/id :approved-twin :after [:planned]
                      :guards [[:signed-by :maintainer [:plan :initial]]]})
        p (review/plan proc (feature-log ["claude" [:plan :initial] "sha256-plan"])
                       t roles "seb" {})]
    (is (= :approved (:stage p)))
    (is (= [[[:plan :initial] "sha256-plan"]] (:steps p)))
    (is (every? (:reaches p) [:approved :approved-twin]))))

(deftest an_alternative_that_loses_a_stage_falls_back_to_the_next
  (let [proc {:process/id :pick :process/version 1
              :process/roles {:maintainer {:members ["seb"]}}
              :process/facts {[:a] :string [:b] :string}
              :process/stages
              [{:stage/id :open :guards [[:fact [:a]] [:fact [:b]]]}
               {:stage/id :quiet :after [:open]
                :guards [[:not [:signed-by :maintainer [:a]]]]}
               {:stage/id :done :after [:open]
                :guards [[:or [:signed-by :maintainer [:a]]
                          [:signed-by :maintainer [:b]]]]}]}
        evs (reduce (fn [evs [i [path value]]]
                      (conj evs (event/assert-fact
                                 {:ticket tid :actor "claude" :parents #{(:event/id (peek evs))}
                                  :at (Instant/parse (format "2026-11-19T10:%02d:00Z" (inc i)))
                                  :path path :value value})))
                    [(event/create-ticket {:ticket tid :actor "claude" :title "x"
                                           :at (Instant/parse "2026-11-19T10:00:00Z")
                                           :process :pick})]
                    (map-indexed vector [[[:a] "x"] [[:b] "y"]]))]
    (is (= {:stage :done :steps [[[:b] "y"]]}
           (select-keys (review/plan proc evs t roles "seb" {}) [:stage :steps])))))

(deftest a_choice_pin_round_trips_and_stays_pinned_to_its_heads
  (let [item {:id "018f2f6e-7c1a-7000-8000-000000000001" :heads #{"sha256-2" "sha256-1"}}
        p (review/pin (assoc item :choice :abandoned))]
    (is (= "018f2f6e-7c1a-7000-8000-000000000001@sha256-1+sha256-2@abandoned" p))
    (is (= #{:abandoned} ((review/chosen-fn [p]) item)))
    (is ((review/wanted-fn [p]) item))
    (testing "stale heads match nothing"
      (let [moved (assoc item :heads #{"sha256-3"})]
        (is (= #{} ((review/chosen-fn [p]) moved)))
        (is (not ((review/wanted-fn [p]) moved)))))
    (testing "a two-part pin matches as before and chooses nothing"
      (is ((review/wanted-fn [(review/pin item)]) item))
      (is (= #{} ((review/chosen-fn [(review/pin item)]) item))))))

;; ------------------------------------------------- choices end to end

(defn- store-with-feature!
  "store-with-key! with the feature process beside the change process."
  []
  (let [[root k p] (store-with-key!)]
    (spit (io/file root "processes" "feature.edn")
          (pr-str (assoc feature :lint {:runbooks :off}
                         :process/purpose "one feature, approved or abandoned")))
    [root k p]))

(defn- mint!
  "Mint a ticket of `process` as claude and record `facts` (k=v strings)."
  [root process & facts]
  (let [id (str/trim (first (str/split-lines (:out (run root "claude" "new" process "--title" (str "a " process))))))]
    (doseq [f facts] (h/tik! {:root root :dir root :actor "claude"} "set" id f))
    id))

(deftest a_bare_yes_never_signs_an_approval_beside_a_proposed_abandon
  (let [[root key publisher] (store-with-feature!)
        _ (run root "seb" "review" "--yes" "--key" publisher)
        id (mint! root "feature" "plan.initial=sha256-plan" "abandoned.reason=no longer needed")
        r (run root "seb" "review" "--yes" "--key" key)
        listed (json/parse-string (:out (run root "seb" "review" "--list" "--format" "json")))
        options (get-in listed ["choices" 0 "options"])
        pin-of (fn [stage] (some #(when (= stage (get % "stage")) (get % "pin")) options))]
    (testing "the ambiguous ticket is listed with both choice pins and signed nothing"
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:out r) "needs a choice"))
      (is (str/includes? (:out r) (str id "@")))
      (is (str/includes? (:out r) "@abandoned"))
      (is (str/includes? (:out r) "@approved"))
      (is (str/includes? (:out (run root "seb" "status" id)) "stage:   abandon-proposed")))
    (is (= [] (get listed "tickets")))
    (is (= 2 (count options)))
    (let [r (run root "seb" "review" (pin-of "abandoned") "--yes" "--key" key)
          status (:out (run root "seb" "status" id))]
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:out r) (str "approved feature " (subs id 0 8) " → abandoned")))
      (is (str/includes? status "abandoned"))
      (is (not (re-find #"reached:[^\n]*\bapproved\b" status)) status))))

(deftest a_choice_naming_no_plan_signs_nothing
  (let [[root key publisher] (store-with-feature!)
        _ (run root "seb" "review" "--yes" "--key" publisher)
        id (mint! root "feature" "plan.initial=sha256-plan" "abandoned.reason=no longer needed")
        heads (review/heads-pin (dag/heads (store/events (fstore/file-store root) (parse-uuid id))))
        r (run root "seb" "review" (str id "@" heads "@merged") "--yes" "--key" key)]
    (is (str/includes? (:err r) "names no stage that waits only on seb") (:err r))
    (is (str/includes? (:out (run root "seb" "status" id)) "stage:   abandon-proposed"))))

(deftest list_names_what_waits_on_the_reviewer_but_cannot_be_batched
  (let [[root _ publisher] (store-with-feature!)
        _ (run root "seb" "review" "--yes" "--key" publisher)
        id (mint! root "change" "merge.commit=46db877")
        listed (json/parse-string (:out (run root "seb" "review" "--list" "--format" "json")))
        row (first (filter #(= id (get % "id")) (get listed "unbatchable")))]
    (is (some? row) (pr-str listed))
    (is (some #(= ["review" "verdict"] (get % "path")) (get row "reasons")) (pr-str row))
    (is (str/includes? (:out (run root "seb" "review" "--list"))
                       "waits on you, cannot be batched"))))

(deftest a_dependent_ticket_offers_only_its_settling_plan
  (let [[root _ publisher] (store-with-feature!)
        _ (run root "seb" "review" "--yes" "--key" publisher)
        up (mint! root "change")
        id (mint! root "feature" "plan.initial=sha256-plan" "abandoned.reason=no longer needed"
                  (str "link.depends-on=" up))
        listed (json/parse-string (:out (run root "seb" "review" "--list" "--format" "json")))
        entry (first (filter #(= id (get % "id")) (get listed "tickets")))]
    (is (= "abandoned" (get entry "stage")) (pr-str listed))
    (is (empty? (get listed "choices")) "the forward plan waits on the upstream")
    (testing "tik next offers the abandon on the blocked ticket"
      (let [inbox (json/parse-string (:out (run root "seb" "next" "--actor" "seb" "--format" "json")))]
        (is (some #(and (= id (get % "ticket")) (seq (get % "blocked-by"))) (get inbox "tickets"))
            (pr-str inbox))))))

(deftest a_batch_scopes_a_chosen_ticket_and_a_plain_one
  (let [[root key publisher] (store-with-feature!)
        registry (with-registry! root key)
        _ (run root "seb" "review" "--yes" "--key" publisher)
        plain (mint! root "change" "merge.commit=46db877")
        chosen (mint! root "feature" "plan.initial=sha256-plan" "abandoned.reason=no longer needed")
        fs (fstore/file-store root)
        heads-of #(set (dag/heads (store/events fs (parse-uuid %))))
        pin (review/pin {:id chosen :heads (heads-of chosen) :choice :abandoned})
        expect (set (for [id [plain chosen] h (heads-of id)] [(parse-uuid id) h]))
        r (run root "seb" "review" "review.verdict=approved" pin (subs plain 0 8)
               "--yes" "--batch" "--registry" registry "--key" key)
        [d] (d/delegations (vec (store/events (fstore/file-store (str root)) (parse-uuid registry))))]
    (is (zero? (:exit r)) (:err r))
    (is (= expect (set (:scope d))))
    (is (str/includes? (:out (run root "seb" "status" plain)) "stage:   reviewed"))
    (is (str/includes? (:out (run root "seb" "status" chosen)) "abandoned"))))
