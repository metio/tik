;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.review-test
  "tik review offers a ticket only when the reviewer alone completes its
  next stage: every missing reason is the reviewer's signature on a
  recorded fact or a fact the reviewer passes, and the dry run lands the
  stage without losing one. The end-to-end cases run the command against
  a store with a real key."
  (:require [briko.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.composite-key :as ck]
            [tik.dag :as dag]
            [tik.delegation :as d]
            [tik.event :as event]
            [tik.explain :as explain]
            [tik.gen-events :as ge]
            [tik.guard :as guard]
            [tik.harness :as h]
            [tik.reduce :as red]
            [tik.review :as review]
            [tik.stage :as stage]
            [tik.tty :as tty]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.waiting :as waiting])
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
  (let [{:keys [stage steps]} (waiting/plan change merged t roles "seb" verdict)]
    (is (= :reviewed stage))
    (is (= #{[[:review :verdict] :approved] [[:merge :commit] "46db877"]}
           (set steps)))))

(deftest a_stage_missing_a_value_nobody_passed_is_not_offered
  (is (nil? (waiting/plan change merged t roles "seb" {}))))

(deftest someone_outside_the_role_is_offered_nothing
  (is (nil? (waiting/plan change merged t roles "claude" verdict))))

(deftest a_reason_beyond_the_reviewer_keeps_the_ticket_back
  (testing "an unmerged change misses a commit the reviewer cannot supply"
    (is (nil? (waiting/plan change (log) t roles "seb" verdict))))
  (testing "a disputed commit needs a judgment, not a re-signature"
    (is (nil? (waiting/plan change
                            (log ["claude" :set [:merge :commit] "46db877"]
                                 ["mari" :dispute [:merge :commit] "wrong commit"])
                            t roles "seb" verdict)))))

(deftest a_plan_that_would_lose_a_stage_is_not_offered
  (let [proc (update change :process/stages conj
                     {:stage/id :awaiting :after [:merged]
                      :guards [[:not [:fact [:review :verdict]]]]})]
    (is (nil? (waiting/plan proc merged t roles "seb" verdict)))))

(deftest a_reviewed_ticket_waits_for_nothing
  (let [done (log ["claude" :set [:merge :commit] "46db877"]
                  ["seb" :set [:merge :commit] "46db877"]
                  ["seb" :set [:review :verdict] :approved])]
    (is (nil? (waiting/plan change done t roles "seb" verdict)))))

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
  (let [{:keys [stage steps]} (waiting/plan booking (declared :advance) t roles "seb" verdict)]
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
    (is (nil? (waiting/plan booking (declared :expense) t roles "seb" verdict))))
  (testing "the same booking is offered once the reviewer passes the amount"
    (let [{:keys [steps]} (waiting/plan booking (declared :expense) t roles "seb"
                                        (assoc verdict [:amount :net] "1713.45"))]
      (is (some #{[[:amount :net] "1713.45"]} steps)))))

;; ------------------------------------------------------------ candidates

(defn- record
  "What a derived record of the ticket holds for `waiting/may-plan?`."
  [process events at roles]
  (let [state (red/ticket-state events)
        reached (stage/effective-reached process events at roles)]
    {:blocks (explain/explain process events at roles reached state)
     :facts (guard/fact-map state)
     :roles roles}))

(deftest may_plan_admits_every_ticket_plan_offers
  (doseq [[process events] [[change merged] [change (log)]
                            [change (log ["claude" :set [:merge :commit] "46db877"]
                                         ["seb" :set [:merge :commit] "46db877"]
                                         ["seb" :set [:review :verdict] :approved])]
                            [booking (declared :advance)] [booking (declared :expense)] [booking (declared :settlement)]]
          given [{} verdict (assoc verdict [:amount :net] "1713.45") {[:invoice :link] "inv-2"}
                 (assoc verdict [:invoice :link] "inv-2")]
          who ["seb" "claude"]
          :when (waiting/plan process events t roles who given)]
    (is (waiting/may-plan? (record process events t roles) who (set (keys given)))
        (pr-str (:process/id process) who given)))
  (testing "a signature needed under one :or branch counts, recorded or passed"
    (doseq [events [(declared :advance) (vec (remove #(= [:invoice :link] (get-in % [:event/body :fact/path]))
                                                     (declared :advance)))]
            :let [given (assoc verdict [:invoice :link] "inv-2")]]
      (is (waiting/plan booking events t roles "seb" given))
      (is (waiting/may-plan? (record booking events t roles) "seb" (set (keys given)))))))

(def ^:private countersigned
  "A process over gen-events' fact paths whose stages wait on signatures,
  values and alternatives."
  {:process/id :countersigned :process/version 1
   :process/facts {[:category] :any [:severity] :any [:resolution :ref] :any [:customer :ack] :any}
   :process/stages
   [{:stage/id :sorted :guards [[:signed-by :lead [:category]]]}
    {:stage/id :rated :after [:sorted]
     :guards [[:or [:signed-by :lead [:severity]] [:and [:fact= [:severity] :low] [:signed-by :desk [:category]]]]]}
    {:stage/id :closed :after [:rated] :stage/sticky? true
     :guards [[:fact [:resolution :ref]] [:not [:fact= [:customer :ack] false]]
              [:or [:signed-by :desk [:customer :ack]] [:signed-by :lead [:resolution :ref]]]]}]})

(def ^:private countersigners {:lead {:members ["seb"]} :desk {:members ["billing" "seb"]}})

(defspec may_plan_is_implied_by_plan 300
  (prop/for-all [events ge/gen-events
                 who (gen/elements ge/actors)
                 given (gen/map (gen/elements ge/known-paths) ge/gen-value {:max-elements 3})]
    (every? (fn [[process roles]]
              (let [at (ge/at-sec 700)]
                (or (nil? (waiting/plan process events at roles who given))
                    (waiting/may-plan? (record process events at roles) who (set (keys given))))))
            [[ge/process ge/roles] [countersigned countersigners]])))

(defspec a_listing_reads_back_from_its_wire_form_unchanged 200
  (prop/for-all [events ge/gen-events
                 who (gen/elements ge/actors)
                 given (gen/map (gen/elements ["category" "severity" "resolution.ref" "customer.ack"])
                                (gen/elements ["low" "true" "{:b 1 :a [2]}" "#inst \"2026-01-01T00:00:00Z\"" "two words"])
                                {:max-elements 3})]
    (let [row (waiting/entry {:events events :state (red/ticket-state events) :process countersigned
                              :roles countersigners}
                             (ge/at-sec 700) tid who given (constantly true))
          listing {:definitions [{:process "p" :hash "sha256-1" :pin "p@sha256-1"}]
                   :unlinted [{:process "q" :hash "sha256-2" :msg "no"}]
                   :tickets (if row [row] [])}
          read-back (waiting/rows-of (canonical/parse (canonical/emit (waiting/wire-form who listing))))]
      (and (= listing read-back)
           (= (pr-str listing) (pr-str (into (array-map) (map (fn [k] [k (k read-back)])) (keys listing))))))))

(deftest a_malformed_wire_form_is_no_listing
  (let [row (waiting/entry {:events merged :state (red/ticket-state merged) :process change :roles roles}
                           t tid "seb" [["review.verdict" "approved"]] (constantly true))
        form (waiting/wire-form "seb" {:definitions [] :unlinted [] :tickets [row]})]
    (is (= [row] (:tickets (waiting/rows-of form))))
    (doseq [broken [{} (dissoc form :tickets) (assoc form :definitions [{:process "x"}])
                    (assoc form :unlinted {}) (assoc form :unlinted [{:process "x" :hash "h" :msg 1}])
                    (assoc-in form [:tickets 0 :id] "x") (assoc-in form [:tickets 0 :heads] ["h"])
                    (assoc-in form [:tickets 0 :steps] [[[:a] 1 2]]) (assoc-in form [:tickets 0 :steps] [["a" 1]])
                    (assoc-in form [:tickets 0 :pin] "x") (update-in form [:tickets 0] dissoc :stage)]]
      (is (nil? (waiting/rows-of broken)) (pr-str broken)))))

(deftest may_plan_follows_alternatives_membership_and_presence
  (let [needs (fn [& reasons] {:blocks [{:stage :s :missing (vec reasons)}] :roles roles :facts {[:held] 1}})
        sig (fn [path] {:reason :role/unsatisfied :role :maintainer :path path})
        yes? (fn [r who & paths] (waiting/may-plan? r who (set paths)))]
    (is (yes? (needs (sig [:held])) "seb"))
    (is (not (yes? (needs (sig [:held])) "claude")) "outside the role")
    (is (not (yes? (needs (sig [:absent])) "seb")) "nothing on record to sign")
    (is (yes? (needs (sig [:absent])) "seb" [:absent]))
    (is (not (yes? (needs (sig [:absent])) "claude" [:absent])))
    (is (yes? (needs {:reason :alternatives :options [[{:reason :fact/missing :path [:x]}] [(sig [:held])]]}) "seb")
        "the second option is the reviewer's")
    (is (yes? (needs {:reason :fact/mismatch :path [:x] :expected 1 :actual 2}) "seb" [:x]) "no value is compared")
    (doseq [reason [:attestation/missing :fact/disputed :fact/conflicted]]
      (is (not (yes? (needs {:reason reason :path [:x]}) "seb" [:x])) (str reason)))
    (is (not (yes? (needs (sig [:held]) {:reason :fact/missing :path [:x]}) "seb")) "every reason counts")
    (is (not (yes? (needs) "seb")) "a block that misses nothing offers nothing")))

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
  (apply h/run-tik! {:root root :actor who :env {"NO_COLOR" "1"}} args))

(deftest review_lists_signs_and_then_finds_nothing
  (let [[root key publisher] (store-with-key!)
        id (str/trim (first (str/split-lines (:out (run root "claude" "new" "change" "--title" "a change")))))
        _ (h/tik! {:root root :actor "claude"} "set" id "merge.commit=46db877")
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
                 (h/tik! {:root root :actor "claude"} "set" id "merge.commit=46db877")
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
                 (h/tik! {:root root :actor "claude"} "set" id "merge.commit=46db877")
                 id))
        a (mint "first change")
        b (mint "second change")
        pin-of (fn [id] (str id "@" (waiting/heads-pin (dag/heads (store/events (fstore/file-store root) id)))))
        def-pin (fn [] (let [listed (json/parse-string (:out (run root "seb" "review" "--list" "--format" "json")))]
                         (waiting/pin {:process "change"
                                       :hash (get-in listed ["definitions" 0 "hash"])})))
        pinned-a (pin-of a)
        defp (def-pin)]
    (testing "a definition pin lists the definition and none of its tickets"
      (let [out (:out (run root "seb" "review" "review.verdict=approved" "--list" defp))]
        (is (str/includes? out "definition change"))
        (is (not (str/includes? out (subs a 0 8))))
        (is (not (str/includes? out (subs b 0 8))))))
    (h/tik! {:root root :actor "claude"} "set" a "merge.commit=46db878")
    (testing "a ticket that moved after its pin was taken is not signed"
      (let [p (run root "seb" "review" "--yes" "--key" publisher defp)
            r (run root "seb" "review" "review.verdict=approved" "--yes" "--key" key pinned-a (pin-of b))]
        (is (str/includes? (:out p) "published change") (:err p))
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) (str "approved change " (subs b 0 8) " → reviewed")))
        (is (not (str/includes? (:out r) (subs a 0 8))))
        (is (str/includes? (:out (run root "seb" "status" a)) "stage:   merged"))))))

(defn- pick-run
  "`run` with `answer` on standard input and no screen, so --pick asks by
  number."
  [root who answer & args]
  (with-redefs [tty/usable? (constantly false) tty/size (constantly nil)]
    (apply h/run-tik! {:root root :actor who :in answer :env {"NO_COLOR" "1"}} args)))

(deftest pick_excludes_the_options_that_leave_nobody_to_choose
  (let [[root _ _] (store-with-key!)]
    (doseq [other [["--yes"] ["--list"] ["--edn"] ["--format" "json"]]
            :let [r (apply pick-run root "seb" "" "review" "--pick" other)]]
      (is (= 1 (:exit r)) (str other (:out r)))
      (is (str/includes? (:err r) (str "does not go with " (first other))) (:err r)))))

(deftest pick_signs_the_chosen_items_and_shows_each_first
  (let [[root key _] (store-with-key!)
        mint (fn [title]
               (let [id (str/trim (first (str/split-lines (:out (run root "claude" "new" "change" "--title" title)))))]
                 (h/tik! {:root root :actor "claude"} "set" id "merge.commit=46db877")
                 id))
        [a b] (sort [(mint "one") (mint "two")])
        pick (fn [answer & args]
               (apply pick-run root "seb" answer "review" "review.verdict=approved" "--pick" "--key" key args))
        stage #(:out (run root "seb" "status" %))]
    (testing "without a yes nothing is signed"
      (let [r (pick "3\nq\n")]
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) "3 waiting"))
        (is (str/includes? (:out r) "review.verdict = :approved"))
        (is (str/includes? (:out r) "signed nothing"))))
    (testing "the definition and one ticket"
      (let [r (pick "1\nsign 1 3\ny\n")]
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) "no published definition has this id yet"))
        (is (str/includes? (:out r) "published change"))
        (is (str/includes? (:out r) (str "approved change " (subs b 0 8))))
        (is (str/includes? (stage a) "stage:   merged"))
        (is (str/includes? (stage b) "stage:   reviewed"))))
    (testing "a pin of an item that is gone is counted"
      (let [r (pick "q\n" (str a "@" (waiting/heads-pin (dag/heads (store/events (fstore/file-store root) a))))
                    (str b "@sha256-stale"))]
        (is (str/includes? (:out r) "1 of 2 announced items changed or no longer wait") (:err r))
        (is (= "" (:err r)))))
    (testing "a changed definition is compared with the published one"
      (let [f (io/file root "processes" "change.edn")]
        (spit f (str/replace (slurp f) "one change, merged and reviewed" "something else")))
      (let [out (:out (pick "1\nq\n"))]
        (is (str/includes? out "What changed"))
        (is (str/includes? out "- \"one change, merged and reviewed\""))
        (is (str/includes? out "+ \"something else\""))))))

(deftest a_ticket_that_changes_before_its_view_cannot_be_signed
  (let [[root key _] (store-with-key!)
        id (str/trim (first (str/split-lines (:out (run root "claude" "new" "change" "--title" "one")))))
        _ (h/tik! {:root root :actor "claude"} "set" id "merge.commit=46db877")
        inspect review/inspect-rows
        r (with-redefs [review/inspect-rows
                        (fn [s who given rows]
                          (inspect s who given (map #(cond-> % (:id %) (assoc :heads #{"sha256-other"})) rows)))]
            (pick-run root "seb" "2\nsign 2\n" "review" "review.verdict=approved" "--pick" "--key" key))]
    (is (str/includes? (:out r) "cannot be marked") (:err r))
    (is (str/includes? (:out r) "signed nothing"))
    (is (str/includes? (:out (run root "seb" "status" id)) "stage:   merged"))))

(deftest review_without_the_verdict_offers_only_the_definition
  (let [[root _] (store-with-key!)
        id (str/trim (first (str/split-lines (:out (run root "claude" "new" "change" "--title" "a change")))))
        _ (h/tik! {:root root :actor "claude"} "set" id "merge.commit=46db877")
        out (:out (run root "seb" "review" "--list"))]
    (is (str/includes? out "definition change"))
    (is (not (str/includes? out (subs id 0 8))))))

(deftest publishing_a_definition_needs_a_key
  (let [[root _] (store-with-key!)
        r (h/run-tik! {:root root :actor "seb" :env {"NO_COLOR" "1" "TIK_KEY" ""}} "review" "--yes")]
    (is (= 1 (:exit r)))
    (is (str/includes? (:err r) "needs a key"))))

;; ------------------------------------------------------------ batch (ADR 0068)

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
  (str/trim (:out (h/tik! {:root root :actor "seb" :env {"TIK_KEY" (str key)}}
                          "new" "identity-registry" "--title" "registry"))))

(defn- two-merged-changes!
  "Mint two change tickets as claude, each with a merge commit; returns their ids."
  [root]
  (vec (for [title ["one" "two"]]
         (let [id (str/trim (first (str/split-lines
                                    (:out (run root "claude" "new" "change" "--title" title)))))]
           (h/tik! {:root root :actor "claude"} "set" id "merge.commit=46db877")
           id))))

(defn- delegations-of
  "The delegations on the registry ticket of the store at `root`."
  [root registry]
  (d/delegations (vec (store/events (fstore/file-store (str root)) (parse-uuid registry)))))

(defn- digest-of
  "The digest a delegation names the event `e` by."
  [e]
  (d/digest (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8")))

(deftest batch_review_signs_one_delegation_that_names_every_verdict_by_digest
  (let [[root key publisher] (store-with-key!)
        registry (with-registry! root key)
        ids (two-merged-changes! root)
        s (fstore/file-store (str root))
        event-ids (fn [id] (into #{} (map :event/id) (store/events s (parse-uuid id))))
        _ (run root "seb" "review" "--yes" "--key" publisher)
        before (into {} (map (juxt identity event-ids)) ids)
        generated (atom 0)
        generate! ck/generate!
        r (with-redefs [ck/generate! (fn [& args] (swap! generated inc) (apply generate! args))]
            (run root "seb" "review" "review.verdict=approved" "--yes" "--batch"
                 "--registry" registry "--key" key))
        written (into {} (for [id ids]
                           [id (remove #((before id) (:event/id %)) (store/events s (parse-uuid id)))]))]
    (is (zero? (:exit r)) (:err r))
    (is (re-find #"approved 4 fact\(s\) on 2 ticket\(s\) under delegation sha256-.*one signature over their SHA-512 digests"
                 (:out r))
        (:out r))
    (is (zero? @generated) "no key was made")
    (doseq [id ids]
      (is (str/includes? (:out r) (str "approved change " (subs id 0 8) " → reviewed")) (:out r))
      (is (str/includes? (:out (run root "seb" "status" id)) "stage:   reviewed")))
    (testing "the registry holds one delegation, which names the digest of each verdict and nothing else"
      (let [[delegation & more] (delegations-of root registry)]
        (is (empty? more))
        (is (= [] (:problems delegation)))
        (is (= :manifest (:form delegation)))
        (is (= 4 (count (:events delegation))))
        (is (= (:events delegation) (into #{} (map digest-of) (mapcat val written))))))
    (testing "no verdict carries a signature, and a ticket's verdicts are chained from the shown head"
      (doseq [[id evs] written
              :let [names (store/sidecar-names s (parse-uuid id))]]
        (is (not-any? (fn [n] (some #(str/starts-with? n (:event/id %)) evs)) names))
        (is (= 1 (count (dag/heads (store/events s (parse-uuid id))))))))
    (is (str/includes? (:out (run root "seb" "verify")) "verify: PASS"))
    (let [out (:out (run root "seb" "verify" (first ids)))]
      (is (= 2 (count (re-seq #"by seb, named by delegation sha256-\S+ by digest" out))) out))))

(deftest a_local_review_prints_each_result_as_it_is_recorded
  (let [[root key publisher] (store-with-key!)
        registry (with-registry! root key)
        review (fn [& args] (apply run root "seb" "review" (concat args ["--yes" "--key" key])))
        lines (fn [r] (remove #(re-find #"^ *\d+ |^       " %) (str/split-lines (:out r))))
        approved (fn [ids] (map #(str "approved change " (subs % 0 8) " → reviewed") (sort ids)))
        ids (two-merged-changes! root)]
    (testing "definitions first, then the tickets"
      (let [r (review "review.verdict=approved")]
        (is (zero? (:exit r)) (:err r))
        (is (= (concat ["published change" "published identity-registry"] (approved ids)) (lines r)))))
    (testing "a batch names its delegation before the tickets"
      (let [ids (two-merged-changes! root)
            r (review "review.verdict=approved" "--batch" "--registry" registry)
            [delegation & results] (lines r)]
        (is (zero? (:exit r)) (:err r))
        (is (re-matches #"approved 4 fact\(s\) on 2 ticket\(s\) under delegation sha256-[0-9a-f]+… \(one signature over their SHA-512 digests\)"
                        delegation))
        (is (= (approved ids) results))))
    (testing "what was published before a signing fails is still named"
      (doseq [n ["change" "identity-registry"]
              :let [f (io/file root "processes" (str n ".edn"))]]
        (spit f (pr-str (assoc (canonical/parse (slurp f)) :process/purpose "another purpose"))))
      (let [sign! review/sign-definition!
            r (with-redefs [review/sign-definition! (fn [k nm] (if (= "change" nm) (sign! k nm) (core/die "stopped here")))]
                (run root "seb" "review" "--yes" "--key" publisher))]
        (is (= 1 (:exit r)))
        (is (= ["published change"] (lines r)))))))

(deftest a_batch_that_stops_after_its_delegation_leaves_the_tickets_waiting
  (let [[root key publisher] (store-with-key!)
        registry (with-registry! root key)
        ids (two-merged-changes! root)
        _ (run root "seb" "review" "--yes" "--key" publisher)
        batch #(run root "seb" "review" "review.verdict=approved" "--yes" "--batch"
                    "--registry" registry "--key" key)
        stopped (with-redefs [core/append-covered!* (fn [& _] (core/die "stopped here"))] (batch))]
    (is (= 1 (:exit stopped)))
    (is (str/includes? (:err stopped) "stopped here"))
    (is (= 1 (count (delegations-of root registry))) "the delegation was stored first")
    (doseq [id ids]
      (is (str/includes? (:out (run root "seb" "status" id)) "stage:   merged")))
    (is (str/includes? (:out (run root "seb" "verify")) "verify: PASS")
        "digests that name no stored event are no failure")
    (testing "the next review lists and approves them"
      (is (zero? (:exit (batch))))
      (is (= 2 (count (delegations-of root registry))))
      (doseq [id ids]
        (is (str/includes? (:out (run root "seb" "status" id)) "stage:   reviewed"))))))

(deftest a_batch_that_cannot_be_signed_whole_writes_nothing
  (let [[root key _] (store-with-key!)
        registry (with-registry! root key)
        [id] (two-merged-changes! root)
        s (fstore/file-store (str root))
        tid (parse-uuid id)
        total #(reduce + (map (comp count (partial store/events s)) (store/ticket-ids s)))
        before (total)
        refusal (fn [tickets]
                  (let [err (java.io.StringWriter.)]
                    (h/with-cli-root root
                      #(binding [core/*exit-fn* (fn [c] (throw (ex-info "exit" {:code c})))
                                 *err* err]
                         (try (review/approve-batch! s tickets {:actor "seb" :key (str key) :registry registry})
                              (catch clojure.lang.ExceptionInfo e (when-not (:code (ex-data e)) (throw e))))))
                    (str err)))
        heads (dag/heads (store/events s tid))]
    (testing "a ticket that moved after the list was drawn"
      (is (str/includes? (refusal [{:id tid :heads #{"sha256-other"} :steps [[[:note] "x"]]}])
                         "changed after the list was drawn")))
    (testing "more facts than one delegation names"
      (let [text (refusal [{:id tid :heads heads
                            :steps (repeat (inc d/max-digests) [[:note] "x"])}])]
        (is (str/includes? text "one delegation names at most 4096") text)
        (is (str/includes? text "tik review --batch <PROCESS|TICKET>") text)))
    (is (= before (total)))))

(deftest batch_review_under_a_signature_policy_writes_nothing
  ;; signatures.edn (ADR 0036) asks every event for signatures of its own,
  ;; the classical one before :from too, and an event a delegation names by digest carries none
  (let [[root key publisher] (store-with-key!)
        registry (with-registry! root key)
        ids (two-merged-changes! root)
        _ (run root "seb" "review" "--yes" "--key" publisher)
        batch #(run root "seb" "review" "review.verdict=approved" "--yes" "--batch"
                    "--registry" registry "--key" key)]
    (doseq [[policy why] [["{:require #{:ssh-ed25519} :from #inst \"2000-01-01T00:00:00Z\"}"
                           "signatures.edn requires a ssh-ed25519 signature on every event"]
                          ["{:require #{:ssh-ed25519 :ml-dsa-65} :from #inst \"2999-01-01T00:00:00Z\"}"
                           "signatures.edn requires a ssh-ed25519 signature on every event"]
                          ["{:require :nonsense}" "fix signatures.edn before writing"]]]
      (spit (io/file root "signatures.edn") policy)
      (let [r (batch)]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) why) (:err r))
        (is (empty? (delegations-of root registry)))))
    (doseq [id ids]
      (is (str/includes? (:out (run root "seb" "status" id)) "stage:   merged")))))

(deftest batch_review_needs_a_registry
  (let [[root key publisher] (store-with-key!)
        _ (two-merged-changes! root)
        _ (run root "seb" "review" "--yes" "--key" publisher)
        r (run root "seb" "review" "review.verdict=approved" "--yes" "--batch" "--key" key)]
    (is (= 1 (:exit r)))
    (is (str/includes? (:err r) "identity-registry"))))
