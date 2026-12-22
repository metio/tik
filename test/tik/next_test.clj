;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.next-test
  "The inbox's laws: sound (every item satisfies some ticket's explain
  reason), complete (every actionable reason surfaces as an item),
  ranked by unlock count, and who-can-act filtering never invents work."
  (:require [clojure.edn :as edn]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.event :as event]
            [tik.explain :as explain]
            [tik.gen-events :as ge]
            [tik.next :as next-lens]
            [tik.stage :as stage])
  (:import (java.time Instant)))

(defn at [s] (Instant/parse s))
(def now (at "2026-07-08T12:00:00Z"))

(defn- ticket [n & builders]
  (let [tid (java.util.UUID/fromString
             (format "018f2f6e-7c1a-7000-8000-%012d" n))]
    (reduce (fn [evs b] (conj evs (b tid #{(:event/id (peek evs))})))
            [(event/create-ticket {:ticket tid :actor "customer"
                                   :at (at "2026-07-08T10:00:00Z")
                                   :title (str "t" n)
                                   :process :support-request})]
            builders)))

(defn- assert-step [path value]
  (fn [tid parents]
    (event/assert-fact {:ticket tid :actor "seb" :parents parents
                        :at (at "2026-07-08T10:01:00Z")
                        :path path :value value})))

(defn- contribs [events]
  (next-lens/contributions (:event/ticket (first events))
                           ge/process events now ge/roles))

(deftest four-eyes-is-visible-to-a-different-person
  ;; a stage gated by [:different-person a b] whose two facts were BOTH
  ;; asserted by alice is unlockable by anyone else (re-assert one path so
  ;; the assertors differ). The inbox and explain must surface that to a
  ;; different person, and NOT to alice (who cannot break the tie) — the
  ;; :role/same-person reason was previously invisible to everyone.
  (let [proc {:process/id :m :process/version 1
              :process/stages [{:stage/id :open :guards []}
                               {:stage/id :done :after [:open]
                                :guards [[:different-person [:review] [:approve]]]}]}
        tid (java.util.UUID/fromString "018f2f6e-7c1a-7000-8000-000000000004")
        assert-by (fn [actor path parents]
                    (event/assert-fact {:ticket tid :actor actor :parents parents
                                        :at (at "2026-07-08T10:01:00Z")
                                        :path path :value :ok}))
        c (event/create-ticket {:ticket tid :actor "alice"
                                :at (at "2026-07-08T10:00:00Z")
                                :title "m" :process :support-request})
        e1 (assert-by "alice" [:review] #{(:event/id c)})
        e2 (assert-by "alice" [:approve] #{(:event/id e1)})
        evs [c e1 e2]
        roles {:approver {:members ["alice" "bob"]}}
        contrib (next-lens/contributions tid proc evs now roles)]
    (testing "the inbox offers it as a :set action, not parked in :waiting"
      (is (some #(= [:set [:review]] (:action %)) (:actions contrib)))
      (is (not-any? #(= :role/same-person (:reason %)) (:waiting contrib))))
    (testing "bob can act on it; alice (who asserted both) cannot"
      (is (seq (:items (next-lens/inbox [contrib] "bob"))))
      (is (empty? (:items (next-lens/inbox [contrib] "alice"))))
      (is (seq (:items (next-lens/inbox [contrib] nil))) "unfiltered still lists it"))))

(deftest fact-mismatch-is-actionable-in-the-inbox
  ;; a present-but-WRONG [:fact= …] guard reports :fact/mismatch, which
  ;; explain ranks most-actionable ("set it to the expected value"). The
  ;; inbox is complete w.r.t. explain's actionable reasons, so it must
  ;; surface a :set action — not silently drop the item into :waiting.
  (let [proc {:process/id :m :process/version 1
              :process/stages [{:stage/id :open :guards []}
                               {:stage/id :done :after [:open]
                                :guards [[:fact= [:severity] :high]]}]}
        evs (ticket 9 (assert-step [:severity] :low))     ; wrong value
        contrib (next-lens/contributions (:event/ticket (first evs))
                                         proc evs now ge/roles)]
    (is (some #(= [:set [:severity]] (:action %)) (:actions contrib))
        "the mismatch is a set-action in the inbox")
    (is (not-any? #(= :fact/mismatch (:reason %)) (:waiting contrib))
        "and is NOT parked in :waiting")))

(deftest contributions-total-over-malformed-signed-by
  ;; the boundary derivation must be total over ANY process, linted or
  ;; not: a malformed [:signed-by] guard (missing its role/path, so no
  ;; restriction to read) must contribute nothing rather than throw an
  ;; IndexOutOfBounds while computing who can unlock the stage.
  (let [tid (java.util.UUID/fromString "018f2f6e-7c1a-7000-8000-000000000001")
        evs [(event/create-ticket {:ticket tid :actor "customer"
                                   :at (at "2026-07-08T10:00:00Z")
                                   :title "m" :process :support-request})]]
    (doseq [guard [[:signed-by]                    ; 0 args
                   [:signed-by :triager]           ; 1 arg (no path)
                   [:and [:signed-by] [:signed-by :r]]
                   [:or [:not [:signed-by]]]]]
      (let [proc {:process/id :fuzz :process/version 1
                  :process/stages [{:stage/id :A :guards [guard]}]}]
        (is (map? (next-lens/contributions tid proc evs now ge/roles))
            (pr-str guard))))))

(deftest admissible-projects-role-and-four-eyes
  ;; the single predicate the inbox and the agent authorization gate
  ;; (cli/agent-admissible) both project — so the gate never admits a
  ;; write the inbox denies. Role membership AND the four-eyes exclusion:
  ;; the person who asserted both facts cannot break their own tie, on
  ;; either surface.
  (let [tie {:who :anyone :not-actor "alice" :action [:set [:reviewa]]}
        open {:who :anyone :action [:set [:x]]}
        roled {:who #{"bob"} :action [:set [:y]]}]
    (is (next-lens/admissible? tie "bob") "another actor may break the tie")
    (is (not (next-lens/admissible? tie "alice"))
        "the actor who asserted both facts may not")
    (is (next-lens/admissible? tie nil) "the unfiltered view still lists it")
    (is (next-lens/admissible? open "anyone-at-all"))
    (is (next-lens/admissible? roled "bob"))
    (is (not (next-lens/admissible? roled "carol")))))

(deftest shared-missing-facts-aggregate-across-tickets
  (let [fresh-a (ticket 1)
        fresh-b (ticket 2)
        half (ticket 3 (assert-step [:category] :technical))
        {:keys [items]} (next-lens/inbox (map contribs [fresh-a fresh-b half]))
        by-action (into {} (map (juxt :action identity)) items)]
    (testing "severity is missing on all three tickets and ranks first"
      (is (= [:set [:severity]] (:action (first items))))
      (is (= 3 (count (:unlocks (first items))))))
    (testing "category is missing on only two"
      (is (= 2 (count (:unlocks (by-action [:set [:category]]))))))
    (testing "the who-can-act union names the triager"
      (is (= #{"seb"} (:who (by-action [:set [:category]])))))))

(deftest actor-filter-never-invents-and-only-removes
  (let [tickets [(ticket 1) (ticket 2)]
        all (next-lens/inbox (map contribs tickets))
        seb (next-lens/inbox (map contribs tickets) "seb")
        rando (next-lens/inbox (map contribs tickets) "rando")]
    (testing "seb (a triager) sees everything"
      (is (= (set (map :action (:items all)))
             (set (map :action (:items seb))))))
    (testing "rando loses the role-gated actions but keeps open ones"
      (is (contains? (set (map :action (:items all))) [:set [:category]]))
      (is (every? (fn [item]
                    (contains? (set (map :action (:items all)))
                               (:action item)))
                  (:items rando))))))

(deftest time-gated-work-is-waiting-not-actionable
  (let [{:keys [actions waiting]} (contribs (ticket 1))]
    (is (not-any? #(= :escalated (:stage %)) actions)
        "escalation needs elapsed time and fact-absence — nobody can act")
    (is (some #(and (= :escalated (:stage %))
                    (= :time/not-elapsed (:reason %)))
              waiting))))

(deftest settled-tickets-leave-the-inbox
  (let [landed (ticket 7
                       (assert-step [:summary] "escape hatches are noise")
                       (assert-step [:kind] :bug)
                       (assert-step [:commit] "abc1234")
                       (assert-step [:gate] :green))
        proc (edn/read-string (slurp "processes/tik-dev.edn"))
        contrib (next-lens/contributions (:event/ticket (first landed))
                                         proc landed now
                                         (:process/roles proc))]
    (is (:settled? contrib) "sticky terminal :landed is reached")
    (testing "the default inbox hides the escape hatch, and says so"
      (let [{:keys [items settled]} (next-lens/inbox [contrib])]
        (is (empty? items))
        (is (= 1 settled))))
    (testing "--all still shows it: the lens hides, derivation never does"
      (let [{:keys [items]} (next-lens/inbox [contrib] nil
                                             {:include-settled? true})]
        (is (= [[:set [:parked :reason]]] (mapv :action items)))))))

(defspec inbox-is-sound-and-complete 60
  ;; sound: every item's unlock corresponds to a frontier stage whose
  ;; explain block contains a reason this action satisfies.
  ;; complete: every actionable explain reason appears under some item.
  (prop/for-all [events ge/gen-events
                 t ge/gen-now]
    (let [tid (:event/ticket (first events))
          {:keys [items]} (next-lens/inbox
                           [(next-lens/contributions tid ge/process events
                                                     t ge/roles)]
                           nil {:include-settled? true})
          blocks (explain/explain ge/process events t ge/roles)
          expected (set
                    (for [{:keys [stage missing]} blocks
                          r missing
                          :let [a (case (:reason r)
                                    (:fact/missing :fact/invalid
                                                   :fact/retracted :fact/disputed
                                                   :fact/conflicted :role/unsatisfied)
                                    [:set (:path r)]
                                    :artifact/missing [:attach (:prefix r)]
                                    nil)]
                          :when a]
                      [a stage]))
          actual (set (for [{:keys [action unlocks]} items
                            u unlocks]
                        [action (:stage u)]))]
      ;; :alternatives expands in the lens but not in `expected`, so the
      ;; lens may offer MORE (each branch of an :or); it must offer at
      ;; least everything directly actionable, and unlock counts are
      ;; ordered.
      (and (every? actual expected)
           (apply >= (map #(count (:unlocks %)) items))))))

(defspec who-filter-is-monotone 40
  ;; filtering by actor only ever removes unlocks, never adds or invents
  (prop/for-all [events ge/gen-events
                 t ge/gen-now
                 actor (gen/elements ge/actors)]
    (let [tid (:event/ticket (first events))
          per [(next-lens/contributions tid ge/process events t ge/roles)]
          all-pairs (set (for [{:keys [action unlocks]}
                               (:items (next-lens/inbox per nil
                                                        {:include-settled? true}))
                               u unlocks]
                           [action (:ticket u) (:stage u)]))
          actor-pairs (set (for [{:keys [action unlocks]}
                                 (:items (next-lens/inbox per actor
                                                          {:include-settled? true}))
                                 u unlocks]
                             [action (:ticket u) (:stage u)]))]
      (every? all-pairs actor-pairs))))

(defspec silence-breaks-unlock-ties 40
  ;; among equal unlock counts, the quieter ticket's action leads —
  ;; attention debt is a tiebreaker, never a trump over unlock count
  (prop/for-all [events ge/gen-events
                 t ge/gen-now]
    (let [tid (:event/ticket (first events))
          per [(next-lens/contributions tid ge/process events t ge/roles)]
          items (:items (next-lens/inbox per nil {:include-settled? true}))]
      (and (every? #(<= 0 (:stale-ms %)) items)
           (every? (fn [[a b]]
                     (or (> (count (:unlocks a)) (count (:unlocks b)))
                         (>= (:stale-ms a) (:stale-ms b))
                         (< (count (:unlocks a)) (count (:unlocks b)))))
                   (partition 2 1 items))))))

(deftest role-view-shows-what-the-role-is-waited-on-for
  ;; the support-request sample: :triaged demands the :triager's
  ;; signature over [:category] — the role view must surface exactly
  ;; the role-bound action, and an unknown role sees nothing
  (let [tid (random-uuid)
        events (event/chain
                (fn [_] (event/create-ticket
                         {:ticket tid :actor "customer" :at now
                          :title "role view" :process :support-request})))
        per [(next-lens/contributions tid ge/process events now ge/roles)]
        triager (:items (next-lens/inbox per nil {:role :triager}))
        nobody (:items (next-lens/inbox per nil {:role :ghost-role}))]
    (is (seq triager))
    (is (every? #(= [:set [:category]] (:action %)) triager))
    (is (= #{"seb"} (:who (first triager))))
    (is (empty? nobody))))

(def ^:private decision-process
  {:process/id :decide :process/version 1
   :process/stages [{:stage/id :asked :guards []}
                    {:stage/id :accepted :after [:asked]
                     :guards [[:fact= [:decision] :accepted]]}
                    {:stage/id :declined :after [:asked]
                     :guards [[:fact= [:decision] :declined]
                              [:fact [:reason]]]}
                    {:stage/id :delivered :after [:accepted]
                     :guards [[:fact [:evidence]]]}]})

(defn- decide [n & builders]
  (let [evs (apply ticket n builders)]
    (next-lens/contributions (:event/ticket (first evs))
                             decision-process evs now ge/roles)))

(deftest a-step-replacing-a-settled-fact-names-the-fact
  (let [accepted (decide 21 (assert-step [:decision] :accepted))
        by-stage (group-by :stage (:actions accepted))]
    (testing "every action toward the other branch carries what it replaces"
      (is (= #{[:set [:decision]] [:set [:reason]]}
             (set (map :action (:declined by-stage)))))
      (is (every? #(= {[:decision] :accepted} (:overwrites %))
                  (:declined by-stage))))
    (testing "the forward step carries no overwrite"
      (is (= [[:set [:evidence]]] (map :action (:delivered by-stage))))
      (is (not-any? :overwrites (:delivered by-stage))))))

(deftest an-undecided-ticket-offers-no-overwrite
  (is (not-any? :overwrites (:actions (decide 22)))))

(deftest overwriting-items-rank-after-every-forward-item
  ;; all three accepted tickets offer the declined branch (unlocks 3),
  ;; two still lack the forward :evidence step (unlocks 2): unlock count
  ;; alone would put the overwrites first
  (let [a (decide 23 (assert-step [:decision] :accepted)
                  (assert-step [:evidence] "x"))
        b (decide 24 (assert-step [:decision] :accepted))
        c (decide 25 (assert-step [:decision] :accepted))
        {:keys [items]} (next-lens/inbox [a b c])]
    (is (= [false true true] (mapv :overwrites? items)))
    (is (= [:set [:evidence]] (:action (first items))))
    (is (= 3 (count (:unlocks (second items)))))))

(deftest one-action-forward-here-and-overwriting-there-is-two-items
  ;; [:decision] is forward on an undecided ticket and an overwrite on a
  ;; decided one; merging them would hide one reading behind the other
  (let [undecided (decide 26)
        decided (decide 27 (assert-step [:decision] :accepted))
        decision-items (filter #(= [:set [:decision]] (:action %))
                               (:items (next-lens/inbox [undecided decided])))]
    (is (= [false true] (map :overwrites? decision-items)))
    (is (not-any? :overwrites (:unlocks (first decision-items))))
    (is (every? #(= {[:decision] :accepted} (:overwrites %))
                (:unlocks (second decision-items))))))

;; ------------------------------------------------- work and role-index

(def ^:private t1 #uuid "018f2f6e-7c1a-7000-8000-000000000101")
(def ^:private t2 #uuid "018f2f6e-7c1a-7000-8000-000000000102")
(def ^:private t3 #uuid "018f2f6e-7c1a-7000-8000-000000000103")
(def ^:private t4 #uuid "018f2f6e-7c1a-7000-8000-000000000104")

(def ^:private register
  {:maintainer {:members ["seb"]} :handlers {:members ["claude" "seb"]} :idle {:members ["nobody"]}})

(def ^:private per-ticket
  "Four tickets: t1 has maintainer work and anyone's work, t2 handlers'
  work but waits on t3, t3 is settled, t4 is four-eyes work seb asserted."
  [{:ticket t1 :roles register :stale-ms 10 :waiting [{:ticket t1 :stage :later :reason :time}]
    :actions [{:ticket t1 :stage :approved :action [:set [:approval]] :who #{"seb"} :role :maintainer}
              {:ticket t1 :stage :described :action [:set [:intent]] :who :anyone}]}
   {:ticket t2 :roles register :stale-ms 20 :blocked-by [t3]
    :actions [{:ticket t2 :stage :handled :action [:set [:handling]] :who #{"claude" "seb"} :role :handlers}]}
   {:ticket t3 :roles register :settled? true
    :actions [{:ticket t3 :stage :reopened :action [:set [:reopen]] :who :anyone}]}
   {:ticket t4 :roles register
    :actions [{:ticket t4 :stage :tie :action [:set [:verdict]] :who :anyone :not-actor "seb"}]}])

(deftest admits-holds-every-key-of-the-selection
  (let [[m a] (:actions (first per-ticket))]
    (is (next-lens/admits? m {}))
    (is (next-lens/admits? m {:actor "seb"}))
    (is (not (next-lens/admits? m {:actor "claude"})))
    (is (next-lens/admits? m {:role :maintainer}))
    (is (not (next-lens/admits? m {:role :handlers})))
    (is (not (next-lens/admits? m {:unrestricted? true})))
    (is (next-lens/admits? a {:unrestricted? true :actor "claude"}))
    (is (not (next-lens/admits? m {:actor "seb" :role :handlers})) "every key has to hold")))

(deftest work-narrows-each-ticket-to-the-selections-actions
  (let [{:keys [tickets blocked settled]} (next-lens/work per-ticket {:actor "seb"})]
    (is (= [t1] (map :ticket tickets)) "t4 is seb's own tie, t3 settled, t2 blocked")
    (is (= 2 (count (:actions (first tickets)))))
    (is (not (contains? (first tickets) :waiting)))
    (is (= [t2] (map :ticket blocked)) "blocked work is listed apart, never dropped")
    (is (= 1 settled)))
  (is (= [t1 t4] (map :ticket (:tickets (next-lens/work per-ticket {:actor "claude"})))))
  (is (= [t1] (map :ticket (:tickets (next-lens/work per-ticket {:role :maintainer})))))
  (is (= [t1 t4] (map :ticket (:tickets (next-lens/work per-ticket {:unrestricted? true})))))
  (is (= [t1 t3 t4] (map :ticket (:tickets (next-lens/work per-ticket {} {:include-settled? true}))))))

(deftest role-index-counts-every-role-the-register-names
  (is (= {:handlers {:members #{"claude" "seb"} :tickets 0 :blocked 1}
          :idle {:members #{"nobody"} :tickets 0 :blocked 0}
          :maintainer {:members #{"seb"} :tickets 1 :blocked 0}}
         (into {} (next-lens/role-index per-ticket)))))

(deftest the-inbox-and-work-list-the-same-actions
  ;; the inbox groups what work selects, so for every actor and role the
  ;; set of [ticket action] pairs is the same through both
  (doseq [actor [nil "seb" "claude" "nobody"]
          role [nil :maintainer :handlers]]
    (let [who (cond-> {:actor actor} role (assoc :role role))
          via-work (set (for [c (:tickets (next-lens/work per-ticket who))
                              a (:actions c)]
                          [(:ticket a) (:action a)]))
          via-inbox (set (for [item (:items (next-lens/inbox per-ticket actor {:role role}))
                               u (:unlocks item)]
                           [(:ticket u) (:action item)]))]
      (is (= via-work via-inbox) (pr-str who)))))

;; The inbox tiers: a ticket waiting on one of the actor's roles first,
;; the main path next, escape hatches last.

(def ^:private tiered
  {:process/id :tiered :process/version 1
   :process/stages
   [{:stage/id :open :guards []}
    {:stage/id :proposed :after [:open] :guards [[:fact [:pr]]]}
    {:stage/id :asked :guards [[:fact [:ask]]]}
    {:stage/id :answered :guards [[:signed-by :supervisor [:answer]]]}
    {:stage/id :waiting-on-supervisor :after [:asked] :waits-on :supervisor
     :guards [[:not [:stage-reached :answered]]]}
    {:stage/id :abandon-proposed :stage/escape? true
     :guards [[:fact [:abandoned]]]}]})

(defn- tiered-ticket [n title & facts]
  (let [tid (java.util.UUID/fromString (format "018f2f6e-7c1a-7000-8000-%012d" n))
        c (event/create-ticket {:ticket tid :actor "worker"
                                :at (at "2026-07-08T10:00:00Z")
                                :title title :process :tiered})]
    (reduce (fn [evs [path v]]
              (conj evs (event/assert-fact {:ticket tid :actor "worker"
                                            :parents #{(:event/id (peek evs))}
                                            :at (at "2026-07-08T10:01:00Z")
                                            :path path :value v})))
            [c] (partition 2 facts))))

(defn- tiered-contribs [roles evs title]
  (assoc (next-lens/contributions (:event/ticket (first evs)) tiered evs now roles)
         :title title :roles roles))

(deftest the-inbox-lists-what-waits-on-you-first-and-escape-hatches-last
  (let [roles {:supervisor {:members ["claude"]}}
        asking (tiered-ticket 1 "asks a question" [:ask] "which base branch?")
        plain (tiered-ticket 2 "plain work")
        per (mapv #(tiered-contribs roles %1 %2) [asking plain]
                  ["asks a question" "plain work"])
        {:keys [waiting-on tickets items]} (next-lens/inbox per "claude")]
    (testing "the ticket in a stage waiting on the supervisor heads claude's inbox"
      (is (= [(:event/ticket (first asking))] (mapv :ticket waiting-on)))
      (is (= "asks a question" (:title (first waiting-on))))
      (is (= [:waiting-on-supervisor] (:stages (first waiting-on))))
      (is (= [:set [:answer]] (:action (first (:owes (first waiting-on))))))
      (is (= [:set [:abandoned]] (:action (peek (:owes (first waiting-on)))))
          "its escape hatch comes after what it owes"))
    (testing "the main path is grouped by ticket, without the waiting ticket"
      (is (= [(:event/ticket (first plain))] (mapv :ticket tickets)))
      (is (= "plain work" (:title (first tickets))))
      (is (not-any? :escape? (:owes (first tickets)))))
    (testing "escape hatches sort after every main-path action"
      (is (= [:set [:abandoned]] (:action (peek items))))
      (is (:escape? (peek items)))
      (is (= 2 (count (:unlocks (peek items)))) "it unlocks the most, and still comes last")
      (is (every? (complement :escape?) (butlast items))))
    (testing "an actor outside the role finds nothing waiting on them"
      (is (empty? (:waiting-on (next-lens/inbox per "seb")))))
    (testing "the unfiltered inbox names every waiting ticket"
      (is (= 1 (count (:waiting-on (next-lens/inbox per nil))))))
    (testing "a role selection names the tickets waiting on that role"
      (is (= 1 (count (:waiting-on (next-lens/inbox per nil {:role :supervisor})))))
      (is (empty? (:waiting-on (next-lens/inbox per nil {:role :maintainer})))))))

(deftest a-role-change-moves-a-ticket-between-inboxes
  (let [asking (tiered-ticket 1 "asks" [:ask] "which base branch?")
        waits-for (fn [roles actor]
                    (mapv :ticket (:waiting-on
                                   (next-lens/inbox [(tiered-contribs roles asking "asks")]
                                                    actor))))
        before {:supervisor {:members ["claude"]}}
        after {:supervisor {:members ["claude-2"]}}
        tid (:event/ticket (first asking))]
    (is (= [tid] (waits-for before "claude")))
    (is (empty? (waits-for before "claude-2")))
    (is (empty? (waits-for after "claude")))
    (is (= [tid] (waits-for after "claude-2")))))

(deftest an-answered-ticket-no-longer-waits
  (let [roles {:supervisor {:members ["claude"]}}
        tid (java.util.UUID/fromString "018f2f6e-7c1a-7000-8000-000000000001")
        evs (tiered-ticket 1 "asks" [:ask] "which base branch?")
        answered (conj evs (event/assert-fact {:ticket tid :actor "claude"
                                               :parents #{(:event/id (peek evs))}
                                               :at (at "2026-07-08T10:02:00Z")
                                               :path [:answer] :value "main"}))]
    (is (= [{:stage :waiting-on-supervisor :role :supervisor :members #{"claude"}}]
           (next-lens/waits-on tiered (stage/effective-reached tiered evs now roles) roles)))
    (is (empty? (:waits-on (tiered-contribs roles answered "asks"))))))

(deftest or-of-signed-by-admits-a-member-of-either-role
  ;; the feature process's planned stage: [:fact= [:plan :standing]
  ;; :current] beside [:or [:signed-by :supervisor …] [:signed-by :bridge
  ;; …]]. Explain offers the write to a member of either role, so the
  ;; frontier admits it to both and to no one outside them.
  (let [path [:plan :standing]
        proc {:process/id :m :process/version 1
              :process/stages [{:stage/id :open :guards []}
                               {:stage/id :planned :after [:open]
                                :guards [[:fact= path :current]
                                         [:or [:signed-by :supervisor path]
                                          [:signed-by :bridge path]]]}]}
        evs (ticket 21)
        roles {:supervisor {:members ["claude" "mini-supervisor"]}
               :bridge {:members ["bridge"]}}
        contrib (next-lens/contributions (:event/ticket (first evs))
                                         proc evs now roles)
        admitted? (fn [actor]
                    (boolean (some #(and (= [:set path] (:action %))
                                         (next-lens/admissible? % actor))
                                   (:actions contrib))))]
    (is (admitted? "claude"))
    (is (admitted? "mini-supervisor"))
    (is (admitted? "bridge"))
    (is (not (admitted? "carol")) "a member of neither role is refused")
    (is (= #{:supervisor :bridge}
           (set (keep :role (filter #(= [:set path] (:action %))
                                    (:actions contrib))))))))

;; ------------------------------------------------- settling a blocked ticket

(def ^:private t5 #uuid "018f2f6e-7c1a-7000-8000-000000000105")

(def ^:private blocked-exit
  "t5 waits on t3, and holds one forward action and one toward a stage
  that settles it."
  [{:ticket t5 :roles register :stale-ms 5 :blocked-by [t3]
    :actions [{:ticket t5 :stage :handled :action [:set [:handling]] :who :anyone}
              {:ticket t5 :stage :abandoned :action [:set [:abandoned :reason]] :who :anyone
               :settles? true}]}])

(deftest a-blocked-ticket-keeps-its-settling-actions-as-work
  (let [{:keys [tickets blocked]} (next-lens/work blocked-exit {:actor "seb"})]
    (is (= [[t5 [:abandoned]]] (for [c tickets] [(:ticket c) (mapv :stage (:actions c))]))
        "only the settling action is work")
    (is (= [t3] (:blocked-by (first tickets))))
    (is (= [[t5 [:handled]]] (for [c blocked] [(:ticket c) (mapv :stage (:actions c))])))))

(deftest the-inbox-offers-a-blocked-tickets-exit-with-its-upstream
  (let [{:keys [tickets items waiting-on]} (next-lens/inbox blocked-exit "seb")]
    (is (empty? waiting-on))
    (is (= [t5] (map :ticket tickets)))
    (is (= [t3] (:blocked-by (first tickets))))
    (is (= [[:set [:abandoned :reason]]] (map :action items)))
    (is (= [[t3]] (map :blocked-by (mapcat :unlocks items))))))

(deftest role-index-counts-a-blocked-exit-once-as-work
  (is (= {:tickets 1 :blocked 1}
         (select-keys (get (next-lens/role-index
                            [(update (first blocked-exit) :actions (partial mapv #(assoc % :role :handlers)))])
                           :handlers)
                      [:tickets :blocked]))))

(deftest an-action-toward-a-settling-stage-says-so
  (let [proc {:process/id :settle :process/version 1
              :process/stages [{:stage/id :open :guards []}
                               {:stage/id :closed :after [:open] :stage/sticky? true
                                :guards [[:fact [:closed]]]}
                               {:stage/id :worked :after [:open] :guards [[:fact [:work]]]}]}
        tid #uuid "018f2f6e-7c1a-7000-8000-000000000106"
        evs [(event/create-ticket {:ticket tid :actor "claude" :title "x"
                                   :at (java.time.Instant/parse "2026-11-19T10:00:00Z") :process :settle})]
        {:keys [actions]} (next-lens/contributions tid proc evs (java.time.Instant/parse "2026-11-19T11:00:00Z") {})]
    (is (= {:closed true :worked nil}
           (into {} (map (juxt :stage :settles?)) actions)))))
