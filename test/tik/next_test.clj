;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.next-test
  "The inbox's laws: sound (every item satisfies some ticket's explain
  reason), complete (every actionable reason surfaces as an item),
  ranked by unlock count, and who-can-act filtering never invents work."
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.event :as event]
            [tik.explain :as explain]
            [tik.gen-events :as ge]
            [tik.guard :as guard]
            [tik.next :as next-lens]
            [tik.reduce :as red]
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
        by-action (into {} (map (juxt :action identity)) (remove :revises? items))]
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
  ;; A re-signature (:revises?) is sound when it comes from a :revisable
  ;; entry of its stage's block, and every such entry surfaces.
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
          revisable (set (for [{:keys [stage revisable]} blocks
                               {:keys [path]} revisable]
                           [[:set path] stage]))
          actual (set (for [{:keys [action unlocks revises?]} items
                            :when (not revises?)
                            u unlocks]
                        [action (:stage u)]))
          revised (set (for [{:keys [action unlocks revises?]} items
                             :when revises?
                             u unlocks]
                         [action (:stage u)]))
          tier (juxt :escape? :revises? :overwrites?)]
      ;; :alternatives expands in the lens but not in `expected`, so the
      ;; lens may offer MORE (each branch of an :or); it must offer at
      ;; least everything directly actionable, and unlock counts are
      ;; ordered.
      (and (every? actual expected)
           (= revisable revised)
           (apply <= 0 (map #(if (:revises? %) 1 0) (remove :escape? items)))
           (every? (fn [[_ in-tier]] (apply >= (map #(count (:unlocks %)) in-tier)))
                   (group-by tier items))))))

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

(deftest a-re-signature-ranks-after-an-overwrite-and-a-plain-step
  (let [tid #uuid "018f2f6e-7c1a-7000-8000-000000000099"
        act (fn [path & {:as more}]
              (merge {:ticket tid :stage :s :action [:set path] :who :anyone} more))
        per [{:ticket tid :current #{} :stale-ms 0 :settled? false :waits-on [] :waiting []
              :actions [(act [:c] :revises true :role :r :who #{"a"})
                        (act [:b] :overwrites {[:b] 1})
                        (act [:a])]}]
        {:keys [items tickets]} (next-lens/inbox per)]
    (is (= [[:set [:a]] [:set [:b]] [:set [:c]]] (mapv :action items)))
    (is (= [false false true] (mapv (comp boolean :revises?) items)))
    (is (= [:set [:c]] (:action (last (:owes (first tickets)))))
        "a ticket's owed steps put the re-signature last")
    (is (:revises? (last (:owes (first tickets)))))))

;; acts-next: who can move a ticket

(defn- acts
  ([process events roles] (acts process events roles now))
  ([process events roles t]
   (let [reached (stage/effective-reached process events t roles)]
     (next-lens/acts-next process events t roles reached (red/ticket-state events)))))

(defn- open-ticket [n & builders]
  (apply ticket n builders))

(def ^:private two-ends
  "Two settling stages of the same depth behind one open stage."
  [{:stage/id :open :guards []}
   {:stage/id :accepted :after [:open] :stage/sticky? true
    :guards [[:fact [:verdict]] [:signed-by :reviewer [:verdict]]]}
   {:stage/id :refused :after [:open] :stage/sticky? true
    :guards [[:fact [:reason]] [:signed-by :author [:reason]]]}])

(defn- proc [stages]
  {:process/id :m :process/version 1 :process/stages stages})

(deftest acts-next-answers-settled-without-explaining
  (let [p (proc [{:stage/id :open :guards []}
                 {:stage/id :done :after [:open] :stage/sticky? true
                  :guards [[:fact [:summary]]]}])
        evs (open-ticket 21 (assert-step [:summary] "done"))
        calls (atom 0)]
    (with-redefs [explain/explain (fn [& _] (swap! calls inc) [])]
      (is (= {:kind :settled} (acts p evs {}))))
    (is (zero? @calls))))

(deftest acts-next-answers-the-declared-role-without-explaining
  (let [p (proc [{:stage/id :open :guards [] :waits-on :reviewer}
                 {:stage/id :done :after [:open] :stage/sticky? true
                  :guards [[:fact [:summary]]]}])
        calls (atom 0)]
    (with-redefs [explain/explain (fn [& _] (swap! calls inc) [])]
      (is (= {:kind :declared
              :steps [{:stage :open :roles [:reviewer] :vacant [] :anyone? false}]}
             (acts p (open-ticket 22) {:reviewer {:members ["vera"]}})))
      (testing "a role without members is named vacant"
        (is (= [:reviewer]
               (-> (acts p (open-ticket 22) {:reviewer {:members []}}) :steps first :vacant)))))
    (is (zero? @calls))))

(deftest acts-next-derives-the-roles-of-every-deepest-settling-stage
  (let [roles {:reviewer {:members ["vera"]} :author {:members []}}
        want {:kind :derived
              :steps [{:stage :accepted :roles [:reviewer] :vacant [] :anyone? false}
                      {:stage :refused :roles [:author] :vacant [:author] :anyone? false}]}]
    (is (= want (acts (proc two-ends) (open-ticket 23) roles)))
    (testing "the order of the stage list does not decide"
      (is (= want (acts (proc (vec (cons (first two-ends) (reverse (rest two-ends)))))
                        (open-ticket 23) roles))))))

(deftest acts-next-takes-the-deepest-way-and-leaves-escape-stages-out
  (let [p (proc [{:stage/id :open :guards []}
                 {:stage/id :built :after [:open] :guards [[:fact [:commit]]]}
                 {:stage/id :landed :after [:built] :stage/sticky? true
                  :guards [[:fact [:gate]] [:signed-by :merger [:gate]]]}
                 {:stage/id :dropped :after [:open] :stage/sticky? true
                  :guards [[:fact [:why]]]}
                 {:stage/id :parked :after [:open] :stage/sticky? true :stage/escape? true
                  :guards [[:fact [:parked :reason]]]}])]
    (is (= {:kind :derived
            :steps [{:stage :built :roles [] :vacant [] :anyone? true}]}
           (acts p (open-ticket 24) {:merger {:members ["mo"]}}))
        "the shallower :dropped and the escape :parked name nobody")))

(deftest acts-next-without-a-settling-stage-reads-every-stage
  (let [p (proc [{:stage/id :open :guards []}
                 {:stage/id :noted :after [:open] :guards [[:fact [:note]]]}])]
    (is (= {:kind :derived :steps [{:stage :noted :roles [] :vacant [] :anyone? true}]}
           (acts p (open-ticket 25) {})))))

(deftest acts-next-names-what-nobody-can-act-on
  (testing "time"
    (let [p (proc [{:stage/id :open :guards []}
                   {:stage/id :late :after [:open] :stage/sticky? true
                    :guards [[:elapsed-since :ticket/create "PT48H"]]}])]
      (is (= {:kind :nobody :waits-for [:time]} (acts p (open-ticket 26) {})))))
  (testing "a stage that has to be reached, and a guard that must not hold"
    (let [p (proc [{:stage/id :open :guards []}
                   {:stage/id :side :guards [[:fact [:side]]] :stage/escape? true}
                   {:stage/id :end :after [:open] :stage/sticky? true
                    :guards [[:stage-reached :side] [:not [:fact [:title]]]]}])
          evs (open-ticket 27 (assert-step [:title] "x"))]
      (is (= {:kind :nobody :waits-for [:other :stage]} (acts p evs {})))))
  (testing "blocks only off the way"
    (let [p (proc [{:stage/id :open :guards []}
                   {:stage/id :mid :after [:open] :guards [[:fact [:mid]]]}
                   {:stage/id :end :after [:mid] :stage/sticky? true :guards []}
                   {:stage/id :out :after [:open] :stage/escape? true
                    :guards [[:fact [:out]]]}])
          reached #{:open :mid}
          evs (open-ticket 28 (assert-step [:mid] 1))]
      ;; :end is reachable at once, so the way holds no block; give the
      ;; function a frontier that lies off it
      (is (= {:kind :nobody :waits-for [:off-path]}
             (next-lens/acts-next p evs now {} reached (red/ticket-state evs)
                                  [{:stage :out :satisfied [] :missing [{:reason :fact/missing :path [:out]}]}])))))
  (testing "no frontier at all"
    (let [p (proc [{:stage/id :open :guards []}])]
      (is (= {:kind :nobody :waits-for [:no-frontier]} (acts p (open-ticket 29) {}))))))

(deftest acts-next-leaves-four-eyes-to-the-inbox
  (let [p (proc [{:stage/id :open :guards []}
                 {:stage/id :done :after [:open] :stage/sticky? true
                  :guards [[:different-person [:review] [:approve]]]}])
        evs (open-ticket 30 (assert-step [:review] :ok) (assert-step [:approve] :ok))]
    (is (= {:kind :derived :steps [{:stage :done :roles [] :vacant [] :anyone? true}]}
           (acts p evs {})))))

(deftest acts-next-does-not-count-a-re-signature-as-a-step
  (let [p (proc [{:stage/id :open :guards []}
                 {:stage/id :done :after [:open] :stage/sticky? true
                  :guards [[:fact [:verdict]] [:signed-by :reviewer [:verdict]]
                           [:elapsed-since :ticket/create "PT48H"]]}])
        roles {:reviewer {:members ["seb"]}}
        evs (open-ticket 31 (assert-step [:verdict] :ok))
        reached (stage/effective-reached p evs now roles)
        blocks (explain/explain p evs now roles reached)]
    (is (some (comp seq :revisable) blocks) "the verdict is revisable")
    (is (= {:kind :nobody :waits-for [:time]} (acts p evs roles)))))

(deftest acts-next-takes-the-blocks-a-caller-holds
  (let [p (proc two-ends)
        evs (open-ticket 32)
        roles {:reviewer {:members ["vera"]} :author {:members ["al"]}}
        reached (stage/effective-reached p evs now roles)
        state (red/ticket-state evs)
        blocks (explain/explain p evs now roles reached state)
        calls (atom 0)]
    (with-redefs [explain/explain (fn [& _] (swap! calls inc) [])]
      (is (= :derived (:kind (next-lens/acts-next p evs now roles reached state blocks)))))
    (is (zero? @calls))))

(defn- reachable-sets
  "Every reached set a process can derive under prefix-closure of
  :after: each stage with its ancestors, and their unions in pairs."
  [process]
  (let [closed (for [s (:process/stages process)
                     :let [id (:stage/id s)]]
                 (conj (stage/ancestor-closure process id) id))]
    (distinct (concat closed (for [a closed b closed] (into a b))))))

(deftest a-declared-answer-is-waits-on
  (doseq [f ["test/tik/feature/feature-v2.edn" "test/tik/feature/feature-v1.edn"
             "processes/support-request.edn" "processes/tik-dev.edn"]
          :let [p (edn/read-string {:default (fn [_ v] v)} (slurp f))
                roles (:process/roles p {})]
          reached (reachable-sets p)
          :let [declared (next-lens/waits-on p reached roles)
                answer (next-lens/acts-next p [] now roles reached (red/ticket-state []) [])]]
    (when (and (seq declared) (not (stage/settled? p reached)))
      (is (= :declared (:kind answer)) (str f " " reached))
      (is (= (set (map (juxt :stage :role) declared))
             (set (for [{:keys [stage roles]} (:steps answer) r roles] [stage r])))
          (str f " " reached)))))

;; acts-next beside `tik explain --actor`

(defn- disagreements
  "Where acts-next names other actors than explain/for-actor shows a step
  to, as [stage actor why], for the stages on the way of a derived or
  nobody answer. A step on a fact the stage also wants signed by a role is
  allowed to be absent: explain shows it to everyone, acts-next to that
  role alone. A guard that must not hold, which explain shows to everyone
  too, is no step."
  [process events t roles]
  (let [reached (stage/effective-reached process events t roles)
        state (red/ticket-state events)
        blocks (explain/explain process events t roles reached state)
        {:keys [kind steps]} (next-lens/acts-next process events t roles reached state)
        way (@#'next-lens/settling-way process)
        step-of (into {} (map (juxt :stage identity)) steps)
        leaves (fn leaves [r] (if (= :alternatives (:reason r)) (mapcat leaves (apply concat (:options r))) [r]))]
    (when (#{:derived :nobody} kind)
      (vec (for [actor (into #{"outsider"} (mapcat :members) (vals roles))
                 {:keys [stage missing]} (explain/for-actor blocks roles actor)
                 :when (way stage)
                 :let [step (step-of stage)
                       named? (some #(some #{actor} (get-in roles [% :members])) (:roles step))
                       signed (@#'next-lens/signed-by-restrictions process stage)
                       mine (filter #(and (not= :must-not-hold (:reason %)) (explain/actionable-by? % roles actor))
                                    (mapcat leaves missing))
                       why (cond
                             (and named? (empty? mine)) :named-without-step
                             (and (seq mine) (nil? step)) :stage-without-step
                             (and (seq mine) (not named?) (not (:anyone? step))
                                  (not-every? (comp signed :path) mine)) :step-but-not-named)]
                 :when why]
             [stage actor why])))))

(defspec a-derived-answer-names-whom-explain-shows-a-step 100
  (prop/for-all [events ge/gen-events
                 t ge/gen-now]
    (= [] (or (disagreements ge/process events t ge/roles) []))))

(deftest a-new-ticket-of-every-definition-agrees-with-explain
  (doseq [^java.io.File f (mapcat #(.listFiles (java.io.File. ^String %)) ["processes" "test/tik/feature"])
          :when (re-matches #"(?!.*\.tests\.edn).*\.edn" (.getName f))
          :let [p (edn/read-string {:default (fn [_ v] v)} (slurp f))
                staffed (into {} (for [r (keys (:process/roles p))] [r {:members [(name r)]}]))]]
    (is (empty? (disagreements p [] now staffed)) (str f))))

(deftest acts-next-differs-from-explain-only-where-known
  (let [roles {:boss {:members ["bo"]}}
        answer (fn [guards & steps]
                 (let [p (assoc (proc [{:stage/id :open :guards []}
                                       {:stage/id :end :after [:open] :stage/sticky? true :guards guards}])
                                :process/facts {[:odd] [:fn 'odd?]})
                       evs (apply open-ticket 33 steps)
                       reached (stage/effective-reached p evs now roles)]
                   [(dissoc (acts p evs roles) :kind)
                    (boolean (seq (:missing (first (explain/for-actor (explain/explain p evs now roles reached)
                                                                      roles "al")))))]))
        step (fn [role vacant] {:steps [{:stage :end :roles [role] :vacant vacant :anyone? false}]})]
    (testing "a fact beside a signature over the same path: explain shows it to al, who is not the boss"
      (is (= [(step :boss []) true] (answer [[:fact [:ok]] [:signed-by :boss [:ok]]]))))
    (testing "a permanent reason: nobody holds the role, so explain offers it to nobody"
      (is (= [(step :empty [:empty]) false] (answer [[:signed-by :empty [:ok]]] (assert-step [:ok] 1)))))
    (testing "must-not-hold: explain shows it, no action answers it"
      (is (= [{:waits-for [:other]} true] (answer [[:not [:stage-reached :open]]]))))
    (testing "a schema tik does not evaluate: explain shows it, no action answers it"
      (is (= [{:waits-for [:other]} true] (answer [[:fact [:odd]]] (assert-step [:odd] 1)))))))

;; ------------------------------------------------------------ owed

(def ^:private feature (edn/read-string (slurp "test/tik/feature/feature-v2.edn")))
(def ^:private verifier "mac-mini-claude-verifier")
(def ^:private architect "mac-mini-claude-architect")

(defn- log-of
  "The linear log of the `steps` [actor path value], a second apart; a
  step without a path is a comment."
  [steps]
  (reduce (fn [evs [n [actor path value]]]
            (let [arg {:ticket ge/tid :actor actor :at (ge/at-sec n) :parents #{(:event/id (peek evs))}}]
              (conj evs (if path
                          (event/assert-fact (assoc arg :path path :value value))
                          (event/attach-artifact (assoc arg :path "comments/x" :hash "sha256-cafe"))))))
          [(event/create-ticket {:ticket ge/tid :actor "claude" :at ge/base :title "t" :process :feature})]
          (map vector (rest (range)) steps)))

(defn- owed
  "tik.next/owed after `steps`, as a server derives it."
  ([steps] (owed feature steps))
  ([process steps]
   (let [events (log-of steps) t (ge/at-sec 9999) roles (:process/roles process)
         reached (stage/effective-reached process events t roles)]
     (next-lens/owed process events (stage/stage-timeline process events roles t)
                     (next-lens/waits-on process reached roles)
                     (:actions (next-lens/contributions ge/tid process events t roles))))))

(def ^:private why "twenty characters or more")
(def ^:private hash-a (str "sha256-" (str/join (repeat 64 "a"))))
(def ^:private sha-a (str/join (repeat 40 "a")))
(def ^:private asked [[architect [:intent] "ten characters"] ["claude" [:kind] :feat]])
(def ^:private revise [[verifier [:idea :verdict] :revise] [verifier [:idea :review] why]])
(def ^:private to-maintainer [[architect [:objection :maintainer :kind] :needs-info]
                              [architect [:objection :maintainer :why] why]])
(def ^:private to-architect [[verifier [:objection :architect :kind] :plan-flaw]
                             [verifier [:objection :architect :why] why]])
(def ^:private planned
  (into asked [[verifier [:idea :verdict] :accept] [verifier [:idea :review] why]
               [architect [:plan :entry] (str ge/tid)] [architect [:plan :revision] hash-a]
               [architect [:plan :initial] hash-a] [architect [:plan :base] sha-a]
               ["github" [:plan :standing] :current] ["probe-mini" [:repo :class] :tooling]]))

(deftest an-answer-that-gives-a-waiting-role-a-step-changes-what-it-is-owed
  (doseq [[what role steps answer]
          [["the maintainer answers at idea-revise-requested" :architect
            (concat [["claude" [:intent] "ten characters"]] (rest asked) revise to-maintainer) ["seb" [:objection :maintainer :why] "the answer, long enough"]]
           ["the maintainer answers at plan-change" :architect
            (concat planned to-architect to-maintainer) ["seb" [:objection :maintainer :why] "the answer, long enough"]]
           ["the architect answers at tooling-approval-due" :verifier
            (concat planned to-architect) [architect [:objection :architect :why] "the answer, long enough"]]]
          :let [before (get (owed steps) role) after (get (owed (concat steps [answer])) role)]]
    (testing what
      (is (some? before))
      (is (= (:stages before) (:stages after)))
      (is (not= before after)))))

(deftest only-what-a-role-works-from-changes-what-it-is-owed
  (let [steps (concat asked revise [[architect [:intent] "a second intent"]])
        row #(get (owed (concat steps %)) :verifier)
        before (row [])]
    (is (= [:idea-revised] (:stages before)))
    (testing "the same input again, by the actor who gave it"
      (let [after (row [[architect [:intent] "a third intent"]])]
        (is (= (dissoc before :inputs) (dissoc after :inputs)))
        (is (= #{architect} (set (for [[k v] (:inputs after) :when (not= v (get (:inputs before) k))] k)))
            "no other signer's digest moves")))
    (is (= before (row [["seb"]])) "a comment")
    (is (= before (row [["seb" [:unread] 1]])) "a fact no counted guard reads")))

(def ^:private drafting
  "A draft waits on the verifier until it is pushed and again once the
  bridge says a push is due."
  {:process/id :drafting :process/version 1 :process/guard-vocab 2
   :process/roles {:verifier {:members ["v"]} :bridge {:members ["b"]}}
   :process/facts {[:check] :any [:pushed] :any [:verdict] :any}
   :process/stages [{:stage/id :drafted :waits-on :verifier :guards [[:fact [:check]]]}
                    {:stage/id :revised :after [:drafted] :waits-on :bridge :guards [[:fact= [:pushed] :yes]]}
                    {:stage/id :verified :after [:drafted] :stage/sticky? true
                     :guards [[:signed-by :verifier [:verdict]]]}]})

(deftest a-return-to-a-role-differs-in-since-alone
  (let [steps [["c" [:check] :ok] ["w" [:pushed] :yes] ["b" [:pushed] :due]]
        [before away back] (map #(owed drafting (take % steps)) [1 2 3])]
    (is (= [[:verified [:set [:verdict]]]] (get-in before [:verifier :steps])))
    (is (= [:bridge] (keys away)))
    (is (= (dissoc (:verifier before) :since) (dissoc (:verifier back) :since)))
    (is (= {:drafted (:event/id (last (log-of steps)))} (get-in back [:verifier :since])))
    (is (not= (:since (:verifier before)) (:since (:verifier back))))))

(deftest a-stage-time-alone-made-current-has-no-since
  (let [p (assoc-in drafting [:process/stages 0 :guards] [[:elapsed-since :ticket/create "PT1H"]])]
    (is (= {:drafted nil} (get-in (owed p []) [:verifier :since])))))

(def ^:private gen-feature-steps
  "Steps of the feature process by actors who may take them, mostly the
  ones that move a ticket."
  (gen/vector
   (gen/one-of [(gen/elements (vec (concat planned revise to-maintainer to-architect
                                           [["seb" [:objection :maintainer :why] "the answer, long enough"]
                                            [architect [:objection :architect :why] "the answer, long enough"]
                                            ["claude-mini" [:needs :from] :architect] ["claude-mini" [:needs :what] why]
                                            [architect [:needs :what] why] ["github" [:plan :standing] :behind]
                                            [verifier [:plan :initial] hash-a] ["seb"]])))
                (gen/fmap (fn [[a p v]] [a p v])
                          (gen/tuple (gen/elements [architect verifier "seb" "claude"])
                                     (gen/elements [[:intent] [:idea :verdict] [:repo :class] [:unread]])
                                     (gen/elements [:accept :revise :reject :tooling "ten characters"])))])
   1 14))

(defspec a-new-step-or-a-return-always-changes-what-a-role-is-owed 40
  (prop/for-all [steps gen-feature-steps]
    (let [rows (mapv #(owed (take % (concat asked steps))) (range (+ 3 (count steps))))]
      (every? true?
              (for [i (range (count rows)) j (range (inc i) (count rows))
                    [role before] (nth rows i)
                    :let [after (get (nth rows j) role)]
                    :when after
                    :let [stages (fn [k] (set (:stages (get (nth rows k) role))))
                          new-step? (some (complement (set (:steps before))) (:steps after))
                          returned? (some (fn [s] (and (contains? (stages j) s)
                                                       (some #(not (contains? (stages %) s)) (range i j))))
                                          (:stages before))]
                    :when (or new-step? returned?)]
                (not= before after))))))

(def ^:private gen-guard
  (gen/recursive-gen
   #(gen/one-of [(gen/fmap (partial into [:and]) (gen/vector % 1 3))
                 (gen/fmap (partial into [:or]) (gen/vector % 1 3))
                 (gen/fmap (fn [g] [:not g]) %)])
   (gen/let [p (gen/elements ge/paths) q (gen/elements ge/paths)]
     (gen/elements [[:fact p] [:fact= p :billing] [:signed-by :billing p] [:different-person p q]
                    [:artifact (str "repro/" (name (first p)))] [:attested-within :ok "PT1H"]
                    [:stage-reached :new] [:elapsed-since :ticket/create "PT5M"] [:malli [:map]]]))))

(defspec an-event-no-read-names-leaves-a-guard-as-it-was 200
  (prop/for-all [guard gen-guard
                 before (gen/vector ge/gen-op 0 8)
                 after (gen/vector ge/gen-op 1 3)]
    (let [events (ge/ops->events (concat before after))
          n (inc (count before))
          verdict (fn [evs] (guard/eval-guard guard {:state (red/ticket-state evs) :process ge/process
                                                     :now (ge/at-sec 400) :reached #{:new} :roles ge/roles}))]
      (or (some #(@#'next-lens/touches? (guard/reads guard) %) (drop n events))
          (= (:satisfied? (verdict (take n events))) (:satisfied? (verdict events)))))))
