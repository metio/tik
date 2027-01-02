;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatch-policy-test
  "The laws of tik.dispatch-policy over generated event logs: nobody
  outside the steering role changes a policy to another one, every named
  repair restores what was in force, a repair that stops half way widens
  nothing, and the layers decide field by field."
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.dag :as dag]
            [tik.dispatch-policy :as dp]
            [tik.event :as event]
            [tik.next :as next-lens]
            [tik.rank :as rank]
            [tik.reduce :as red])
  (:import (java.time Duration Instant)
           (java.util UUID)))

(def ^:private definition (edn/read-string (slurp "processes/dispatch-policy.edn")))
(def ^:private ^Instant base (Instant/parse "2026-12-26T12:00:00Z"))
(defn- days ^Instant [n] (.plus base (Duration/ofDays n)))
(def ^:private every-id (UUID/fromString "00000000-7c1a-4000-8000-000000000000"))
(def ^:private worker-id (UUID/fromString "11111111-7c1a-4000-8000-000000000000"))
(def ^:private other-id (UUID/fromString "22222222-7c1a-4000-8000-000000000000"))
(def ^:private task "33333333-7c1a-4000-8000-000000000000")

(def ^:private roles {:supervisor {:members ["steers" "steers-too"]}})
(def ^:private known {:stages #{"approved" "planned"} :processes #{"feature"} :roles #{"worker" "verifier"}})

;; ------------------------------------------------------------ logs

(defn- step
  "`events` of ticket `id` with the operation [actor op path value] as one
  more event, a minute after the last. It has seen every head, or with op
  :fork only the event before the last."
  [id events [actor op path value]]
  (let [at (.plus ^Instant (:event/at (peek events)) (Duration/ofMinutes 1))
        seen (if (and (= :fork op) (< 1 (count events))) #{(:event/id (peek (pop events)))} (dag/heads events))
        m {:ticket id :actor actor :at at :parents seen :path path}]
    (conj events (case op
                   (:set :fork) (event/assert-fact (assoc m :value value))
                   :retract (event/retract-fact (assoc m :reason "no"))
                   :dispute (event/dispute-fact (assoc m :reason "no"))))))

(defn- log [id & ops]
  (reduce (partial step id)
          [(event/create-ticket {:ticket id :actor "anyone" :at base :title "p" :process :dispatch-policy})]
          ops))

(defn- view [[id events]] {:ticket id :dispatch (dp/dispatch-of (red/ticket-state events))})

(defn- policy
  ([logs role now] (policy logs role now {}))
  ([logs role now {:keys [roles definition extra] :or {roles roles definition definition}}]
   (dp/policy {:tickets (into (mapv view logs) extra)
               :steering (dp/steering definition roles)
               :known known}
              role now)))

(defn- in-force
  "What of the policy binds the dispatcher."
  [p]
  (select-keys p [:state :order :turns :fields]))

(def ^:private common {:slots 6 :limit 5 :holds-new [:worker] :stage-roles [[:conflicting :resolver]] :own-policies [:worker]})
(defn- every-log [standing & ops]
  (apply log every-id ["steers" :set dp/standing-path standing] ["steers" :set dp/role-path :every-role] ops))
(defn- worker-log [standing & ops]
  (apply log worker-id ["steers" :set dp/standing-path standing] ["steers" :set dp/role-path :worker] ops))
(defn- request [& {:as m}] (merge {:ticket task :note "the release waits" :at base :until (days 3)} m))

(def ^:private start
  {every-id (every-log common)
   worker-id (worker-log {:slots 1 :where ["process=feature"]}
                         ["steers" :set dp/override-path {:slots 2 :until (days 5)}]
                         ["steers" :set dp/first-path [(request)]])})

(def ^:private gen-value
  {dp/role-path (gen/elements [:worker :every-role :none :retired :verifier "worker"])
   dp/standing-path (gen/elements [{:slots 50} {} :retired :repairing {:slots 1 :where ["process=feature"]} "x" {:slots -1}])
   dp/override-path (gen/elements [{:slots 50 :until (days 20)} {:until base} {:slots 50} :retired :repairing {:slots 2 :until (days 5)}])
   dp/first-path (gen/elements [[] [(request :note "mine")] :retired "x"])})

(defn- gen-op [actor]
  (gen/let [path (gen/elements dp/paths)
            op (gen/frequency [[5 (gen/return :set)] [2 (gen/return :retract)] [2 (gen/return :dispute)] [2 (gen/return :fork)]])
            value (gen-value path)
            id (gen/elements [every-id worker-id])]
    [id [actor op path value]]))

(defn- play [logs ops] (reduce (fn [m [id op]] (update m id #(step id % op))) logs ops))

;; ------------------------------------------------------------ outsiders

(defspec an_outsider_changes_no_policy_to_another_one 300
  (prop/for-all [ops (gen/vector (gen-op "outsider") 1 6)
                 day (gen/elements [0 1 6 25])]
    (let [now (days day)
          before (policy start :worker now)
          after (policy (play start ops) :worker now)]
      (or (= :broken (:state after))
          (and (= (in-force before) (in-force after))
               (contains? #{[] (:requests before)} (:requests after)))))))

(deftest a_strangers_ticket_stops_nothing_and_a_listed_role_ignores_it
  (let [strange {other-id (log other-id ["outsider" :set dp/standing-path {:slots 50}] ["outsider" :set dp/role-path :worker])}]
    (is (= (policy start :worker (days 1)) (policy (merge start strange) :worker (days 1))))
    (testing "an unlisted role without a ticket of its own is warned"
      (let [logs (assoc strange every-id (every-log (dissoc common :own-policies)))
            p (policy logs :worker (days 1))]
        (is (= :in-force (:state p)))
        (is (= 6 (get-in p [:fields :slots :value])))
        (is (= [{:ticket other-id :role :worker :by "outsider"}] (:unclaimed p)))))))

;; ------------------------------------------------------------ repair

(defn- offered?
  "Does the frontier of a policy ticket with `events` admit a write of
  `path` by `actor`, which a gate asks before it takes one?"
  [id events path actor]
  (let [{:keys [actions]} (next-lens/contributions id definition events (.plus ^Instant (:event/at (peek events)) (Duration/ofSeconds 1)) roles)]
    (boolean (some #(and (= [:set path] (:action %)) (next-lens/admissible? % actor)) actions))))

(defn- writes-of
  "What the repairs named for `role`'s policy ticket `id` sign."
  [logs id role]
  (let [dispatch (:dispatch (view [id (logs id)]))
        members #{"steers" "steers-too"}
        damaged (dp/ticket-damage members role (view [id (logs id)]))]
    (into (dp/repair members role dispatch)
          (mapcat (fn [{:keys [layer repair]}]
                    (when (str/includes? (str repair) " policy end")
                      (dp/writes-for dispatch [:dispatch (second layer)] {:until base}))))
          damaged)))

(defn- repaired
  "`logs` after the first `n` writes of every named repair, each offered to
  a gated member when it is signed."
  [logs n]
  (reduce (fn [logs [id {:keys [path value]}]]
            (let [events (logs id)]
              (assert (offered? id events path "steers") (pr-str path value))
              (update logs id #(step id % ["steers" :set path value]))))
          logs
          (take n (concat (for [w (writes-of logs every-id :every-role)] [every-id w])
                          (for [w (writes-of logs worker-id :worker)] [worker-id w])))))

(def ^:private gen-damage
  "Writes by an outsider, and values a member signed that nobody can read."
  (gen/vector (gen/one-of [(gen-op "outsider") (gen-op "outsider")
                           (gen/let [id (gen/elements [every-id worker-id])
                                     [path value] (gen/elements [[dp/standing-path {:slots 99}] [dp/override-path {:slots 1}]
                                                                 [dp/standing-path {:colour ["x"]}]])]
                             [id ["steers-too" :set path value]])])
              1 6))

(defspec the_named_repair_restores_the_policy 150
  (prop/for-all [ops gen-damage]
    (let [now (days 1)
          before (policy start :worker now)
          after (policy (repaired (play start ops) 100) :worker now)
          values #(-> (in-force %) (update :fields update-vals :value))]
      (= (values before) (values after)))))

(deftest the_repair_of_a_dispute_below_a_retraction
  (let [logs (play start [[worker-id ["outsider" :dispute dp/standing-path]] [worker-id ["outsider" :retract dp/standing-path]]])
        p (policy logs :worker (days 1))]
    (is (= [[:worker :standing] :retracted "tik dispatch policy repair --role worker"]
           ((juxt :layer :cause :repair) (first (:broken p)))))
    (is (= [:repairing {:slots 1 :where ["process=feature"]}] (map :value (writes-of logs worker-id :worker))))
    (is (= :in-force (:state (policy (repaired logs 2) :worker (days 1)))))))

(deftest a_repair_of_the_role_fact_that_stops_is_still_broken
  (let [logs (play start [[worker-id ["outsider" :dispute dp/role-path]]])
        state (fn [n] (let [p (policy (repaired logs n) :worker (days 1))] [(:state p) (mapv (juxt :layer :cause) (:broken p))]))]
    (is (= [:none :worker] (map :value (writes-of logs worker-id :worker))))
    (is (= [:broken [[[:worker :role] :repairing]]] (state 1)))
    (is (= [:in-force []] (state 2)))))

(defspec a_repair_that_stops_widens_nothing_and_can_be_repeated 50
  (prop/for-all [ops gen-damage
                 n (gen/choose 0 6)]
    (let [logs (play start ops)
          whole (+ (count (writes-of logs every-id :every-role)) (count (writes-of logs worker-id :worker)))
          stopped (repaired logs n)
          values #(-> (in-force %) (update :fields update-vals :value))]
      (and (or (<= whole n)
               (every? #(= :broken (:state (policy stopped :worker (days %)))) [1 6 40 400]))
           (= (values (policy (repaired logs 100) :worker (days 1)))
              (values (policy (repaired stopped 100) :worker (days 1))))))))

;; ------------------------------------------------------------ the layers

(def ^:private gen-fields
  (gen/fmap #(into {} (remove (comp nil? val)) %)
            (gen/hash-map :slots (gen/elements [nil 0 3 7])
                          :limit (gen/elements [nil :none 0 5])
                          :holds-new (gen/elements [nil :none [:worker]])
                          :order (gen/elements [nil :finish-first :oldest-first {:preset :finish-first :oldest-after "P1D"}
                                                {:keys [:blocks-others :waited]}])
                          :where (gen/elements [nil :all ["process=feature"]])
                          :last (gen/elements [nil :none ["stage=planned"]]))))
(def ^:private gen-common
  (gen/let [fields gen-fields
            more (gen/hash-map :stage-roles (gen/elements [nil :none [[:conflicting :resolver]]])
                               :begun (gen/elements [nil [:started]]) :group (gen/elements [nil [:project]]))]
    (into fields (remove (comp nil? val)) more)))

(defspec the_layers_decide_field_by_field 300
  (prop/for-all [[common over-common] (gen/tuple gen-common gen-common)
                 [standing over] (gen/tuple gen-fields gen-fields)
                 [until-common until] (gen/tuple (gen/elements [1 9]) (gen/elements [1 9]))]
    (let [now (days 5)
          p (policy {every-id (every-log common ["steers" :set dp/override-path (assoc over-common :until (days until-common))])
                     worker-id (worker-log standing ["steers" :set dp/override-path (assoc over :until (days until))])}
                    :worker now)
          expected (merge dp/defaults common standing
                          (when (= 9 until-common) over-common) (when (= 9 until) over))]
      (and (= :in-force (:state p))
           (= expected (update-vals (:fields p) :value))
           (= (rank/check-order (:order p)) (rank/check-order (dp/compose expected)))
           (= (count (filter #{1} [until-common until])) (count (filter #(= :expired (:note %)) (:notes p))))))))

(deftest a_standing_value_set_during_an_override_shows_after_it
  (let [logs (play start [[worker-id ["steers" :set dp/standing-path {:slots 4}]]])]
    (is (= {:value 2 :from [:worker :override] :by "steers"} (get-in (policy logs :worker (days 1)) [:fields :slots])))
    (let [later (policy logs :worker (days 6))]
      (is (= {:value 4 :from [:worker :standing] :by "steers"} (get-in later [:fields :slots])))
      (is (= [{:note :expired :layer [:worker :override] :until (days 5)}] (:notes later))))))

(defspec an_override_of_the_order_leaves_the_other_fields_alone 100
  (prop/for-all [common gen-common, order (gen/elements [:finish-first :oldest-first {:keys [:waited]}])]
    (let [others #(select-keys (:order %) [:limit :holds-new :stage-roles :begun :group])
          base-log (every-log common)
          p (policy {every-id base-log} :worker (days 1))
          q (policy {every-id (step every-id base-log ["steers" :set dp/override-path {:order order :until (days 2)}])} :worker (days 1))]
      (and (rank/check-order (:order q)) (= (others p) (others q))))))

;; ------------------------------------------------------------ membership

(deftest a_member_who_leaves
  (let [left {:supervisor {:members ["steers-too"]}}
        common-too (fn [fields] (log every-id ["steers-too" :set dp/standing-path fields] ["steers-too" :set dp/role-path :every-role]))]
    (testing "a listed role stops"
      (let [p (policy (assoc start every-id (common-too common)) :worker (days 1) {:roles left})]
        (is (= [:broken :no-policy-of-its-own] [(:state p) (:cause (first (:broken p)))]))))
    (testing "an unlisted one falls back with a warning that names the signer"
      (let [p (policy (assoc start every-id (common-too (dissoc common :own-policies))) :worker (days 1) {:roles left})]
        (is (= :in-force (:state p)))
        (is (= [{:ticket worker-id :role :worker :by "steers"}] (:unclaimed p)))))
    (testing "a ticket another member also wrote is broken, whether the role is listed or not"
      (let [logs (-> (play start [[worker-id ["steers-too" :set dp/first-path []]]])
                     (assoc every-id (common-too (dissoc common :own-policies))))]
        (is (= #{:foreign} (set (map :cause (:broken (policy logs :worker (days 1) {:roles left}))))))))))

(deftest without_a_policy_for_every_role_nothing_is_in_force
  (let [own (select-keys start [worker-id])
        retire (for [path [dp/standing-path dp/override-path dp/first-path dp/role-path]] [every-id ["steers" :set path :retired]])]
    (doseq [[label p] {"never minted" (policy own :worker (days 1))
                       "retired" (policy (play start retire) :worker (days 1))
                       "its only signer gone" (policy (assoc own every-id (log every-id ["gone" :set dp/standing-path {}] ["gone" :set dp/role-path :every-role]))
                                                      :worker (days 1))}]
      (testing label
        (is (= [:missing :declared] ((juxt :state :turns) p)))))
    (testing "an empty one is enough"
      (is (= :in-force (:state (policy (assoc own every-id (every-log {})) :worker (days 1))))))))

(deftest tickets_that_hold_no_single_policy
  (let [cause (fn [logs] (let [p (policy logs :worker (days 1))] [(:state p) (set (map :cause (:broken p)))]))
        retire (fn [actor paths] (for [path paths] [worker-id [actor :set path :retired]]))
        all [dp/standing-path dp/override-path dp/first-path dp/role-path]
        unlisted (assoc start every-id (every-log (dissoc common :own-policies)))]
    (is (= [:broken #{:doubled}]
           (cause (assoc start other-id (log other-id ["steers" :set dp/standing-path {}] ["steers" :set dp/role-path :worker])))))
    (is (= [:broken #{:two-roles}] (cause (play start [[worker-id ["steers" :set dp/role-path :verifier]]]))))
    (is (= [:broken #{:no-standing}] (cause (assoc start worker-id (log worker-id ["steers" :set dp/role-path :worker])))))
    (doseq [n [1 2 3]]
      (is (= [:broken #{:half-retired}] (cause (play start (retire "steers" (take n all)))))))
    (testing "a retired ticket stays retired whatever an outsider writes"
      (let [retired (play unlisted (retire "steers" all))]
        (is (= [:in-force #{}] (cause retired)))
        (is (= [:in-force #{}] (cause (play retired [[worker-id ["outsider" :set dp/role-path :worker]]
                                                     [worker-id ["outsider" :set dp/standing-path {:slots 50}]]
                                                     [worker-id ["outsider" :dispute dp/role-path]]]))))))
    (testing "a member can retire a ticket on which an outsider wrote :retired"
      (let [logs (play unlisted (retire "outsider" all))
            todo (dp/retirement #{"steers"} (:dispatch (view [worker-id (logs worker-id)])))]
        (is (= all todo))
        (is (= [:in-force #{}]
               (cause (reduce (fn [logs path]
                                (is (offered? worker-id (logs worker-id) path "steers"))
                                (play logs [[worker-id ["steers" :set path :retired]]]))
                              logs todo))))))
    (testing "two concurrent writes are broken, and one more settles them"
      (let [forked (play start [[worker-id ["steers" :set dp/standing-path {:slots 3}]]
                                [worker-id ["steers-too" :fork dp/standing-path {:slots 4}]]])]
        (is (= [:broken #{:conflicted}] (cause forked)))
        (is (= [:in-force #{}] (cause (play forked [[worker-id ["steers" :set dp/standing-path {:slots 3}]]]))))))))

(deftest the_steering_role_is_the_one_of_the_named_definition
  (let [widened (assoc (assoc roles :worker {:members ["outsider"]}) :x {:members []})]
    (is (= {:role :supervisor :members #{"steers" "steers-too"}} (dp/steering definition widened)))
    (is (= {:problem :no-definition} (dp/steering nil roles)))
    (is (= {:problem :no-steering-role} (dp/steering {:process/stages [{:stage/id :a :guards [[:fact dp/standing-path]]}]} roles)))
    (let [p (dp/policy {:tickets (mapv view start) :steering {:problem :no-definition} :known known} :worker (days 1))]
      (is (= [:missing [{:note :no-definition}]] ((juxt :state :notes) p))))))

;; ------------------------------------------------------------ the bounds

(def ^:private far-future (Instant/parse "+999999999-12-31T23:59:59Z"))
(def ^:private far-past Instant/MIN)

(deftest an_instant_out_of_range_breaks_the_policy_and_is_ended
  (let [logs (play start [[every-id ["steers" :set dp/override-path {:slots 1 :until far-future}]]])
        p (policy logs :worker (days 1))]
    (is (= [:broken [[:every-role :override] :unreadable "tik dispatch policy end --role every-role"]]
           [(:state p) ((juxt :layer :cause :repair) (first (:broken p)))]))
    (is (= :in-force (:state (policy (repaired logs 100) :worker (days 1)))))))

(deftest the_fields_after_a_write
  (let [with (fn [logs kind value kinds]
               (select-keys (dp/fields-with {:tickets (mapv view logs) :steering (dp/steering definition roles)}
                                            :worker kind value (days 1) kinds)
                            [:slots :where :limit]))
        both #{:standing :override}]
    (is (= {:slots 2 :where :all :limit 5} (with start :standing {} both)) "a field the record lacks is gone")
    (is (= {:slots 2 :where ["process=x"] :limit 5} (with start :standing {:where ["process=x"] :slots 9} both)) "the override stands above it")
    (is (= {:slots 9 :where :all :limit 5} (with start :standing {:slots 9} #{:standing})))
    (is (= {:slots 1 :where ["process=feature"] :limit 5} (with start :override {} both)))
    (testing "the sound layers of a damaged ticket count, and no other"
      (let [damaged (play start [[worker-id ["outsider" :set dp/override-path {:slots 50 :until (days 5)}]]])]
        (is (= {:slots 3 :where :all :limit 5} (with damaged :standing {:slots 3} both)))
        (is (= {:slots 1 :where ["process=feature"] :limit 5} (with damaged :override {} both)))))))

(deftest every_bound_refuses
  (let [bad (fn [role kind value] (mapv :field (dp/record-problems role kind value base)))
        standing #(bad :every-role :standing %)]
    (doseq [[field values] {:where [[] :none "stage=:a" [""] ["a=b"] ["not"] (vec (repeat 11 "a")) [(str/join (repeat 501 "a"))]]
                            :last [[] :all ["x=y"]]
                            :order [:newest {} {:keys []} {:limit 1 :preset :finish-first} {:holds-new [:worker] :preset :finish-first}
                                    {:stage-roles [] :preset :finish-first} {:begun [:x] :keys [:waited]} {:group [:x] :keys [:waited]} "finish-first"]
                            :limit [-1 101 "5" nil] :holds-new [[] ["worker"] (vec (repeat 21 :a))] :slots [-1 51 :none 1.5]
                            :stage-roles [[] [[:a]] [[:a :b :c]] [["a" :b]]] :begun [[] :pr ["pr"]] :group [[]] :own-policies [[] ["worker"]]
                            :speed [1]}
            v values]
      (is (= [field] (standing {field v})) (pr-str field v)))
    (doseq [field [:stage-roles :begun :group :own-policies]]
      (is (= [field] (bad :worker :standing {field [:a]}))))
    (is (= [] (standing {:where :all :last :none :order {:keys [:waited]} :limit 0 :holds-new :none :slots 50
                         :stage-roles [[:a :b]] :begun [:x] :group [:y] :own-policies :none})))
    (testing "an override ends within 31 days, as an instant"
      (is (= [:until] (bad :worker :override {})))
      (is (= [:until] (bad :worker :override {:until "2027-01-01T00:00:00Z"})))
      (is (= [:until] (bad :worker :override {:until (.plusMillis (days 31) 1)})))
      (is (= [] (bad :worker :override {:until (days 31)})))
      (doseq [far [far-future far-past]]
        (is (= [:until] (bad :worker :override {:until far})))
        (is (= [nil] (mapv :field (dp/record-problems :worker :standing {} far))))))
    (is (= [:until] (bad :worker :standing {:until (days 3)})))
    (is (= [nil] (bad :worker :standing [])))))

(deftest every_bound_of_a_request_refuses
  (is (nil? (dp/request-problem [] base)))
  (is (nil? (dp/request-problem [(request :until (days 7))] base)))
  (doseq [v [{} [1] [(dissoc (request) :note)] [(request :extra 1)] [(request :ticket "3333")] [(request :note " ")]
             [(request :note (str/join (repeat 501 "a")))] [(request :until "soon")] [(request :at (days 1) :until (days 2))]
             [(request :until (.plusMillis (days 7) 1))] [(request) (request :note "twice")]
             [(request :until far-future)] [(request :at far-past)]]]
    (is (string? (dp/request-problem v base)) (pr-str v)))
  (is (string? (dp/request-problem [] far-future)))
  (testing "20 requests are a list, 21 are not"
    (let [n-requests (fn [n] (mapv #(request :ticket (UUID. 0 %)) (range n)))]
      (is (nil? (dp/request-problem (n-requests 20) base)))
      (is (= "holds more than 20 requests" (dp/request-problem (n-requests 21) base))))))

(deftest names_the_store_does_not_have
  (let [names (fn [record] (mapv (juxt :field :name) (dp/name-problems record known)))]
    (is (= [[:where "landed"]] (names {:where ["stage=:landed"]})))
    (is (= [[:where "chore"] [:last "reviewer"] [:last "or"]]
           (names {:where ["not process=chore"] :last ["acts-next=:reviewer or stage=:planned"]})))
    (is (= [] (names {:where ["process=feature and stage=approved waits-on=:worker acts-next=vera fact:repo=tik"] :last :none}))))
  (testing "read, an unknown name is a warning"
    (let [p (policy {every-id (every-log {:where ["stage=:landed"]})} :worker (days 1))]
      (is (= [:in-force [[:unknown-name "landed"]]] [(:state p) (map (juxt :note :name) (:notes p))]))))
  (testing "a limit without the roles it holds is one too"
    (is (= [:limit-holds-nothing] (map :note (:notes (policy {every-id (every-log {:limit 5})} :worker (days 1))))))))

(deftest a_policy_ticket_that_does_not_derive
  (let [broken-view (fn [[id events]] {:ticket id :error "no definition"
                                       :dispatch (dissoc (:dispatch (view [id events])) :status)})
        unlisted (every-log (dissoc common :own-policies))
        answer (fn [every extra] (policy {every-id every} :worker (days 1) {:extra extra}))]
    (doseq [every [(every-log common) unlisted]]
      (is (= [:broken :underivable] ((juxt :state (comp :cause first :broken)) (answer every [(broken-view (find start worker-id))])))))
    (testing "one whose log cannot be read stops a listed role and warns any other"
      (let [lost {:ticket worker-id :error "unreadable"}]
        (is (= [:broken :no-policy-of-its-own] ((juxt :state (comp :cause first :broken)) (answer (every-log common) [lost]))))
        (let [p (answer unlisted [lost])]
          (is (= [:in-force [{:note :unread-ticket :ticket worker-id :error "unreadable"}]] ((juxt :state :notes) p))))))))

(deftest requests_carry_their_signer
  (let [second-request (request :ticket "44444444-7c1a-4000-8000-000000000000" :at (days 0) :until (days 1))
        logs (play start [[worker-id ["steers-too" :set dp/first-path [(request) second-request]]]])]
    (is (= [["steers" false] ["steers-too" true]]
           (map (juxt :by :expired?) (:requests (policy logs :worker (days 2))))))
    (testing "a damaged list is left out and named, and the role goes on"
      (let [p (policy (play logs [[worker-id ["outsider" :set dp/first-path []]]]) :worker (days 1))]
        (is (= [:in-force [] [[:requests-broken :foreign "outsider"]]]
               [(:state p) (:requests p) (map (juxt :note :cause :by) (:notes p))]))))))
