;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatch-plan-test
  "The laws of tik.dispatch-plan/decide over generated boards, sessions,
  policies and readings, judged by the real tik.rank: nothing exceeds the
  slots or a repository's limit, everything has one place with a reason,
  and no policy ends a session its ticket does not end."
  (:require [clojure.set :as set]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.dispatch-plan :as plan]
            [tik.dispatch-policy :as dp])
  (:import (java.time Duration Instant)
           (java.util UUID)))

(def ^:private ^Instant now (Instant/parse "2026-12-26T12:00:00Z"))
(defn- hours-ago ^Instant [h] (.minus now (Duration/ofHours h)))
(defn- id-of [n] (UUID/fromString (format "%08x-7c1a-4000-8000-000000000000" (bit-and 0xffffffff (* 0x11111111 (long n))))))

;; ------------------------------------------------------------ builders

(def ^:private stage-roles [[:conflicting :resolver] [:changes-requested :worker]])

(defn- ticket
  "Ticket `n`, whose turn is that of `roles` by `source`, since `hours`."
  [n {:keys [source roles begun? group hours upstreams process] :or {source :declared roles [:worker] hours 1 process :a}}]
  (let [role (first roles)
        {:keys [current acts-next waits-on open]}
        (case source
          :declared {:current #{:todo} :waits-on (set roles) :open #{}
                     :acts-next {:kind :declared :steps [{:stage :todo :roles (vec roles)}]}}
          :stage {:current #{(if (= :resolver role) :conflicting :changes-requested)} :waits-on #{} :open #{:merged}
                  :acts-next {:kind :derived :steps [{:stage :merged :roles [:verifier]}]}}
          :derived {:current #{:planned} :waits-on #{} :open #{:proposed}
                    :acts-next {:kind :derived :steps [{:stage :proposed :roles (vec roles)}]}}
          :none {:current #{:planned} :waits-on #{} :open #{} :acts-next {:kind :nobody :waits-for [:time]}})]
    {:ticket (id-of n) :title (str "t" n) :current current :acts-next acts-next :heads [(str "head-" n)] :process process
     :trail [{:at (hours-ago 1000) :current #{:new} :waits-on #{:maintainer} :open #{}}
             {:at (hours-ago hours) :current current :waits-on waits-on :open open}]
     :facts (cond-> {} begun? (assoc [:pr :url] "https://x/1") group (assoc [:repo] group))
     :blocked-by (mapv id-of upstreams)}))

(defn- board [& specs] {:tickets (vec (map-indexed ticket specs)) :settled [] :unread []})

(defn- policy
  ([fields] (policy fields :in-force))
  ([fields state & {:keys [requests turns] :or {turns :all}}]
   {:state state :turns turns :notes [] :broken [] :unclaimed []
    :fields (update-vals (merge dp/defaults {:stage-roles stage-roles} fields) #(hash-map :value % :from [:worker :standing]))
    :order (dp/compose (merge {:stage-roles stage-roles} fields))
    :requests (vec requests)}))

(defn- request [n & {:as m}]
  (merge {:ticket (id-of n) :note "the release waits" :by "steers" :at (hours-ago 0) :until (.plus now (Duration/ofHours 8)) :expired? false} m))

(defn- session [n state & {:as m}]
  (let [[state status] (case state :busy ["working" "busy"] :idle ["working" "idle"] [(name state) nil])]
    (merge {:ticket (id-of n) :id (str "s" n) :state state :started {:heads ["an older head"]}}
           (when status {:status status}) m)))

(defn- decide [board policy readings & [role]]
  (plan/decide board policy (plan/check-readings (into {} (remove (comp nil? val)) readings)) (or role :worker) now))

(defn- places
  "{ticket [list why]} of an answer: where each ticket stands."
  [answer]
  (into {} (for [place [:continue :start :next :end :keep :held]
                 {:keys [ticket why because]} (place answer)]
             [ticket [place (or (:reason because) why)]])))
(defn- place-of [answer n] (get (places answer) (id-of n)))
(defn- tickets-in [answer place] (mapv :ticket (place answer)))

;; ------------------------------------------------------------ generated scenes

(def ^:private gen-scene
  (gen/let [specs (gen/vector (gen/hash-map :source (gen/elements [:declared :declared :stage :derived :none])
                                            :roles (gen/elements [[:worker] [:worker] [:worker] [:resolver] [:worker :resolver]])
                                            :begun? gen/boolean
                                            :group (gen/elements ["a" "a" "b" nil])
                                            :hours (gen/elements [0 1 5 47 49 90])
                                            :process (gen/elements [:a :a :b])
                                            :upstreams (gen/frequency [[6 (gen/return [])] [1 (gen/vector (gen/choose 0 9) 1)]]))
                              1 10)
            sessions (gen/vector (gen/tuple (gen/elements [nil nil :busy :idle :blocked :done :stopped :failed])
                                            (gen/hash-map :started (gen/elements [:moved :moved :same :none :asked]) :process gen/boolean))
                                 (count specs))
            requested (gen/vector (gen/elements [false false true]) (count specs))
            settled (gen/vector (gen/elements [false false false false true]) (count specs))
            fields (gen/hash-map :slots (gen/elements [0 1 2 3 5])
                                 :limit (gen/elements [:none 1 2 3])
                                 :holds-new (gen/elements [:none [:worker]])
                                 :order (gen/elements [:finish-first :oldest-first])
                                 :where (gen/elements [:all ["process=a"]])
                                 :last (gen/elements [:none ["process=b"] ["process=a"]]))
            readings (gen/hash-map :cap (gen/choose 0 4)
                                   :open (gen/frequency [[1 (gen/return nil)] [6 (gen/map (gen/elements ["a" "b"]) (gen/choose 0 3))]])
                                   :unstartable (gen/elements [{} {} {(id-of 1) "archived"}])
                                   :restart (gen/elements [[] [] [(id-of 0)]]))]
    (let [ids (range (count specs))
          at (hours-ago 0)]
      {:board (let [tickets (map-indexed ticket specs)]
                {:tickets (vec (keep (fn [[t s?]] (when-not s? t)) (map vector tickets settled)))
                 :settled (vec (keep (fn [[t s?]] (when s? (:ticket t))) (map vector tickets settled)))
                 :unread []})
       :fields fields
       :requests (vec (for [[n r?] (map vector ids requested) :when r?] (request n :at at)))
       :readings (-> readings
                     (assoc :sessions
                            (vec (for [[n [state {:keys [started process]}]] (map vector ids sessions) :when state]
                                   (session n state :process process
                                            :started (case started
                                                       :moved {:heads ["an older head"]} :same {:heads [(str "head-" n)]} :none nil
                                                       :asked {:heads [(str "head-" n)] :request at}))))))})))

(defn- answer-of [{:keys [board fields requests readings]} & [state turns]]
  (decide board (policy fields (or state :in-force) :requests (when (nil? state) requests) :turns (or turns :all)) readings))

(defn- new-ticket? [scene id] (not (contains? (:facts (first (filter #(= id (:ticket %)) (:tickets (:board scene))))) [:pr :url])))
(defn- group [scene id] (get (:facts (first (filter #(= id (:ticket %)) (:tickets (:board scene))))) [:repo]))
(defn- roles-of [{:keys [current acts-next]}]
  (cond (= :declared (:kind acts-next)) (set (mapcat :roles (:steps acts-next)))
        (current :conflicting) #{:resolver}
        (current :changes-requested) #{:worker}
        :else (set (mapcat :roles (:steps acts-next)))))
(defn- holding [scene] (filter #(or (= "blocked" (:state %)) (= "busy" (:status %))) (:sessions (:readings scene))))

(defspec starts_and_continued_sessions_fit_the_free_slots 300
  (prop/for-all [scene gen-scene]
    (let [{:keys [start continue]} (answer-of scene)]
      (<= (count (concat start continue))
          (max 0 (- (min (:cap (:readings scene)) (:slots (:fields scene))) (count (holding scene))))))))

(defspec everything_has_one_place_and_a_reason 300
  (prop/for-all [scene gen-scene]
    (let [answer (answer-of scene)
          all (mapcat #(% answer) [:continue :start :next :end :keep :held])
          with-session (set (map :ticket (:sessions (:readings scene))))
          waiting (for [t (:tickets (:board scene)) :when (contains? (roles-of t) :worker)] (:ticket t))]
      (and (= (sort (map :ticket all)) (sort (into with-session waiting)))
           (every? #(or (:why %) (:reason (:because %))) all)
           (every? with-session (mapcat #(tickets-in answer %) [:continue :end :keep]))
           (not-any? with-session (mapcat #(tickets-in answer %) [:start :held]))))))

(defspec requests_come_first_and_last_tickets_alone 300
  (prop/for-all [scene gen-scene]
    (let [{:keys [start next continue] :as answer} (answer-of scene)
          flags (map (comp some? :requested) start)
          last-ones (if (= :none (:last (:fields scene)))
                      #{}
                      (set (for [t (:tickets (:board scene)) :when (= [(str "process=" (name (:process t)))] (:last (:fields scene)))] (:ticket t))))
          new-last? #(and (last-ones (:ticket %)) (nil? (:requested %)) (nil? (:session %)))
          listed (concat continue start next)]
      (and (= flags (sort-by not flags))
           (or (not-any? new-last? listed) (every? new-last? listed))
           (= (:at answer) now)))))

(defspec no_limit_is_exceeded 300
  (prop/for-all [scene gen-scene]
    (let [{:keys [start next keep continue]} (answer-of scene)
          {:keys [limit holds-new]} (:fields scene)
          {:keys [open sessions]} (:readings scene)
          new-by-group (fn [ids] (frequencies (map #(group scene %) (filter #(new-ticket? scene %) ids))))
          asleep (set (for [s sessions :when (or (= "idle" (:status s)) (= "done" (:state s)))] (:ticket s)))
          known (set (map :ticket (:tickets (:board scene))))
          ;; the tickets of sessions that have a place or will take one
          before (new-by-group (filter known (concat (map :ticket (holding scene))
                                                     (map :ticket continue)
                                                     (filter asleep (map :ticket keep))
                                                     (map :ticket (filter :session next)))))
          placed (new-by-group (map :ticket (concat start (remove :session next))))]
      (or (= :none limit) (= :none holds-new)
          (if (nil? open)
            (empty? placed)
            (every? (fn [[g n]] (or (nil? g) (<= (+ n (get open g 0) (get before g 0)) limit))) placed))))))

(defspec the_policy_ends_no_session 300
  (prop/for-all [scene gen-scene]
    (let [ended (fn [a] (set (map (juxt :ticket :why) (:end a))))
          whole (ended (answer-of scene))
          narrow (ended (answer-of (assoc scene :fields (assoc (:fields scene) :slots 0 :where ["process=none"]))))
          broken (answer-of scene :broken)
          missing (answer-of scene :missing :declared)
          declared (set (for [t (:tickets (:board scene)) :when (= :declared (:kind (:acts-next t)))] (:ticket t)))]
      (and (= whole narrow (ended broken))
           (= (ended missing) (set (filter (fn [[id why]] (or (= :settled why) (declared id))) whole)))
           (every? #(empty? (mapcat % [broken missing])) [:start :continue :next])))))

(deftest a_role_only_the_stage_table_gives_is_unknown_without_the_common_policy
  (let [b (board {:source :stage :roles [:worker]})
        readings {:cap 3 :sessions [(session 0 :done)]}]
    (is (= [:continue :moved] (place-of (decide b (policy {}) readings) 0)))
    (is (= [:end :other-role] (place-of (decide b (policy {}) readings :verifier) 0)))
    (is (= [:keep :policy] (place-of (decide b (policy {} :missing :turns :declared) readings :verifier) 0)))
    (is (= [:keep :policy] (place-of (decide b (policy {} :missing :turns :declared) readings) 0)))))

(deftest a_ticket_two_roles_wait_on_ends_the_session_of_neither
  (let [b (board {:roles [:worker :resolver]})
        readings {:cap 3 :sessions [(session 0 :done)]}
        place #(first (place-of (decide b (policy {}) readings %) 0))]
    (is (= [:continue :continue :end] (map place [:worker :resolver :verifier])))))

(deftest an_override_of_the_order_keeps_limit_and_turns
  (let [b (board {:group "a"} {:source :stage :group "b"})
        readings {:cap 3 :open {"a" 5} :sessions [(session 1 :done)]}]
    (doseq [order [:finish-first :oldest-first {:keys [:waited]}]
            :let [a (decide b (policy {:limit 5 :holds-new [:worker] :order order}) readings)]]
      (is (= [:held :limit] (place-of a 0)))
      (is (= [:continue :moved] (place-of a 1))))))

(deftest a_session_is_continued_once_per_movement_and_once_per_request
  (let [b (board {} {})
        at (hours-ago 2)
        go (fn [state started & {:keys [requests restart process]}]
             (place-of (decide b (policy {} :in-force :requests requests)
                               {:cap 3 :restart (or restart []) :sessions [(session 0 state :started started :process process)]}) 0))
        same {:heads ["head-0"]}
        asked (assoc same :request at)]
    (doseq [[state how] {:stopped :resume :done :wake :idle :wake}]
      (is (= [:continue :moved] (go state {:heads ["old"]})) how)
      (is (= [:continue :moved] (go state {:heads []})))
      (is (= [:keep :not-moved] (go state same)))
      (is (= [:continue :requested] (go state same :requests [(request 0 :at at)])))
      (is (= [:keep :not-moved] (go state asked :requests [(request 0 :at at)])))
      (testing "another entry of the list changes nothing"
        (is (= [:keep :not-moved] (go state asked :requests [(request 1) (request 0 :at at)]))))
      (is (= [:continue :restart] (go state same :restart [(str (id-of 0))])))
      (is (= [:keep :no-record] (go state nil)))
      (is (= [:continue :restart] (go state nil :restart [(id-of 0)]))))
    (testing "a failed session is continued only when somebody asks, and never while it has a process"
      (is (= [:keep :failed] (go :failed {:heads ["old"]})))
      (is (= [:continue :restart] (go :failed same :restart [(id-of 0)])))
      (is (= [:continue :requested] (go :failed same :requests [(request 0)])))
      (is (= [:keep :failed-running] (go :failed same :process true :restart [(id-of 0)] :requests [(request 0)]))))))

(deftest every_other_reason_to_keep_a_session
  (let [b (-> (board {} {:source :none} {:upstreams [0]} {:process :b})
              (assoc :unread [{:ticket (id-of 9) :error "gone"}]))
        go (fn [n state fields & {:as more}]
             (place-of (decide b (policy fields) (merge {:cap 3 :sessions [(session n state :waiting-for "permission")]} more)) n))]
    (is (= [:keep :busy] (go 0 :busy {})))
    (is (= [:keep :busy] (place-of (decide b (policy {}) {:cap 3 :sessions [(dissoc (session 0 :busy) :status)]}) 0)))
    (is (= [:keep :blocked] (go 0 :blocked {})))
    (is (= [:keep :unknown-ticket] (go 9 :done {})))
    (is (= [:keep :no-role] (go 1 :done {})))
    (is (= [:keep :depends-on] (go 2 :done {})))
    (is (= [:keep :unstartable] (go 0 :done {} :unstartable {(id-of 0) "archived"})))
    (is (= [:keep :selector] (go 3 :stopped {:where ["process=a"]})))
    (testing "a woken session is not bound by the selector"
      (is (= [:continue :moved] (go 3 :done {:where ["process=a"]}))))))

(deftest a_request_does_not_lift_unstartable_and_is_listed
  (let [at (hours-ago 3)
        a (decide (board {}) (policy {} :in-force :requests [(request 0 :at at)]) {:cap 3 :unstartable {(id-of 0) "archived"}})]
    (is (= [:held :unstartable] (place-of a 0)))
    (is (= [[at :held :unstartable]] (map (juxt :at :state :why) (:requests a))))))

(deftest a_continued_session_carries_the_note
  (let [a (decide (board {}) (policy {} :in-force :requests [(request 0)]) {:cap 1 :sessions [(session 0 :stopped)]})]
    (is (= {:how :resume :note "the release waits" :by "steers"}
           (let [[c] (:continue a)] (assoc (select-keys (:requested c) [:note :by]) :how (:how c)))))
    (is (= ["head-0"] (:heads (first (:continue a)))))))

(deftest what_waits_beside_an_old_ticket_leaves_its_rule_on
  (let [old {:hours 90 :group "a"} young {:hours 1 :begun? true :group "a"}
        fields {:limit 5 :holds-new [:worker] :slots 2}]
    (testing "an idle session on the oldest ticket"
      (let [b (board {:hours 200 :group "a"} young old)
            readings {:cap 2 :sessions [(session 0 :done :started {:heads ["head-0"]})]}]
        (is (= [(id-of 2) (id-of 1)] (tickets-in (decide b (policy fields) (assoc readings :open {"a" 0})) :start)))
        (testing "still takes its place in the repository"
          (is (= [:held :limit] (place-of (decide b (policy fields) (assoc readings :open {"a" 4})) 2))))))
    (testing "a requested old ticket that waits for a slot"
      (let [b (board {:hours 200 :group "a"} young old)
            a (fn [open] (decide b (policy fields :in-force :requests [(request 0)])
                                 {:cap 2 :open {"a" open} :sessions [(session 7 :busy) (session 8 :busy)]}))]
        (is (= [(id-of 0) (id-of 2) (id-of 1)] (tickets-in (a 0) :next)))
        (is (= [:held :limit] (place-of (a 4) 2)))))))

(deftest a_stopped_session_outside_the_selector_takes_no_slot
  (let [a (decide (board {:process :b} {:process :a}) (policy {:where ["process=a"] :slots 1}) {:cap 1 :sessions [(session 0 :stopped)]})]
    (is (= [(id-of 1)] (tickets-in a :start)))))

(deftest the_end_of_a_request
  (let [at (hours-ago 10)
        entry (fn [h role] {:at (hours-ago h) :current #{:todo} :waits-on #{role} :open #{}})
        scene (fn [trail & {:as r}]
                (let [b (update-in (board {} {}) [:tickets 0] assoc :trail trail)
                      a (decide b (policy {} :in-force :requests [(request 1) (merge (request 0 :at at) r)]) {:cap 3})]
                  [(:state (second (:requests a))) (:why (second (:requests a))) (some? (:requested (first (filter #(= (id-of 0) (:ticket %)) (:start a)))))]))]
    (is (= [:start nil true] (scene [(entry 20 :worker)])))
    (is (= [:start nil true] (scene [(entry 20 :maintainer) (entry 5 :worker)])))
    (testing "the wait before the request does not count"
      (is (= [:start nil true] (scene [(entry 20 :worker) (entry 15 :maintainer) (entry 5 :worker)]))))
    (testing "a ticket that left and came back does not revive it"
      (is (= [:ended :left-role false] (scene [(entry 20 :worker) (entry 5 :maintainer) (entry 2 :worker)]))))
    (is (= [:ended :expired false] (scene [(entry 20 :worker)] :expired? true)))))

(deftest what_holds_a_requested_ticket
  (let [go (fn [spec fields readings]
             (let [a (decide (board spec {}) (policy fields :in-force :requests [(request 0)]) (merge {:cap 3 :open {}} readings))]
               ((juxt :state :why) (first (:requests a)))))
        limited {:limit 1 :holds-new [:worker]}]
    (is (= [:start nil] (go {:process :b} {:where ["process=a"]} {})))
    (is (= [:held :depends-on] (go {:upstreams [1]} {} {})))
    (is (= [:held :limit] (go {:group "a"} limited {:open {"a" 1}})))
    (is (= [:held :count-missing] (go {:group "a"} limited {:open nil})))
    (is (= [:next :slots] (go {} {:slots 0} {})))
    (is (= [:held :unstartable] (go {} {} {:unstartable {(id-of 0) "archived"}})))
    (is (= [:waiting :other-role] (go {:roles [:resolver]} {} {})))))

(deftest requests_take_the_places_of_a_repository_in_the_order_of_the_list
  (let [b (board {:group "a" :hours 1} {:group "a" :hours 40})
        a (decide b (policy {:limit 1 :holds-new [:worker]} :in-force :requests [(request 0) (request 1)]) {:cap 3 :open {}})]
    (is (= [(id-of 0)] (tickets-in a :start)))
    (is (= [:held :limit] (place-of a 1)))))

(deftest what_starts_beside_a_ticket_takes_its_place_in_the_repository
  (let [b (board {:group "a"} {:group "a"})
        fields {:limit 1 :holds-new [:worker]}]
    (testing "a continued session"
      (doseq [state [:done :stopped]
              :let [a (decide b (policy fields) {:cap 3 :open {} :sessions [(session 0 state)]})]]
        (is (= [:continue :moved] (place-of a 0)))
        (is (= [:held :limit] (place-of a 1)))))
    (testing "a requested ticket, before the ranked ones"
      (let [a (decide b (policy fields :in-force :requests [(request 1)]) {:cap 3 :open {}})]
        (is (= [(id-of 1)] (tickets-in a :start)))
        (is (= [:held :limit] (place-of a 0)))))))

(deftest requested_sessions_continue_in_the_order_of_the_list
  (let [b (board {} {} {})
        readings {:cap 1 :sessions [(session 0 :done) (session 1 :stopped) (session 2 :stopped)]}
        a (decide b (policy {} :in-force :requests [(request 2) (request 1)]) readings)]
    (is (= [(id-of 2)] (tickets-in a :continue)))
    (is (= [(id-of 1) (id-of 0)] (tickets-in a :next)))))

(deftest sessions_to_wake_come_before_those_to_resume
  (let [a (decide (board {} {}) (policy {}) {:cap 1 :sessions [(session 0 :stopped) (session 1 :done)]})]
    (is (= [(id-of 1)] (tickets-in a :continue)))
    (is (= [(id-of 0)] (tickets-in a :next)))))

(deftest a_request_takes_the_last_free_slot
  (let [b (board {:hours 90} {:hours 1})
        a (decide b (policy {} :in-force :requests [(request 1)]) {:cap 2 :sessions [(session 7 :busy)]})]
    (is (= [(id-of 1)] (tickets-in a :start)))
    (is (= [(id-of 0)] (tickets-in a :next)))))

(deftest a_missing_count_holds_new_tickets_only
  (let [a (decide (board {:group "a"} {:group "a" :begun? true}) (policy {:limit 5 :holds-new [:worker]}) {:cap 3})]
    (is (= [:held :count-missing] (place-of a 0)))
    (is (= [(id-of 1)] (tickets-in a :start)))))

(deftest a_busy_session_on_a_settled_ticket_is_kept
  (let [b (assoc (board {}) :settled [(id-of 5)])
        go (fn [state] (place-of (decide b (policy {}) {:cap 3 :sessions [(session 5 state)]}) 5))]
    (is (= [:keep :busy] (go :busy)))
    (is (= [:end :settled] (go :done)))))

(deftest what_an_answer_says_beside_the_lists
  (let [b (board {} {:process :b})]
    (is (= [2 []] ((juxt :selects :notes) (:policy (decide b (policy {}) {:cap 1})))))
    (is (= [0 [{:note :selects-none}]] ((juxt :selects :notes) (:policy (decide b (policy {:where ["process=c"]}) {:cap 1})))))
    (testing "without readings the ranked tickets stand under :next"
      (let [a (decide b (policy {:slots 3}) nil)]
        (is (= [[] 2 [:slots :sessions]] [(:start a) (count (:next a)) (vec (take 2 (:off a)))]))))
    (let [a (decide b (policy {:slots 3}) {:cap 2 :sessions [(session 0 :busy)]})]
      (is (= {:cap 2 :policy 3 :held 1 :free 1} (:slots a)))
      (is (= :start (:place (plan/about a b (id-of 1)))))
      (is (= :keep (:place (plan/about a b (id-of 0)))))
      (is (= :not-waiting (:place (plan/about a b (id-of 9))))))))

(deftest readings_that_are_refused
  (let [refused (fn [readings] (try (plan/check-readings readings) nil (catch clojure.lang.ExceptionInfo e (:field (ex-data e) :none))))
        s (session 0 :busy)]
    (is (nil? (refused nil)))
    (is (= {:restart [(id-of 0)]} (plan/check-readings {:restart [(str (id-of 0))]})))
    (doseq [[field values] {:cap [-1 "3" 1.5] :speed [1] :restart [#{} ["3"]] :open [{"a" -1} {:a 1}] :unstartable [{"x" "y"} {(id-of 0) " "}]
                            :sessions [{} [1] [(dissoc s :id)] [(assoc s :state "asleep")] [(assoc s :status "calm")] [(assoc s :extra 1)]
                                       [(assoc s :started {})]
                                       [(assoc s :started {:heads ["a"] :request (Instant/ofEpochSecond 31556889864403199)})] [(assoc s :started {:heads ["a"] :request "now"})] [s s]
                                       (vec (for [n (range 101)] (session n :busy)))]}
            v values]
      (is (= field (refused {field v})) (pr-str field v)))
    (is (= :none (refused [])))
    (is (empty? (set/intersection #{:slots :running} (set (keys (plan/check-readings {:cap 1}))))))))
