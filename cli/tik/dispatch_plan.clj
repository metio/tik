;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatch-plan
  "What the dispatcher of one role does next: which of its sessions go on,
  end or stay, and which tickets start, each with its reason. A pure
  function of the open tickets, the policy in force (tik.dispatch-policy),
  the caller's readings and the time. It starts nothing and stores
  nothing.

  A policy bounds what takes a slot. Whether a session ends follows from
  its ticket alone, so a narrower policy, or a broken one, ends none.

  READINGS are what only the caller knows (`check-readings`):

    :cap         how many sessions the account may run
    :sessions    the role's sessions, each {:ticket :id :state :status
                 :process :started {:heads :request} :waiting-for}
    :open        {repository open-pull-requests}
    :unstartable {ticket note}: tickets the caller will not start
    :restart     tickets whose session starts again though nothing moved"
  (:require [clojure.string :as str]
            [tik.dispatch-policy :as policy]
            [tik.rank :as rank]
            [tik.select :as select]))

(set! *warn-on-reflection* true)

(def answer-format
  "The number of the answer's shape. A client refuses one it does not
  know."
  1)

;; ------------------------------------------------------------ readings

(def max-readings-bytes (* 256 1024))
(def ^:private most-sessions 100)

(defn- refuse [field & msg]
  (throw (ex-info (apply str "the readings' " (rank/abridged field) " " msg) {:reason :dispatch/bad-readings :field field})))

(defn- ticket-uuid [x]
  (cond (uuid? x) x
        (and (string? x) (= 36 (count x))) (parse-uuid x)))

(defn- text? [x] (and (string? x) (not (str/blank? x)) (<= (count x) 500)))

(def ^:private session-fields
  {:ticket [ticket-uuid "a full ticket id"]
   :id [text? "the session's id"]
   :state [#{"working" "blocked" "done" "stopped" "failed"} "working, blocked, done, stopped or failed"]
   :status [#(or (nil? %) (#{"busy" "idle"} %)) "busy or idle"]
   :process [#(or (nil? %) (boolean? %)) "true or false"]
   :started [#(or (nil? %)
                  (and (map? %) (every? #{:heads :request} (keys %))
                       (vector? (:heads %)) (every? text? (:heads %))
                       (or (nil? (:request %)) (policy/instant? (:request %)))))
             "{:heads [id] :request instant}"]
   :waiting-for [#(or (nil? %) (text? %)) "what a blocked session waits for"]})

(defn- check-session [s]
  (when-not (map? s) (refuse :sessions "holds " (rank/abridged s) ", expected a map"))
  (doseq [[k v] s :let [[ok? expected] (get session-fields k)]]
    (when-not ok? (refuse :sessions "holds the key " (rank/abridged k) "; a session takes " (str/join ", " (sort (keys session-fields)))))
    (when-not (ok? v) (refuse :sessions "holds " (rank/abridged v) " as " k ", expected " expected)))
  (doseq [k [:ticket :id :state]]
    (when-not (contains? s k) (refuse :sessions "holds a session without " k)))
  (update s :ticket ticket-uuid))

(defn check-readings
  "`readings` with its ticket ids as uuids. Throws an ex-info whose
  message names the field for an unknown one, a value of the wrong type
  or two sessions for one ticket."
  [readings]
  (when-not (or (nil? readings) (map? readings))
    (throw (ex-info "the readings are no EDN map" {:reason :dispatch/bad-readings})))
  (let [{:keys [cap sessions restart]} readings]
    (when-let [k (first (sort-by str (remove #{:cap :sessions :open :unstartable :restart} (keys readings))))]
      (refuse k "is no field of them; they take :cap, :open, :restart, :sessions, :unstartable"))
    (when-not (or (nil? cap) (and (int? cap) (<= 0 (long cap) 1000)))
      (refuse :cap "is " (rank/abridged cap) ", expected a whole number up to 1000"))
    (when-not (or (nil? sessions) (and (vector? sessions) (<= (count sessions) (long most-sessions))))
      (refuse :sessions "is no vector of at most " most-sessions " sessions"))
    (when-not (or (nil? restart) (and (vector? restart) (every? ticket-uuid restart)))
      (refuse :restart "is " (rank/abridged restart) ", expected a vector of full ticket ids"))
    (let [sessions (when sessions (mapv check-session sessions))]
      (when (and (seq sessions) (not (apply distinct? (map :ticket sessions))))
        (refuse :sessions "holds two sessions for one ticket"))
      (cond-> (merge (select-keys readings [:cap]) (rank/check-readings (select-keys readings [:open :unstartable])))
        sessions (assoc :sessions sessions)
        restart (assoc :restart (mapv ticket-uuid restart))))))

(defn- phase
  "Where a session stands, as one value: :busy, :idle, :blocked, :done,
  :stopped or :failed. A working session that does not say it is idle
  counts as busy."
  [{:keys [state status]}]
  (if (= "working" state)
    (if (= "idle" status) :idle :busy)
    (keyword state)))

(def ^:private holds-slot? #{:busy :blocked})
(def ^:private ended-turn? #{:idle :done})

;; ------------------------------------------------------------ whose turn

(defn- turns-of
  "{ticket turn} under `policy`. Without a policy for every role only what
  a ticket's own stages declare is known."
  [tickets {:keys [order turns]}]
  (let [found (rank/turns tickets order)]
    (if (= :all turns)
      found
      (into {} (filter #(= :declared (:by (val %)))) found))))

(defn- waited-at?
  "Did a ticket wait on `role` at the `entry` of its trail? The trail
  holds no steps, so a `turn` derived from the next step is recognized by
  the stages that step leads to."
  [order role turn {:keys [current waits-on open]}]
  (let [then (get (rank/turns [{:ticket 0 :current current
                                :acts-next (when (seq waits-on) {:kind :declared :steps [{:stage :then :roles waits-on}]})}]
                              order)
                  0)]
    (boolean
     (if then
       (contains? (:stages-of then) role)
       (and (= :derived (:by turn))
            (some (set (get-in turn [:stages-of role])) open))))))

(defn- left-role?
  "Did the ticket `t` wait on `role` at or after `at` and stop waiting
  since?"
  [order role turn {:keys [trail]} at]
  (let [since (for [[entry next-entry] (map vector trail (concat (rest trail) [nil]))
                    :when (or (nil? next-entry) (< (inst-ms at) (inst-ms (:at next-entry))))]
                (waited-at? order role turn entry))]
    (boolean (some false? (drop-while false? since)))))

;; ------------------------------------------------------------ sessions

(defn- same-instant? [a b] (and a b (= (inst-ms a) (inst-ms b))))

(defn- verdict
  "What happens to session `s` of `role`: {:do :keep, :end, :wake or
  :resume, :why reason}. The first rule that applies decides."
  [{:keys [ticket-of settled turns policy readings requested inside?]} role
   {:keys [ticket process started waiting-for] :as s}]
  (let [phase (phase s)
        t (ticket-of ticket)
        turn (get turns ticket)
        down? (#{:stopped :failed} phase)
        request (requested ticket)
        new-request? (and request (not (same-instant? (:at request) (:request started))))
        restart? (some #{ticket} (:restart readings))
        again? (or restart? new-request?)
        keep' (fn [why & {:as more}] (merge {:do :keep :why why} more))]
    (cond
      (= :busy phase) (keep' :busy)
      (contains? settled ticket) {:do :end :why :settled}
      (nil? t) (keep' :unknown-ticket)
      (nil? turn) (keep' (if (= :all (:turns policy)) :no-role :policy))
      (not (contains? (:stages-of turn) role)) {:do :end :why :other-role :roles (vec (sort-by str (keys (:stages-of turn))))}
      (not= :in-force (:state policy)) (keep' :policy)
      (= :blocked phase) (keep' :blocked :waiting-for waiting-for)
      (contains? (:unstartable readings) ticket) (keep' :unstartable :note (get (:unstartable readings) ticket))
      (seq (:blocked-by t)) (keep' :depends-on :upstreams (vec (distinct (:blocked-by t))))
      (and (= :failed phase) process) (keep' :failed-running)
      (and (= :failed phase) (not again?)) (keep' :failed)
      (and (nil? started) (not again?)) (keep' :no-record)
      (and (seq (:heads started)) (= (set (:heads started)) (set (:heads t))) (not again?)) (keep' :not-moved)
      (and down? (not request) (not (inside? t))) (keep' :selector)
      :else {:do (if down? :resume :wake)
             :why (cond new-request? :requested restart? :restart :else :moved)})))

;; ------------------------------------------------------------ the decision

(defn- matches
  "A predicate over tickets: does one of the `selectors` match?"
  [selectors]
  (apply some-fn (map select/compile selectors)))

(def ^:private not-meant "not asked about")

(defn- judge
  "tik.rank over the tickets `meant`, given which tickets hold a slot and
  the open pull requests: {:ranked :held :off}, both of `meant` only. The
  other tickets of the board take part as upstreams and running work."
  [{:keys [tickets policy readings slots now]} role meant running open]
  (let [others (into {} (comp (map :ticket) (remove meant) (map #(vector % not-meant))) tickets)
        {:keys [ranked held off]}
        (rank/rank tickets role (:order policy)
                   (cond-> {:slots slots :running (vec running)
                            :unstartable (merge (:unstartable readings) others)}
                     open (assoc :open open))
                   now)
        of-meant (fn [ts] (filterv (comp meant :ticket) ts))]
    {:ranked (of-meant ranked) :held (of-meant held) :off off}))

(defn- shown-request [r] (select-keys r [:note :by :at :until]))

(defn decide
  "What the dispatcher of `role` does at `now`.

  `board` is {:tickets :settled :unread}: the open tickets, each a derived
  record with :ticket, :heads and its unsettled :blocked-by, the ids of
  the settled ones, and those that do not derive. `policy` is what
  tik.dispatch-policy/policy answers, `readings` what `check-readings`
  does.

  Every session has one verdict, under :continue, :next, :end or :keep.
  Every other ticket that waits on the role is once under :start, :next,
  which holds what more slots would start, or :held."
  [{:keys [tickets settled unread]} policy readings role now]
  (let [in-force? (= :in-force (:state policy))
        value #(get-in policy [:fields % :value])
        {:keys [order]} policy
        ticket-of (into {} (map (juxt :ticket identity)) tickets)
        settled (set settled)
        turns (turns-of tickets policy)
        role's? (fn [id] (contains? (:stages-of (turns id)) role))
        inside? (if (vector? (value :where)) (matches (value :where)) (constantly true))
        last? (if (vector? (value :last)) (matches (value :last)) (constantly false))
        {:keys [cap sessions open]} readings
        held-slots (count (filter (comp holds-slot? phase) sessions))
        slots (if (and in-force? cap) (min (long cap) (long (or (value :slots) cap))) 0)
        free (max 0 (- slots held-slots))
        ended? (fn [{:keys [ticket at]}]
                 (let [t (ticket-of ticket)]
                   (or (contains? settled ticket)
                       (and t (left-role? order role (turns ticket) t at)))))
        active (filterv #(not (or (:expired? %) (ended? %))) (:requests policy))
        requested (into {} (map (juxt :ticket identity)) active)
        place (into {} (map-indexed (fn [i r] [(:ticket r) i])) active)
        ctx {:tickets tickets :ticket-of ticket-of :settled settled :turns turns :policy policy
             :readings readings :requested requested :inside? inside? :slots slots :now now}
        begun? #(contains? (:facts (ticket-of %)) (:begun order))
        ;; a place a ticket will take in its repository without a slot now
        reserve (fn [open id]
                  (let [g (rank/group-name (get (:facts (ticket-of id)) (:group order)))]
                    (if (and open g (ticket-of id) (not (begun? id))) (update open g (fnil inc 0)) open)))

        ;; sessions
        judged (mapv #(merge {:ticket (:ticket %) :session (:id %) :phase (phase %)} (verdict ctx role %)) sessions)
        by-do (group-by :do judged)
        entry (fn [{:keys [ticket] :as m}]
                (cond-> (merge m {:title (:title (ticket-of ticket)) :heads (vec (:heads (ticket-of ticket)))})
                  (requested ticket) (assoc :requested (shown-request (requested ticket)))))
        again (sort-by (fn [{:keys [ticket] how :do}]
                         [(get place ticket Long/MAX_VALUE) (if (= :wake how) 0 1) (str ticket)])
                       (concat (:wake by-do) (:resume by-do)))
        shown-again #(-> (entry %) (assoc :how (:do %)) (dissoc :do :phase))
        [continue waiting] (split-at free again)
        free (- free (count continue))
        running (into (into [] (comp (filter (comp holds-slot? :phase)) (map :ticket)) judged) (map :ticket) continue)
        open-now (reduce reserve open (concat (for [{:keys [phase ticket]} (:keep by-do) :when (ended-turn? phase)] ticket)
                                              (map :ticket waiting)))

        ;; tickets without a session
        with-session (into #{} (map :ticket) sessions)
        candidates (filterv #(and (role's? (:ticket %)) (not (with-session (:ticket %)))) tickets)
        count-missing? (and (:limit order) (some #{role} (:holds-new order)) (nil? open))
        uncounted (fn [id] (when (and count-missing? (not (begun? id))) {:reason :count-missing :limit (:limit order)}))
        judge' (fn [meant running open]
                 (let [{:keys [ranked held off]} (judge ctx role meant running open)]
                   {:ranked (filterv (comp not uncounted :ticket) ranked)
                    :held (into (mapv #(select-keys % [:ticket :title :because]) held)
                                (for [{:keys [ticket title]} ranked :let [why (uncounted ticket)] :when why]
                                  {:ticket ticket :title title :because why}))
                    :off off}))
        start-entry (fn [{:keys [ticket why since]}]
                      (cond-> (entry {:ticket ticket :why why})
                        since (assoc :since since)))
        wanted (when in-force? (filterv (set (map :ticket candidates)) (map :ticket active)))
        ;; requests are judged one after the other, so that the places of a
        ;; repository go to them in the order of the list
        asked (reduce (fn [{:keys [free running open] :as acc} id]
                        (let [{[found] :ranked held :held} (judge' #{id} running open)
                              found (when found (assoc found :why {:key :requested}))]
                          (cond
                            (nil? found) (update acc :held into held)
                            (pos? (long free)) (-> acc
                                                   (update :start conj (start-entry found))
                                                   (update :running conj id)
                                                   (update :free dec))
                            :else (-> acc
                                      (update :next conj (start-entry found))
                                      (assoc :open (reserve open id))))))
                      {:free free :running running :open open-now :start [] :next [] :held []}
                      wanted)
        rest' (remove (comp (set wanted) :ticket) candidates)
        {ins true outs false} (group-by (comp boolean inside?) rest')
        {lasts true firsts false} (group-by (comp boolean last?) ins)
        ids #(into #{} (map :ticket) %)
        main (when in-force? (judge' (ids firsts) (:running asked) (:open asked)))
        tail (when in-force? (judge' (ids lasts) (:running asked) (:open asked)))
        alone? (every? empty? [again (:start asked) (:next asked) (:ranked main)])
        [now-starting later] (split-at (:free asked) (if alone? (:ranked tail) (:ranked main)))
        because (fn [why ts] (mapv (fn [t] {:ticket (:ticket t) :title (:title t) :because {:reason why}}) ts))
        held (if in-force?
               (-> (:held asked)
                   (into (:held main))
                   (into (:held tail))
                   (into (when-not alone? (because :last (:ranked tail))))
                   (into (because :selector outs)))
               (because :policy candidates))
        start (into (:start asked) (map start-entry) now-starting)
        next' (-> (mapv shown-again waiting) (into (:next asked)) (into (map start-entry) later))
        selects (count (filter #(and (role's? (:ticket %)) (inside? %)) tickets))
        state-of (into {} (concat
                           (for [{:keys [ticket why]} (:keep by-do)] [ticket {:state :keep :why why}])
                           (for [{:keys [ticket why]} (:end by-do)] [ticket {:state :end :why why}])
                           (for [{:keys [ticket because]} held] [ticket {:state :held :why (:reason because)}])
                           (for [{:keys [ticket]} next'] [ticket {:state :next :why :slots}])
                           (for [{:keys [ticket]} start] [ticket {:state :start}])
                           (for [{:keys [ticket]} continue] [ticket {:state :continue}])))
        request-state (fn [{:keys [ticket] :as r}]
                        (cond
                          (:expired? r) {:state :ended :why :expired}
                          (contains? settled ticket) {:state :ended :why :settled}
                          (ended? r) {:state :ended :why :left-role}
                          (state-of ticket) (state-of ticket)
                          (ticket-of ticket) {:state :waiting :why :other-role}
                          :else {:state :waiting :why :unknown-ticket}))]
    {:format answer-format
     :role role
     :at now
     :policy (-> (select-keys policy [:state :fields :notes :broken :unclaimed :tickets])
                 (assoc :selects selects)
                 (cond-> (and in-force? (zero? selects)) (update :notes conj {:note :selects-none})))
     :slots {:cap cap :policy (value :slots) :held held-slots :free (max 0 (- slots held-slots))}
     :continue (mapv shown-again continue)
     :start start
     :next next'
     :end (mapv #(dissoc (entry %) :do :phase :requested) (:end by-do))
     :keep (mapv #(dissoc % :do :phase) (:keep by-do))
     :held (vec (sort-by (comp str :ticket) held))
     :requests (mapv #(merge (dissoc % :expired?) (request-state %)) (:requests policy))
     :off (into (cond-> [] (nil? cap) (conj :slots) (nil? sessions) (conj :sessions))
                (comp (map :part) (distinct)) (:off main))
     :unread (vec unread)}))

(defn about
  "What `answer` says about the one ticket `id`: {:role :at :policy
  :ticket :place :entry :request}, :place naming the list it stands in,
  or :settled, :unread or :not-waiting when it stands in none."
  [answer board id]
  (let [[place entry] (first (for [place [:continue :start :next :end :keep :held :unread]
                                   e (get answer place)
                                   :when (= id (:ticket e))]
                               [place e]))]
    (cond-> (-> (select-keys answer [:format :role :at :policy :slots :from])
                (assoc :ticket id
                       :place (or place (if (contains? (set (:settled board)) id) :settled :not-waiting))))
      entry (assoc :entry entry)
      (some #(= id (:ticket %)) (:requests answer))
      (assoc :request (first (filter #(= id (:ticket %)) (:requests answer)))))))
