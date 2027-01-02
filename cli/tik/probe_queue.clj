;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.probe-queue
  "Which ticket of a store the server probes next, as pure functions of the
  queue and the clock; tik.probe-runner supplies both and runs the probes.

  A ticket waits at most once. Its entry is `:triggered` after the ticket
  gained an event, and becomes ready once the ticket was quiet for a
  while, so a burst of events costs one probe. It is `:requested` once
  somebody asked for the probe, and then goes ahead of every triggered
  one. At most one probe runs at a time.

  Every run has a number, and the numbers of one ticket only grow. A
  request is given the number of the run that will serve it, which is
  always one that has not started: a running probe may have read the world
  before the request was made. A run that ended therefore answers every
  request with its own number or a smaller one.

  A probe that failed, or found its clone taken, waits again with a
  growing delay. One that was blocked does not: what it lacks seldom
  arrives by itself, so the next event, request or scheduled sweep tries
  again. All times are milliseconds since the epoch.")

(def longest-wait-ms
  "How long after its first unprobed event a ticket that never gets quiet
  is probed all the same."
  60000)

(def gap-ms
  "The least time between the end of a ticket's probe and the start of its
  next, whoever asks."
  10000)

(def first-delay-ms "The delay after a first failure." 60000)
(def longest-delay-ms "The delay that doubling stops at." 600000)

(def keep-ended-ms "How long an answer is kept." 3600000)
(def most-ended "How many tickets' answers are kept, the newest first." 1000)

(def Queue
  "The Malli schema of a queue. :state names the phase of a waiting entry
  and ties the other keys to it. :failures counts the failed runs in a
  row, :retries those and the ones that found the clone taken."
  [:map {:closed true}
   [:epoch :string]
   [:seq :int]
   [:waiting
    [:map-of :any
     [:multi {:dispatch :state}
      [:triggered [:map {:closed true}
                   [:state [:= :triggered]]
                   [:first :int] [:last :int] [:quiet-ms :int] [:not-before :int]
                   [:failures :int] [:retries :int]]]
      [:requested [:map {:closed true}
                   [:state [:= :requested]]
                   [:run :int] [:actors [:set {:min 1} :string]]
                   [:failures :int] [:retries :int]]]]]]
   [:running [:maybe [:map {:closed true}
                      [:ticket :any] [:run :int] [:pipeline :any]
                      [:failures :int] [:retries :int]]]]
   [:ended [:map-of :any [:map {:closed true} [:run :int] [:at :int] [:answer :map]]]]])

(defn fresh
  "An empty queue. `epoch` tells the run numbers of this process from
  those of the one before a restart."
  [epoch]
  {:epoch epoch :seq 0 :waiting {} :running nil :ended {}})

(defn- triggered
  "A triggered entry of a ticket whose event was seen at `now`."
  [now quiet-ms]
  {:state :triggered :first now :last now :quiet-ms quiet-ms :not-before now
   :failures 0 :retries 0})

(defn changed
  "The queue after `ticket` was seen to have gained an event at `now`, to
  be probed once it was quiet for `quiet-ms`. A requested probe reads the
  event anyway, since it has not started."
  [q ticket now quiet-ms]
  (case (get-in q [:waiting ticket :state])
    nil (assoc-in q [:waiting ticket] (triggered now quiet-ms))
    :triggered (assoc-in q [:waiting ticket :last] now)
    :requested q))

(defn waiting-for
  "How many tickets wait for a probe that `actor` asked for."
  [q actor]
  (count (filter #(contains? (:actors %) actor) (vals (:waiting q)))))

(defn requested
  "`actor` asks for a probe of `ticket`: [queue' {:run n}], n being the
  number of the run that will serve the request, or [queue {:over n}] when
  the actor already waits for `most` = n other tickets."
  [q ticket actor most]
  (let [{:keys [state run actors] :as entry} (get-in q [:waiting ticket])]
    (cond
      (contains? actors actor) [q {:run run}]
      (<= (long most) (long (waiting-for q actor))) [q {:over most}]
      (= :requested state) [(update-in q [:waiting ticket :actors] conj actor) {:run run}]
      :else
      (let [n (inc (long (:seq q)))]
        [(-> q
             (assoc :seq n)
             (assoc-in [:waiting ticket]
                       {:state :requested :run n :actors #{actor}
                        :failures (:failures entry 0) :retries (:retries entry 0)}))
         {:run n}]))))

(defn- ready-at
  "When the waiting `entry` of `ticket` may start."
  ^long [q ticket {:keys [state quiet-ms not-before] since :first seen :last}]
  (let [rested (if-let [at (get-in q [:ended ticket :at])] (+ (long at) (long gap-ms)) 0)]
    (case state
      :requested rested
      :triggered (max rested (long not-before)
                      (min (+ (long seen) (long quiet-ms))
                           (+ (long since) (long longest-wait-ms)))))))

(defn next-run
  "The ticket to probe at `now`, or nil: requested ones in the order of
  their requests, then triggered ones in the order of their first event.
  nil while a probe runs."
  [{:keys [waiting running] :as q} now]
  (when-not running
    (->> waiting
         (filter (fn [[ticket entry]] (<= (ready-at q ticket entry) (long now))))
         (sort-by (fn [[ticket {:keys [state run] since :first}]]
                    [(if (= :requested state) 0 1) (or run since) (str ticket)]))
         ffirst)))

(defn hold
  "The queue with the triggered entry of `ticket` waiting for `quiet-ms`
  of quiet instead of what it was queued with."
  [q ticket quiet-ms]
  (cond-> q
    (= :triggered (get-in q [:waiting ticket :state]))
    (assoc-in [:waiting ticket :quiet-ms] quiet-ms)))

(defn dropped
  "The queue without the triggered entry `entry` of `ticket`, unless it
  changed since it was read: a later event or a request stands."
  [q ticket entry]
  (cond-> q
    (and (= :triggered (:state entry)) (= entry (get-in q [:waiting ticket])))
    (update :waiting dissoc ticket)))

(defn start
  "The queue with the waiting probe of `ticket` running for `pipeline`.
  Unchanged when it does not wait or another one runs."
  [q ticket pipeline]
  (let [{:keys [run failures retries] :as entry} (get-in q [:waiting ticket])]
    (if (or (nil? entry) (:running q))
      q
      (let [n (or run (inc (long (:seq q))))]
        (-> q
            (assoc :seq (max (long n) (long (:seq q)))
                   :running {:ticket ticket :run n :pipeline pipeline
                             :failures failures :retries retries})
            (update :waiting dissoc ticket))))))

(defn- delay-ms
  "How long a probe waits after its `retries`-th retry in a row."
  ^long [retries]
  (min (long longest-delay-ms)
       (* (long first-delay-ms) (bit-shift-left 1 (min 10 (dec (long retries)))))))

(defn- kept
  "The answers of `ended` still kept at `now`."
  [ended now]
  (let [young (filter (fn [[_ {:keys [at]}]] (< (- (long now) (long at)) (long keep-ended-ms))) ended)]
    (into {} (if (< (long most-ended) (count young))
               (take-last most-ended (sort-by (comp :at val) young))
               young))))

(defn finished
  "The queue after the running probe ended at `now` with `answer`, whose
  :outcome is :ran, :failed, :blocked or :unprobeable; :busy? marks a
  :blocked one that found its clone taken. A ticket that failed or was
  busy waits again, unless a request made meanwhile already does, and a
  request waits for no delay."
  [{:keys [running] :as q} now answer]
  (let [{:keys [ticket run failures retries]} running
        {:keys [outcome busy?]} answer
        failures (if (= :failed outcome) (inc (long failures)) (if busy? failures 0))
        again? (or (= :failed outcome) (boolean busy?))
        retries (if again? (inc (long retries)) 0)
        entry (or (get-in q [:waiting ticket]) (when again? (triggered now 0)))]
    (cond-> (assoc q
                   :running nil
                   :ended (kept (assoc (:ended q) ticket {:run run :at now :answer answer}) now))
      entry (assoc-in [:waiting ticket]
                      (cond-> (assoc entry :failures failures :retries retries)
                        (and again? (= :triggered (:state entry)))
                        (assoc :not-before (+ (long now) (delay-ms retries))))))))

(defn request-state
  "What became of the request of `ticket` that run number `run` serves:
  {:state :waiting}, {:state :running}, {:state :ended :answer a}, or nil
  when the queue knows no such request or keeps its answer no longer."
  [q ticket run now]
  (let [{:keys [at answer] ended-run :run} (get-in q [:ended ticket])]
    (cond
      (and ended-run (<= (long run) (long ended-run))
           (< (- (long now) (long at)) (long keep-ended-ms)))
      {:state :ended :answer answer}

      (and (= ticket (get-in q [:running :ticket])) (= run (get-in q [:running :run])))
      {:state :running}

      (and (= :requested (get-in q [:waiting ticket :state])) (= run (get-in q [:waiting ticket :run])))
      {:state :waiting})))
