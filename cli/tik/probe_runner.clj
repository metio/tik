;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.probe-runner
  "The change-driven probes of `tik-server backend`: a pipeline with
  `:on-change true` probes each ticket its selector picks soon after the
  ticket gained an event, and when a client asks for it.

  Each store with such a pipeline has one queue (tik.probe-queue) and one
  thread, which looks at the store every `poll-ms`, queues the tickets
  that changed and runs one probe at a time as a child process `tik probe
  <id>`, signed as the pipeline's :as. The request handlers of
  tik.sync-server only change the queue: they run nothing and sign
  nothing, and a request carries nothing but a ticket id.

  A ticket is due when its log holds an event its last probe did not read
  (tik.probe-record). So a probe's own facts make nothing due, and nor
  does a ticket that `bridge github` has just probed.

  A run claims the start of the minute it starts in for its facts, so two
  replicas that probe equal logs within one minute write the same events
  (ADR 0021). The queue is this process's own and is lost with it. The
  records are kept, so the next start finds what is still due."
  (:require [briko.backoff :as backoff]
            [clojure.string :as str]
            [tik.args :as args]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.context :as context]
            [tik.credit :as credit]
            [tik.derivation-cache :as dc]
            [tik.pipeline-run :as run]
            [tik.probe-queue :as queue]
            [tik.probe-record :as record]
            [tik.query :as query]
            [tik.render :refer [sid]]
            [tik.schedule :as schedule]
            [tik.select :as select]
            [tik.reclaim :as reclaim]
            [tik.slot :as slot]
            [tik.store.protocol :as store])
  (:import (java.time Instant)
           (java.util UUID)))

(def poll-ms
  "How long a store's thread sleeps between two looks at the store."
  2000)

(def slot-ms
  "The slot whose start a run claims for its facts."
  60000)

(def default-timeout-ms
  "How long a run may take unless its pipeline says :timeout: the ten
  minutes a probe script has, the minute it may wait for its clone, and a
  margin to start and to sign."
  (* 12 60 1000))

(def answer-max-bytes
  "The most a run may print as its answer: as much as its script may."
  (* 1024 1024))

(def reported-failures
  "How many times in a row the probe of one ticket fails before its
  pipeline counts as failed."
  3)

;; ------------------------------------------------------------ the pipelines

(defn- prepared
  "The pipeline `p` with what its :run says, read once: :picks? (a
  function of a selector row), :role and :role-text."
  [p]
  (let [{:keys [where reclaim]} (:opts (args/parse-args (:run p)))]
    (assoc p
           :picks? (select/compile where)
           :role (some-> reclaim reclaim/role-named)
           :role-text reclaim)))

(defn open
  "The probes of one store: the store context `ctx`, its opened
  `:on-change` pipelines in the order of the config, and an empty queue."
  [ctx pipelines]
  {:ctx ctx
   :pipelines (mapv prepared pipelines)
   :quiet-ms (reduce min (map :quiet-ms pipelines))
   :queue (atom (queue/fresh (subs (str (UUID/randomUUID)) 0 8)))})

(defn- pipeline-for
  "The first pipeline whose selector picks the selector row `row`, or nil."
  [{:keys [pipelines]} row]
  (first (filter #((:picks? %) row) pipelines)))

(defn- row-of
  "The selector row of ticket `id` at `t`, or nil when it cannot derive."
  [s ^Instant t id]
  (first (query/selector-rows s t [id])))

(defn- has-probe?
  "Does the process of the ticket of `row`, a selector row or a warm
  record, declare a probe? One whose definition cannot be read declares
  none, so it stops no other ticket."
  [{:keys [state process]}]
  (try (some? (:probe (core/current-definition (or state {:process process}))))
       (catch clojure.lang.ExceptionInfo _ false)))

(defn- log-digest [s id]
  (record/events-digest (map :event/id (store/events s id))))

(defn- recorded [p id]
  (record/probed-digest (core/root) (:as p) (:role p) (str id)))

(defn- due?
  "Does the log of ticket `id` hold an event its last probe for the
  pipeline `p` did not read?"
  [s p id]
  (not= (recorded p id) (log-digest s id)))

;; ------------------------------------------------------------ one run

(def ^:private outcomes #{:ran :failed :blocked :unprobeable})

(defn- parse-answer
  "The answer of a run `r`, as `tik probe <id> --edn` printed it. A run
  without one is a :failed one that says how it ended."
  [{:keys [out out-truncated?] :as r} timeout-ms]
  (let [m (when-not (or out-truncated? (:timed-out? r))
            (try (canonical/parse (str out)) (catch Throwable _ nil)))]
    (if (and (map? m) (outcomes (:outcome m)))
      m
      {:outcome :failed
       :problem (str (or (run/reason r timeout-ms) "ended")
                     (when-not (:timed-out? r) " without an answer that can be read"))})))

(defn- run-probe!
  "Probe ticket `id` for the pipeline `p` in a child process, its facts
  claiming the slot that holds `now`; the answer. Nothing it throws gets
  out: the queue runs one probe at a time and waits for this one to end."
  [{:keys [self props tick-argv run-child] :or {run-child run/run-child!}} p id now]
  (let [at (Instant/ofEpochMilli (slot/slot-start now slot-ms))
        timeout-ms (or (:timeout-ms p) default-timeout-ms)
        p (assoc p :run (cond-> ["probe" (str id) "--edn" "--at" (str at)]
                          (:role-text p) (conj "--reclaim" (:role-text p))))
        r (try (run-child (run/label p) (run/run-argv self props at tick-argv p)
                          (run/child-env p) timeout-ms {:capture-out answer-max-bytes})
               (catch Throwable e
                 (run/emit! :err (run/label p) (str "run threw: " (or (ex-message e) (class e))))
                 {:exit 1 :ms 0}))]
    (parse-answer r timeout-ms)))

(defn- log-run!
  "One line on how the probe of ticket `id` for the pipeline `p` ended."
  [p id {:keys [outcome facts reclaimed gained problem reason]}]
  (run/emit! (case outcome :ran :info :failed :err :warning) (run/label p)
             (str "probed " (sid id) ": "
                  (case outcome
                    :ran (if (or (seq facts) (seq reclaimed))
                           (str/join ", " (for [[k v] (concat facts reclaimed)] (str k " = " (pr-str v))))
                           "nothing changed")
                    :failed (str "failed: " problem)
                    (str (name outcome) ": " reason))
                  (when (seq gained) (str " -> " (str/join ", " (map name gained)))))))

(def ^:private host-needs
  "What a blocked probe lacked that is the host's or its configuration's
  to provide, in words that hold neither a path nor a script's text."
  {:definition "the process says a :probe-cwd this server does not know"
   :script "the server does not serve the process's probe script"
   :checkout "the server holds no checkout of the ticket's repository"
   :scratch "the server can create no scratch directory"})

(defn- failure
  "Why the answer `a` of ticket `id`, its `failures`-th failure in a row,
  counts as a failure of its pipeline, or nil."
  [id {:keys [outcome need]} failures]
  (cond
    (and (= :failed outcome) (<= (long reported-failures) (long failures)))
    (str "the probe of ticket " (sid id) " failed " failures " times in a row")

    (and (= :blocked outcome) (host-needs need))
    (str "the probe of ticket " (sid id) " could not run: " (host-needs need))))

(defn- judged
  "The last outcome of the pipeline `p`, `last-o`, after the answer `a`:
  reported when it is a failure a report is due for. A ticket that failed
  or was blocked for a reason of its own leaves the pipeline as it was."
  [{:keys [repeat-ms] :or {repeat-ms 3600000} :as env} p id a failures last-o now]
  (let [why (failure id a failures)
        report? (schedule/report? last-o (some? why) now repeat-ms)]
    (when report? (run/report! env p {:exit 1} why))
    (cond
      why {:ok? false :reported-at (if report? now (:reported-at last-o))}
      (= :ran (:outcome a)) (do (when (false? (:ok? last-o))
                                  (run/emit! :info (run/label p) "recovered"))
                                {:ok? true})
      :else last-o)))

;; ------------------------------------------------------------ a pass

(defn- looked-up
  "What is to be done about the ready ticket `id`, whose queue entry is
  `entry`: [:run pipeline], [:hold quiet-ms], [:drop] or, for a request
  that no pipeline can serve any more, [:answer a]."
  [{:keys [pipelines] :as probes} s id entry now]
  (let [requested? (= :requested (:state entry))
        row (row-of s (Instant/ofEpochMilli now) id)
        p (when row (pipeline-for probes row))]
    (cond
      (and requested? (nil? p)) [:answer (first pipelines) {:outcome :unprobeable :reason "no pipeline selects it"}]
      requested? [:run p]
      (or (nil? p) (:settled? row) (not (has-probe? row)) (not (due? s p id))) [:drop]
      (and (< (long (:quiet-ms entry)) (long (:quiet-ms p)))
           (< (long now) (min (+ (long (:last entry)) (long (:quiet-ms p)))
                              (+ (long (:first entry)) (long queue/longest-wait-ms)))))
      [:hold (:quiet-ms p)]
      :else [:run p])))

(defn- clock [env] ((:now-ms env #(System/currentTimeMillis))))

(defn- finish!
  "Put the answer `a` of the running probe into the queue; its failures in
  a row."
  [env {:keys [queue]} id a]
  (let [q (swap! queue queue/finished (clock env) a)]
    (if (= :failed (:outcome a)) (get-in q [:waiting id :failures] 1) 0)))

(defn- run-next!
  "Run the next ready probe of the store, if any: [ran? outcomes'], the
  outcomes being the last one of each pipeline by its :id."
  [env {:keys [queue] :as probes} s outcomes]
  (loop []
    (let [now (clock env)
          q @queue
          id (queue/next-run q now)
          entry (get-in q [:waiting id])]
      (if (nil? id)
        [false outcomes]
        (let [[action p answer]
              (try (looked-up probes s id entry now)
                   (catch Exception e
                     (run/emit! :err (str "[" (get-in probes [:ctx :name]) "/probes]")
                                (str "cannot judge ticket " (sid id) ": " (ex-message e)))
                     (if (= :requested (:state entry))
                       [:answer (first (:pipelines probes)) {:outcome :failed :problem "the ticket cannot be judged"}]
                       [:drop])))]
          (case action
            :drop (do (swap! queue queue/dropped id entry) (recur))
            :hold (do (swap! queue queue/hold id p) (recur))
            :answer (do (swap! queue queue/start id (:id p))
                        (finish! env probes id answer)
                        (recur))
            :run (do (swap! queue queue/start id (:id p))
                     (let [a (run-probe! env p id now)
                           failures (finish! env probes id a)
                           t (clock env)]
                       (log-run! p id a)
                       [true (assoc outcomes (:id p)
                                    (judged env p id a failures (get outcomes (:id p)) t))]))))))))

(defn- tokens
  "{ticket-id token} of the store `s`: a token changes whenever the
  ticket's event set does. One query on SQLite, one listing per ticket on
  a file store."
  [s]
  (let [dir (when (nil? (core/db-path)) (java.io.File. (str (core/root)) "tickets"))
        {:keys [ids token-of]} (dc/listing-pass s dir)]
    (into {} (map (juxt identity token-of)) ids)))

(defn begin!
  "What a store's thread starts from: {:tokens :outcomes}. Every open
  ticket a pipeline picks, and whose last probe read less than its log
  holds, is queued. The first time a pipeline's actor and role serve the
  store there are no such records; the tickets without one are then given
  the record of their log as it is, and nothing is probed for them.
  Records of tickets that settled or are gone are removed."
  [env {:keys [queue quiet-ms pipelines] :as probes}]
  (let [s (core/the-store)
        now (clock env)
        seen (tokens s)
        open (remove :settled? (query/warm-selector-rows s (Instant/ofEpochMilli now)))
        keys-of (juxt :as :role)
        root (core/root)
        known (into #{} (filter (fn [[actor role]] (record/baseline? root actor role)))
                    (map keys-of pipelines))]
    (doseq [row open
            :let [id (:id row) p (pipeline-for probes row)]
            :when (and p (has-probe? row))]
      (if (known (keys-of p))
        (when (due? s p id) (swap! queue queue/changed id now quiet-ms))
        (when-not (recorded p id)
          (record/record! root (:as p) (:role p) (str id) (log-digest s id)))))
    (let [open-ids (into #{} (map (comp str :id)) open)]
      (doseq [[actor role :as k] (distinct (map keys-of pipelines))]
        (record/prune! root actor role open-ids)
        (when-not (known k) (record/baseline! root actor role))))
    {:tokens seen :outcomes {}}))

(defn pass!
  "One look at the store: queue the tickets whose token is another one
  than in `state`, then run at most one probe. The next state, with :ran?
  saying whether a probe ran. Its tokens are those from before the run, so
  the next look queues the ticket again for whatever was stored meanwhile,
  and the record then tells the probe's own facts from an event it did not
  read. A ticket nobody writes to keeps its token, so a record that cannot
  be written costs one more probe and no endless repetition."
  [env {:keys [queue quiet-ms] :as probes} {:keys [outcomes] seen :tokens}]
  (let [s (core/the-store)
        current (tokens s)
        now (clock env)]
    (doseq [[id token] current :when (not= token (get seen id))]
      (swap! queue queue/changed id now quiet-ms))
    (when (queue/next-run @queue now) (credit/refresh-delegations!))
    (let [[ran? outcomes] (run-next! env probes s outcomes)]
      {:tokens current :outcomes outcomes :ran? ran?})))

(defn start!
  "Serve the queue of `probes` on a daemon thread inside the store's
  context; a function that ends it after the pass under way. A pass that
  throws is logged and tried again, and a thread that stopped for anything
  worse starts over after a growing delay, since requests are accepted
  whether or not it lives. `env` is what
  tik.pipeline-run/run-scheduled! takes."
  [env {:keys [ctx] :as probes}]
  (let [going? (atom true)
        lbl (str "[" (:name ctx) "/probes]")
        step (fn [f state]
               (try (f state)
                    (catch Exception e
                      (run/emit! :err lbl (str "pass failed: " (ex-message e)))
                      (dissoc state :ran?))))
        serve (fn []
                (try
                  (loop [state nil]
                    (when @going?
                      (let [state (step #(if (:tokens %) (pass! env probes %) (begin! env probes)) state)]
                        (when-not (:ran? state) (Thread/sleep (long poll-ms)))
                        (recur state))))
                  (catch InterruptedException e (throw e))
                  (catch Throwable e
                    (run/emit! :err lbl (str "stopped: " (or (ex-message e) (class e)))))))
        work (bound-fn []
               (context/with-store ctx
                 (binding [core/*exit-fn* (fn [code]
                                            (throw (ex-info (str "tik exit " code)
                                                            {:reason :tik/exit :code code})))]
                   (backoff/supervise! serve (assoc run/restart-policy :stop? (fn [_] (not @going?)))))))]
    (doto (Thread. ^Runnable work (str "tik-probes-" (:name ctx)))
      (.setDaemon true)
      (.start))
    #(reset! going? false)))

;; ------------------------------------------------------------ requests

(defn request!
  "`actor` asks for a probe of ticket `id` of the bound store `s`:
  {:request token}, {:refused :not-selected} when no pipeline picks the
  ticket, or {:over n} when the actor waits for n tickets already."
  [{:keys [queue] :as probes} s actor id most]
  (if-not (some->> (row-of s (core/now) id) (pipeline-for probes))
    {:refused :not-selected}
    (loop []
      (let [q @queue
            [q' {:keys [run] :as r}] (queue/requested q id actor most)]
        (cond
          (not (compare-and-set! queue q q')) (recur)
          run {:request (str (:epoch q) "." run)}
          :else r)))))

(defn- in-words
  "Why a probe did not run, for a client: never a script's text or a path
  of this host, which the answer `a` may hold."
  [{:keys [outcome need busy?]}]
  (case outcome
    :ran nil
    :failed "the probe failed; the server's log says why"
    :unprobeable "there is nothing to probe: the ticket has no repository or subject, its process has no probe, or no pipeline selects it"
    :blocked (cond
               busy? "another probe held the clone of the ticket's repository"
               need (host-needs need "the server lacks what the probe needs")
               :else "the ticket's repo names no directory below the server's store")))

(defn- pairs [facts]
  (vec (for [[k v] facts] {"key" (str k) "value" (pr-str v)})))

(defn request-status
  "What became of the request `token` for ticket `id`, as a message of
  tik.sync-wire, or nil when this process knows no such request."
  [{:keys [queue]} id token]
  (let [q @queue
        [_ epoch run] (re-matches #"([0-9a-f]{8})\.([0-9]{1,18})" (str token))]
    (when (= epoch (:epoch q))
      (when-let [{:keys [state answer]} (queue/request-state q id (parse-long run) (System/currentTimeMillis))]
        (cond-> {"ticket" (str id) "request" token "state" (name state)}
          answer (assoc "outcome" (name (:outcome answer))
                        "facts" (pairs (:facts answer))
                        "reclaimed" (pairs (:reclaimed answer))
                        "gained" (mapv #(subs (str %) 1) (:gained answer)))
          (and answer (in-words answer)) (assoc "reason" (in-words answer)))))))
