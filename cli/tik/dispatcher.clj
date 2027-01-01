;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatcher
  "`tik dispatch`: watch the agent sessions of one role in this account,
  end a stalled one and show them all. The decisions are pure functions in
  tik.dispatch; this namespace runs the configured commands, keeps the
  state file and signals what an ended session left behind.

  A session is no child of this process. It is known only through the
  :list command, read afresh on every look, and ended only through the
  :end command. The dispatcher starts and wakes no session and signs no
  event. A look that could not read the sessions, the processes, the queue
  or a ticket's log ends nothing that depends on it, and says so.

  What it keeps is the working state of one machine, about processes and
  never about tickets: a lock that admits one dispatcher per state
  directory, the last look, and per ticket the count of stalled ends in a
  row with the give-up mark. The CPU readings of tool calls live in memory
  only, so after a restart a tool call is watched for a full :hang before
  it can count as hanging."
  (:require [briko.fs :as bfs]
            [briko.paths :as paths]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :as args]
            [tik.bridge-commit :as bridge-commit]
            [tik.canonical :as canonical]
            [tik.cli-core :as core :refer [die]]
            [tik.context :as context]
            [tik.dispatch :as d]
            [tik.dispatching :as dispatching]
            [tik.render :refer [emit-data]]
            [tik.self :as self]
            [tik.store-registry :as registry])
  (:import (java.io File)
           (java.lang ProcessHandle)))

(def ^:private log-reuse-ms
  "How long a ticket's log that was read answers for: reading it costs the
  server a fold of the whole ticket."
  600000)

(def ^:private leave-alone-ms
  "How long a session in one process is left alone after an end, one that
  failed as well as one that worked: the session can stay on the list for a while, and a
  second end of it would count twice."
  1800000)

(def ^:private stop-grace-ms
  "How long a process an ended session left behind has between TERM and KILL."
  10000)

(def ^:private lock-wait-s
  "How long `run` waits for the lock: `status` holds it for a moment to
  learn whether a dispatcher runs."
  2)

(defn- log
  "Print the `parts` to stderr as one tik dispatch line."
  [& parts]
  (binding [*out* *err*]
    (println (str/join " " (cons "tik dispatch:" parts)))
    (flush)))

;; ------------------------------------------------------------ commands

(defn- captured
  "The stdout of `argv`, or {:problem why} when it did not exit 0 within
  `timeout-ms`."
  [{:keys [runner]} what argv timeout-ms opts]
  (let [{:keys [exit out err]} (self/run-captured argv (merge {:timeout-ms timeout-ms :runner runner} opts))]
    (if (zero? (long exit))
      out
      {:problem (str what " failed (exit " exit "): "
                     (or (last (remove str/blank? (str/split-lines (str err)))) "no message"))})))

(defn- reading
  "What `parse` makes of the output of `argv`, as {:value v}, or
  {:value :unread :problem why}."
  [{:keys [cfg] :as ctx} what argv opts parse]
  (let [out (captured ctx what argv (:read-timeout-ms cfg) opts)
        v (if (map? out) :unread (parse out))]
    (cond-> {:value v}
      (map? out) (assoc :problem (:problem out))
      (and (= :unread v) (string? out)) (assoc :problem (str what " printed something else than expected")))))

(defn- read-sessions [{:keys [cfg] :as ctx}]
  (reading ctx "the session list" (:list cfg) {} d/parse-list))

(defn- read-processes [ctx]
  (reading ctx "the process list" d/processes-argv {:extra-env {"LC_ALL" "C" "TZ" "UTC"}} d/parse-processes))

(defn- read-queue
  "The pids that wait in the queue; none when no queue is configured."
  [{:keys [cfg] :as ctx}]
  (if (:queue cfg)
    (reading ctx "the queue" (:queue cfg) {} d/parse-queue)
    {:value #{}}))

(defn- parse-log
  "The entries of what `tik log --edn` printed, or :unread."
  [text]
  (try (let [v (edn/read-string {:readers canonical/edn-readers} text)]
         (if (vector? v) (d/log-entries v) :unread))
       (catch Exception _ :unread)))

(defn- read-log
  "The log of `ticket`, read by this build's own CLI as a child process: in
  direct mode an unreachable server ends the process that asks it."
  [{:keys [log-argv] :as ctx} ticket]
  (reading ctx (str "the log of " ticket) (log-argv ticket) (context/child-env-options) parse-log))

(defn- log-of
  "[mem' reading] of the log of `ticket`, from memory for ten minutes
  unless `fresh?`; a failed reading is kept as long."
  [{:keys [now] :as ctx} mem ticket fresh?]
  (let [{:keys [at reading]} (get-in mem [:logs ticket])]
    (if (and at (not fresh?) (< (- (long (now)) (long at)) (long log-reuse-ms)))
      [mem reading]
      (let [r (read-log ctx ticket)]
        [(assoc-in mem [:logs ticket] {:at (now) :reading r}) r]))))

;; ------------------------------------------------------------ one look

(defn- judge-with-log
  "[mem' judged problem] for the judging `input`: its ticket's log is read
  only when everything else already calls the session stalled."
  [{:keys [cfg actor] :as ctx} mem input fresh?]
  (let [first-look (d/judge input cfg)]
    (if-not (:needs-log? first-look)
      [mem (assoc first-look :input input) nil]
      (let [[mem {:keys [value problem]}] (log-of ctx mem (:ticket (:session input)) fresh?)
            input (cond-> input
                    (not= :unread value) (assoc :log {:own (d/last-event-of value actor)}))]
        [mem (assoc (d/judge input cfg) :input input) problem]))))

(defn- count-looks
  "The memory of how many looks in a row called each session of `judged`
  stalled, while it wrote nothing and kept its process."
  [before judged]
  (into {} (for [{:keys [verdict input]} judged
                 :when (= :stalled verdict)
                 :let [{:keys [id pid last-output]} (:session input)
                       same (get before id)]]
             [id {:pid pid :last-output last-output
                  :looks (if (and same (= [pid last-output] ((juxt :pid :last-output) same)))
                           (inc (long (:looks same)))
                           1)}])))

(defn- observe
  "Read everything once and judge every session: [mem' look], the look
  {:sessions :table :judged :problems :held}, :sessions :unread when the list
  was not read, and :held the line naming the sessions a group holds back. With `fresh` a ticket's log is read again for this look."
  [{:keys [cfg now] :as ctx} mem fresh]
  (let [sessions (read-sessions ctx)
        table (read-processes ctx)
        queue (read-queue ctx)
        t (now)
        unread (cond-> []
                 (= :unread (:value table)) (conj "the process list")
                 (= :unread (:value queue)) (conj "the queue"))
        tools (d/track (:tools mem) {:sessions (:value sessions) :table (:value table) :waiters (:value queue)}
                       t (:hang-ms cfg))
        mem (assoc mem :tools tools)
        listed (if (= :unread (:value sessions)) [] (:value sessions))
        [mem judged problems]
        (reduce (fn [[mem judged problems] s]
                  (let [[mem j problem]
                        (judge-with-log ctx mem {:session s :tools (vec (vals (get tools (:id s))))
                                                 :unread unread :log nil :now t}
                                        (= fresh (:ticket s)))]
                    [mem (conj judged j) (cond-> problems problem (conj problem))]))
                [mem [] []] listed)
        [judged groups] (d/group judged (:groups mem) cfg)
        held (for [j judged :when (= :held-group (:verdict j))] (:ticket (:session (:input j))))]
    [(if (= :unread (:value sessions))
       mem
       (assoc mem :groups groups :stalled (count-looks (:stalled mem) judged)))
     {:sessions (:value sessions)
      :table (:value table)
      :judged judged
      :problems (into (vec (keep :problem [sessions table queue])) problems)
      :held (when (seq held) (str "fell silent together, held back: " (str/join ", " held)))}]))

;; ------------------------------------------------------------ state

(defn- state-file ^File [dir] (io/file (str dir) "state.edn"))
(defn- lock-file ^File [dir] (io/file (str dir) "lock"))
(defn- retry-dir ^File [dir] (io/file (str dir) "retry"))

(defn read-state
  "The state kept in `dir`, nil when there is none. Throws when it cannot
  be read: a dispatcher that lost the give-up marks would offer the
  given-up tickets for a restart."
  [dir]
  (let [f (state-file dir)]
    (when (.exists f)
      (let [x (try (edn/read-string (slurp f)) (catch Exception _ nil))]
        (if (d/valid-state? x)
          x
          (throw (ex-info (str "the state file " f " cannot be read; it holds the count of stalled ends"
                               " and the given-up tickets, so repair it, or remove it to forget them")
                          {:reason :dispatch/state})))))))

(defn- write-state! [{:keys [dir]} state]
  (bfs/atomic-write! (str (state-file dir))
                     (binding [*print-namespace-maps* false *print-length* nil *print-level* nil]
                       (str (pr-str state) "\n"))
                     {:private? true}))

(defn- retried
  "The tickets `tik dispatch retry` named since the dispatcher last looked."
  [dir]
  (vec (sort (filter d/ticket-id? (map #(.getName ^File %) (.listFiles (retry-dir dir)))))))

(defn- newest
  "The later of the instants `xs`, nils left out."
  [xs]
  (when-let [xs (seq (remove nil? xs))] (reduce max xs)))

(defn- clear-marks
  "[mem' tickets' problems]: the mark of each given-up ticket goes once its
  log holds an event that deals with it."
  [{:keys [cfg] :as ctx} mem tickets]
  (reduce (fn [[mem tickets problems] [id entry]]
            (if-not (:given-up entry)
              [mem tickets problems]
              (let [[mem {:keys [value problem]}] (log-of ctx mem id false)]
                (cond
                  (= :unread value) [mem tickets (conj problems problem)]
                  (d/cleared? entry value (:observed cfg))
                  (do (log "an event deals with" id "- it is no longer given up")
                      [mem (dissoc tickets id) problems])
                  :else [mem tickets problems]))))
          [mem tickets []] tickets))

;; ------------------------------------------------------------ ending

(defn- alive
  "Those of the remembered `procs` that `table` still holds under the same
  pid and start time."
  [table procs]
  (filterv #(= (d/identity-of %) (some-> (get table (:pid %)) d/identity-of)) procs))

(defn- stop-leftovers!
  "Stop each of `procs`, the processes of an ended session's tool calls,
  that still runs: TERM, and KILL for what remains ten seconds later. The
  process list is read before each signal, so a pid used again is never
  signalled. Returns the problem, or nil."
  [{:keys [signal! now sleep] :as ctx} ticket procs]
  (letfn [(left [] (let [{:keys [value problem]} (read-processes ctx)]
                     (if problem {:problem problem} {:procs (alive value procs)})))
          (send! [ps kill?]
            (doseq [{:keys [pid]} ps]
              (log (if kill? "KILL" "TERM") "to process" pid "that the session of" ticket "left behind")
              (signal! pid kill?)))]
    (when (seq procs)
      (let [{ps :procs problem :problem} (left)]
        (cond
          problem (str "what the ended session of " ticket " left behind is unknown: " problem)
          (seq ps)
          (do (send! ps false)
              (let [deadline (+ (long (now)) (long stop-grace-ms))]
                (loop []
                  (let [{ps :procs problem :problem} (left)]
                    (cond
                      problem (str "what the ended session of " ticket " left behind is unknown: " problem)
                      (empty? ps) nil
                      (< (long (now)) deadline) (do (sleep 500) (recur))
                      :else (do (send! ps true) nil)))))))))))

(defn- candidate
  "The judged session to end now: stalled for two looks in a row, not one
  the end command ran for lately, the one silent for longest. The state
  file knows the last end of a ticket too, so a restarted dispatcher does
  not end a session again that stays on the list."
  [{:keys [now]} mem state judged]
  (->> judged
       (filter (fn [{:keys [verdict input]}]
                 (let [{:keys [id ticket pid]} (:session input)
                       ended (get-in state [:tickets ticket])]
                   (and (= :stalled verdict)
                        (<= 2 (long (get-in mem [:stalled id :looks] 0)))
                        (>= (long (now)) (long (get-in mem [:left-alone [id pid] :until] 0)))
                        (or (not= pid (:pid ended))
                            (>= (long (now)) (+ (long (:ended-at ended 0)) (long leave-alone-ms))))))))
       (sort-by #(d/silent-since (:session (:input %))))
       first))

(defn- still-runs?
  "Is the session `id` still busy in the process `pid`? True as well when the
  list cannot be read, since nothing then shows that it ended."
  [ctx id pid]
  (let [{:keys [value]} (read-sessions ctx)]
    (or (= :unread value)
        (boolean (some #(= [id pid "working" "busy"] ((juxt :id :pid :state :status) %)) value)))))

(defn- end!
  "End the session of the judged `j`, unless a fresh look finds it changed:
  [mem' state']. Count and mark are on disk before the end command runs,
  and are taken back when it fails and the session still runs. An end command
  can fail after it stopped the session; that end took place."
  [{:keys [cfg actor now] :as ctx} mem state j]
  (let [{:keys [id ticket pid last-output]} (:session (:input j))
        [mem look] (observe ctx mem ticket)
        again (first (filter #(= id (:id (:session (:input %)))) (:judged look)))
        entries (get-in mem [:logs ticket :reading :value])]
    (if-not (and (= :stalled (:verdict again))
                 (= [pid last-output] ((juxt :pid :last-output) (:session (:input again)))))
      (do (log "the session of" ticket "is left alone:" (or (:why again) "it is not listed any more"))
          [mem state])
      (let [own-pid (.pid (ProcessHandle/current))
            procs (->> (:tool-pids (:session (:input again)))
                       (mapcat #(d/tree (:table look) %))
                       (remove #(= own-pid (:pid %)))
                       distinct vec)
            before (get-in state [:tickets ticket])
            entry (d/after-end before entries {:actor actor :pid pid :now (now)
                                               :counted? (not (:grouped? again))} cfg)
            ended (-> state (assoc-in [:tickets ticket] entry) (assoc :last-end (now)))
            _ (write-state! ctx ended)
            _ (log "ending the session of" ticket "-" (:why again)
                   (if (:given-up entry) "- the ticket is given up" ""))
            r (captured ctx "the end command" (d/end-argv cfg ticket) (:end-timeout-ms cfg) {})
            failure (when (map? r) (:problem r))
            leave-alone (fn [mem why]
                          (assoc-in mem [:left-alone [id pid]]
                                    (cond-> {:until (+ (long (now)) (long leave-alone-ms))} why (assoc :why why))))]
        (if (and failure (still-runs? ctx id pid))
          (let [state (if before (assoc-in state [:tickets ticket] before) (update state :tickets dissoc ticket))
                why (str "the session of " ticket " was not ended: " failure)]
            (log why)
            [(leave-alone mem why)
             (update state :problems conj why)])
          (let [why (when failure (str "the session of " ticket " ended, but " failure))
                problems (keep identity [why (stop-leftovers! ctx ticket procs)])]
            (run! log problems)
            [(leave-alone mem why) (update ended :problems into problems)]))))))

(defn- drop-retries!
  "Remove the retry requests for `tickets`, which the state file holds."
  [{:keys [dir]} tickets]
  (doseq [t tickets] (.delete (io/file (retry-dir dir) t))))

(defn look!
  "One look: apply the retries, read and judge every session, write the
  state file and, in mode :end, end at most one stalled session.
  `mem` is what this process remembers between looks and `state` what the
  file holds; returns both as they are after the look."
  [{:keys [cfg dir now] :as ctx} mem state]
  (let [retries (retried dir)
        [mem {:keys [sessions judged problems held]}] (observe ctx mem nil)
        read? (not= :unread sessions)
        tickets (d/forget (:tickets state) retries)
        [mem tickets log-problems] (clear-marks ctx mem tickets)
        t (long (now))
        left-alone (into {} (filter (fn [[_ f]] (< t (long (:until f))))) (:left-alone mem))
        state (-> state
                  (assoc :mode (:mode cfg)
                         :looked-at t
                         :tickets (if read? (d/restarted tickets sessions) tickets)
                         :last-start (newest (cons (:last-start state) (when read? (map :started sessions))))
                         :problems (-> problems (into log-problems) (into (keep :why (vals left-alone)))
                                       (cond-> held (conj held)) distinct vec))
                  (cond-> read? (assoc :sessions (mapv d/session-row judged))))
        mem (-> mem
                (assoc :left-alone left-alone)
                (update :logs #(into {} (filter (fn [[_ l]] (< (- t (long (:at l))) (long log-reuse-ms)))) %)))]
    (write-state! ctx state)
    (drop-retries! ctx retries)
    (if-let [j (when (= :end (:mode cfg)) (candidate ctx mem state judged))]
      (let [[mem state] (end! ctx mem state j)]
        (write-state! ctx state)
        [mem state])
      [mem state])))

;; ------------------------------------------------------------ the verbs

(defn- signal-process!
  "Send TERM, or KILL with `kill?`, to the process `pid`, if it exists."
  [pid kill?]
  (let [h (ProcessHandle/of (long pid))]
    (when (.isPresent h)
      (let [^ProcessHandle p (.get h)]
        (if kill? (.destroyForcibly p) (.destroy p))))))

(defn- cli-log-argv
  "The argv of this build's CLI that prints the log of `ticket` from the
  store this invocation chose."
  [opts ticket]
  (self/argv (or (self/cli-command!) (die "dispatch: this process cannot name its own tik executable"))
             (self/runtime-properties)
             (concat (when registry/*selected* ["--store" registry/*selected*])
                     ["log" ticket "--edn"]
                     (when (:actor opts) ["--actor" (:actor opts)]))))

(defn- role-of
  "The role --role names, with or without the colon of a keyword."
  [opts]
  (let [role (str/replace (str (:role opts)) #"^:" "")]
    (if (re-matches #"[A-Za-z0-9][A-Za-z0-9._-]*" role)
      role
      (die "dispatch needs --role, the role whose sessions this account runs"))))

(defn- store-label
  "What names the store in the state directory: its registered name, else
  the last part of its path with a digest of the whole."
  []
  (or (:name (registry/named-entry))
      (let [f (.getCanonicalFile (io/file (str (core/root))))]
        (str (.getName f) "-" (subs (canonical/sha256-hex (str f)) 0 8)))))

(defn- read-config [opts]
  (let [file (:config opts)]
    (d/check-config (or (args/read-edn-file (io/file (paths/expand-home (str file))))
                        (die (str "no such dispatch config file: " file))))))

(defn- state-dir
  "The state directory `cfg` names, else the one of the store and `role`
  below $XDG_STATE_HOME/tik/dispatch."
  [cfg role]
  (if-let [d (:state-dir cfg)]
    (paths/expand-home d)
    (str (io/file (paths/state-home) "tik" "dispatch" (str (store-label) "-" role)))))

(defn- required-config [opts]
  (when-not (:config opts) (die "dispatch needs --config, the file that names its commands"))
  (read-config opts))

(defn context
  "What the looks of `cfg` need: `more` replaces the clock, the sleep, the
  signals or the runner."
  [cfg dir opts more]
  (merge {:cfg cfg :dir dir :actor (args/actor opts)
          :log-argv (partial cli-log-argv opts)
          :now #(System/currentTimeMillis)
          :sleep #(Thread/sleep (long %))
          :signal! signal-process!
          :runner nil}
         more))

(defn command-problems
  "What is wrong with the commands a look runs, each tried once."
  [ctx]
  (vec (keep :problem [(read-sessions ctx) (read-queue ctx) (read-processes ctx)])))

(defn- dispatching?
  "Does a dispatcher hold the lock of the state directory `dir`?"
  [dir]
  (let [f (lock-file dir)]
    (and (.exists f)
         (try ((bridge-commit/file-lock f 0) (constantly false))
              (catch clojure.lang.ExceptionInfo e
                (or (contains? (ex-data e) ::bridge-commit/unavailable) (throw e)))))))

(defn- look-forever!
  "Look once per :interval until the process ends. A look that throws is
  logged, and the next one starts from what was remembered before it."
  [{:keys [cfg sleep] :as ctx} state]
  (loop [mem {} state state]
    (let [[mem state] (try (look! ctx mem state)
                           (catch Exception e
                             (log "a look failed:" (or (ex-message e) (.getName (class e))))
                             [mem (or (try (read-state (:dir ctx)) (catch Exception _ nil)) state)]))]
      (sleep (:interval-ms cfg))
      (recur mem state))))

(defn run-dispatcher!
  "Hold the lock of the state directory of `ctx` and look until the process
  ends. Dies when another dispatcher holds the lock or a command a look
  needs does not work."
  [{:keys [cfg dir] :as ctx} role]
  (bfs/ensure-private-directory! dir {:existing :narrow})
  (let [state (read-state dir)
        held (try
               ((bridge-commit/file-lock (lock-file dir) lock-wait-s)
                (fn []
                  (let [state (merge {:tik/dispatch d/state-version :sessions [] :tickets {} :problems []}
                                     (read-state dir)
                                     {:pid (.pid (ProcessHandle/current)) :role role :mode (:mode cfg)})]
                    (write-state! ctx state)
                    (when-let [problems (seq (command-problems ctx))]
                      (die (str "tik dispatch: not started, " (str/join "; " problems))))
                    (log "watching the sessions of" role "as" (:actor ctx) "in mode" (name (:mode cfg)))
                    (look-forever! ctx state))))
               (catch clojure.lang.ExceptionInfo e
                 (or (::bridge-commit/unavailable (ex-data e)) (throw e))))]
    (die (str "tik dispatch: another dispatcher watches " role
              (when-let [pid (:pid state)] (str " (pid " pid ")")) ": " held))))

(defn- print-status
  "The status `st` for people."
  [st]
  (println (str (:role st) ": "
                (if (:running st) (str "dispatcher running in mode " (:mode st)) "no dispatcher runs")
                (when (:looked-at st) (str ", last look " (:looked-at st)))))
  (doseq [{:keys [ticket id verdict why last-output tools]} (:sessions st)]
    (println (str "  " (or ticket id "(unnamed)") "  " verdict " - " why
                  (when last-output (str "; last output " last-output))
                  (when (seq tools)
                    (str "; tool calls "
                         (str/join ", " (for [t tools]
                                          (str (:pid t) (if (:waits t) " waiting" (str " " (:cpu-s t) " s CPU"))))))))))
  (doseq [t (:restart st)] (println (str "  to start again: " t)))
  (doseq [{:keys [ticket since stalls]} (:given-up st)]
    (println (str "  given up: " ticket " after " stalls " stalled end(s), " since)))
  (doseq [[k label] [[:last-start "last session start"] [:last-end "last stalled end"]] :when (k st)]
    (println (str "  " label ": " (k st))))
  (doseq [p (:problems st)] (println (str "  problem: " p))))

(defn- cmd-check
  "Try every command once and print the verdicts. Reads only."
  [opts runner]
  (let [role (role-of opts)
        cfg (required-config opts)
        [_ {:keys [judged problems held]}] (observe (context cfg nil opts {:runner runner}) {} nil)
        st (d/status role false {:mode (:mode cfg) :looked-at (System/currentTimeMillis)
                                 :sessions (mapv d/session-row judged)
                                 :problems (cond-> problems held (conj held))})]
    (when-not (emit-data opts (dissoc st :running))
      (print-status st))
    (when (seq problems) (core/exit! 1))))

(defn- cmd-status
  "Print what the dispatcher last saw, from its files alone. A directory
  without a state file is named, since a wrong one looks like a role with
  nothing to report."
  [opts]
  (let [role (role-of opts)
        dir (state-dir (when (:config opts) (read-config opts)) role)
        state (some-> (read-state dir) (update :tickets d/forget (retried dir)))
        st (cond-> (d/status role (dispatching? dir) state)
             (nil? state) (update :problems conj (str "no dispatcher has written a state file in " dir)))]
    (when-not (emit-data opts st)
      (print-status st))))

(defn- cmd-retry
  "Ask the dispatcher to forget the stalled ends of a ticket and its mark."
  [opts prefix]
  (let [role (role-of opts)
        dir (state-dir (when (:config opts) (read-config opts)) role)
        known (keys (:tickets (read-state dir)))
        found (when-not (str/blank? prefix) (filterv #(str/starts-with? % prefix) known))]
    (case (count found)
      0 (die (str "no stalled end of ticket " (pr-str prefix) " is recorded for " role))
      1 (let [rd (retry-dir dir)]
          (bfs/ensure-private-directory! (str rd) {:existing :narrow})
          (spit (io/file rd (first found)) "")
          (println (str (first found) " may be started again")))
      (die (str (pr-str prefix) " names several tickets: " (str/join ", " (sort found)))))))

(defn cmd-dispatch
  "dispatch run | check | status | retry <ticket>, and plan, why and
  policy, which ask the store (tik.dispatching)."
  [{:keys [pos opts runner] :as parsed}]
  (case (first pos)
    ("plan" "why" "policy") (dispatching/cmd-dispatch parsed)
    "run" (let [role (role-of opts)
                cfg (required-config opts)]
            (run-dispatcher! (context cfg (state-dir cfg role) opts {:runner runner}) role))
    "check" (cmd-check opts runner)
    "status" (cmd-status opts)
    "retry" (cmd-retry opts (second pos))
    (die "usage: tik dispatch run|check --role R --config F | status --role R | retry <ticket> --role R | plan --role R | why <ticket> --role R | policy … --role R")))
