;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatch
  "The pure half of `tik dispatch`: what the supervisor of a role's agent
  sessions decides, with no clock, store or process in sight.
  tik.dispatcher runs the commands and hands their output to these
  functions, which compose in one direction:

    config file --check-config--> cfg
    command output --parse-list, parse-queue, parse-processes--> readings
    readings x tool memory --track--> tool memory, with the CPU of each tool call
    session x its tool calls x its ticket's log --judge--> verdict
    verdicts x group memory --group--> verdicts, those that fell silent together held
    ticket entry x log --after-end, cleared?--> count of stalled ends and give-up mark
    all of it --status--> what `tik dispatch status` prints

  An instant is a number of epoch milliseconds in here and an ISO-8601
  string in the status. A reading that could not be made is :unread, never
  an empty one, so nothing is concluded from it."
  (:require [briko.json :as json]
            [clojure.math :as math]
            [clojure.string :as str]
            [tik.canonical :as canonical])
  (:import (java.time Duration Instant LocalDateTime ZoneOffset)
           (java.time.format DateTimeFormatter)
           (java.util Locale)))

;; ------------------------------------------------------------ config

(def defaults
  "The settings of a config file that leaves them out. :observed names the
  facts bridges and probes record; one of them says nothing about whether
  somebody dealt with a ticket."
  {:mode :report
   :queue nil
   :interval "PT1M"
   :quiet "PT1H"
   :hang "PT3H"
   :together "PT10M"
   :busy-cpu 60
   :give-up-after 2
   :read-timeout "PT30S"
   :end-timeout "PT5M"
   :observed [[:pr] [:merge] [:gate] [:session] [:ci :standing]
              [:plan :standing] [:result :standing] [:repo :class]]
   :state-dir nil})

(defn- refuse
  "Throw the refusal of the setting `k`: `why`."
  [k why]
  (throw (ex-info (str "dispatch config: " k " " why) {:reason :dispatch/config :key k})))

(defn- millis
  "The positive ISO-8601 duration `x` of setting `k` in milliseconds."
  [k x]
  (let [ms (when (string? x)
             (try (.toMillis (Duration/parse x)) (catch Exception _ nil)))]
    (if (and ms (pos? (long ms)) (<= (long ms) Integer/MAX_VALUE))
      ms
      (refuse k (str "must be a positive ISO-8601 duration of at most 24 days, not " (pr-str x))))))

(defn- argv
  "The command `x` of setting `k`, a non-empty vector of non-empty strings."
  [k x]
  (if (and (vector? x) (seq x) (every? #(and (string? %) (seq %)) x))
    x
    (refuse k (str "must be a vector of strings, not " (pr-str x)))))

(defn check-config
  "The settings of the parsed config file `c`, durations in milliseconds
  under a key ending in -ms. Throws an ex-info naming the key that is
  unknown, missing or malformed."
  [c]
  (when-not (map? c)
    (throw (ex-info "dispatch config: the file must hold a map" {:reason :dispatch/config})))
  (when-let [k (first (sort-by str (remove (conj (set (keys defaults)) :list :end) (keys c))))]
    (refuse k "is not a setting"))
  (let [{:keys [mode queue busy-cpu give-up-after observed state-dir] :as m} (merge defaults c)
        cfg {:mode mode
             :list (argv :list (:list m))
             :end (argv :end (:end m))
             :queue (when (some? queue) (argv :queue queue))
             :interval-ms (millis :interval (:interval m))
             :quiet-ms (millis :quiet (:quiet m))
             :hang-ms (millis :hang (:hang m))
             :together-ms (millis :together (:together m))
             :busy-cpu busy-cpu
             :give-up-after give-up-after
             :read-timeout-ms (millis :read-timeout (:read-timeout m))
             :end-timeout-ms (millis :end-timeout (:end-timeout m))
             :observed observed
             :state-dir state-dir}]
    (when-not (contains? #{:report :end} mode) (refuse :mode "must be :report or :end"))
    (when-not (some #(str/includes? % "{ticket}") (:end cfg))
      (refuse :end "must hold {ticket}, the ticket whose session it ends"))
    (when (< (long (:hang-ms cfg)) (long (:quiet-ms cfg))) (refuse :hang "must not be shorter than :quiet"))
    (when-not (and (number? busy-cpu) (pos? (double busy-cpu)))
      (refuse :busy-cpu "must be a positive number of CPU seconds an hour"))
    (when-not (and (int? give-up-after) (pos? (long give-up-after)))
      (refuse :give-up-after "must be a positive integer"))
    (when-not (and (vector? observed)
                   (every? #(and (vector? %) (seq %) (every? keyword? %)) observed))
      (refuse :observed "must be a vector of fact paths, such as [[:pr] [:ci :standing]]"))
    (when-not (or (nil? state-dir) (and (string? state-dir) (seq state-dir)))
      (refuse :state-dir "must be a path"))
    cfg))

(defn end-argv
  "The command `cfg` configures to end the session of `ticket`."
  [cfg ticket]
  (mapv #(str/replace % "{ticket}" ticket) (:end cfg)))

;; ------------------------------------------------------------ readings

(def ^:private uuid-pattern
  #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

(defn ticket-id?
  "Is `x` a full ticket id? Only such a string goes into a command or a
  file name."
  [x]
  (boolean (and (string? x) (re-matches uuid-pattern x))))

(defn- text? [x] (and (string? x) (not (str/blank? x))))
(defn- pid? [x] (and (int? x) (< 1 (long x))))

(def ^:private list-keys
  "Status key -> [the key the list command prints, what a value must be]."
  {:ticket ["ticket" ticket-id?]
   :id ["id" text?]
   :state ["state" text?]
   :status ["status" text?]
   :pid ["pid" pid?]
   :started ["startedAt" int?]
   :last-output ["lastOutputAt" int?]
   :tool-pids ["toolPids" #(and (sequential? %) (every? pid? %))]
   :waiting-for ["waitingFor" text?]})

(defn- needed-keys
  "The keys a session in `state` is judged by. Only a working session has
  a status, and only a busy one is measured."
  [state status]
  (cond-> [:ticket :id :state]
    (= "working" state) (conj :status)
    (and (= "working" state) (= "busy" status)) (conj :pid :started :last-output :tool-pids)))

(defn- session
  "One entry of the list as a session; a value of the wrong kind is
  absent, and :missing names the absent keys the session is judged by as
  the list command spells them."
  [m]
  (let [s (into {} (for [[k [json-key valid?]] list-keys
                         :let [v (get m json-key)] :when (valid? v)]
                     [k v]))]
    (assoc s :missing (vec (for [k (needed-keys (:state s) (:status s)) :when (not (contains? s k))]
                             (first (list-keys k)))))))

(defn- parse-json
  "The JSON value of `text`, or :unread."
  [text]
  (try (json/parse-string text) (catch Exception _ :unread)))

(defn parse-list
  "The sessions in `text`, what the list command printed, or :unread when
  it is not a JSON array of objects."
  [text]
  (let [v (parse-json text)]
    (if (and (sequential? v) (every? map? v)) (mapv session v) :unread)))

(defn parse-queue
  "The set of pids that wait in the queue whose status `text` is, or
  :unread when it is not a JSON object whose \"waiters\" all name a pid."
  [text]
  (let [v (parse-json text)
        waiters (when (map? v) (get v "waiters"))]
    (if (and (sequential? waiters) (every? #(and (map? %) (pid? (get % "pid"))) waiters))
      (into #{} (map #(get % "pid")) waiters)
      :unread)))

(def processes-argv
  "The command that lists every process with its parent, start and CPU time."
  ["ps" "-axo" "pid=,ppid=,lstart=,time="])

(def ^:private process-line
  #"\s*(\d+)\s+(\d+)\s+(\w{3}\s+\w{3}\s+\d+\s+\d+:\d+:\d+\s+\d{4})\s+(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)\s*")

(def ^:private ^DateTimeFormatter start-format
  (DateTimeFormatter/ofPattern "EEE MMM d HH:mm:ss yyyy" Locale/ENGLISH))

(defn- process
  "One line of the process list as {:pid :ppid :start :cpu-s}, or nil when
  the line is damaged. macOS writes the CPU time as minutes, seconds and
  hundredths, Linux as days, hours, minutes and seconds."
  [line]
  (when-let [[_ pid ppid start days hours minutes seconds] (re-matches process-line line)]
    (try
      {:pid (parse-long pid)
       :ppid (parse-long ppid)
       :start (-> (LocalDateTime/parse (str/replace start #"\s+" " ") start-format)
                  (.toInstant ZoneOffset/UTC)
                  .toEpochMilli)
       :cpu-s (+ (* 86400.0 (parse-long (or days "0")))
                 (* 3600.0 (parse-long (or hours "0")))
                 (* 60.0 (parse-long minutes))
                 (parse-double seconds))}
      (catch Exception _ nil))))

(defn parse-processes
  "{pid process} of `text`, what `processes-argv` printed, or :unread when
  it holds no process or a line that is not one."
  [text]
  (let [ps (map process (remove str/blank? (str/split-lines (str text))))]
    (if (and (seq ps) (every? some? ps))
      (into {} (map (juxt :pid identity)) ps)
      :unread)))

(defn identity-of
  "What names the process `p` for good: a pid alone is used again."
  [p]
  [(:pid p) (:start p)])

(defn tree
  "The process `pid` of `table` and everything below it, `pid` first;
  empty when the table does not hold it."
  [table pid]
  (let [children (group-by :ppid (vals table))]
    (loop [found [] seen #{} todo (if-let [p (get table pid)] [p] [])]
      (if-let [p (first todo)]
        (if (seen (:pid p))
          (recur found seen (rest todo))
          (recur (conj found p) (conj seen (:pid p)) (concat (rest todo) (children (:pid p)))))
        found))))

;; ------------------------------------------------------------ tool calls

(defn- measure
  "The memory of one tool call whose processes are `procs` at `now`, from
  `before`, its memory of the last look or nil. The CPU time it had used at
  first sight is not known to be recent, so it does not count; a process
  that appeared later counts whole. Time in the queue starts the
  observation anew."
  [before procs waits? now hang-ms]
  (let [now (long now)
        used (into {} (map (juxt identity-of :cpu-s)) procs)
        gained (when before
                 (reduce-kv (fn [sum p s] (+ (double sum) (max 0.0 (- (double s) (double (get-in before [:used p] 0.0))))))
                            0.0 used))]
    {:pid (:pid (first procs))
     :waits waits?
     :used used
     :since (if (or waits? (nil? before)) now (:since before))
     :samples (if (or waits? (nil? before))
                []
                (->> (conj (:samples before) [now gained])
                     (filterv (fn [[at _]] (< (- now (long at)) (long hang-ms))))))}))

(defn track
  "The memory of every running tool call, {session id {process identity
  tool}}, after a look that read `sessions`, the process table and the
  waiters of the queue at `now`. A look that could not read the table or
  the queue leaves the memory as it was."
  [memory {:keys [sessions table waiters]} now hang-ms]
  (if (some #{:unread} [sessions table waiters])
    memory
    (into {}
          (for [{:keys [id tool-pids]} sessions
                :when (and id (seq tool-pids))
                :let [tools (into {} (for [pid (distinct tool-pids)
                                           :let [procs (tree table pid)] :when (seq procs)
                                           :let [k (identity-of (first procs))]]
                                       [k (measure (get-in memory [id k]) procs
                                                   (boolean (some #(contains? waiters (:pid %)) procs))
                                                   now hang-ms)]))]
                :when (seq tools)]
            [id tools]))))

(defn cpu-seconds
  "The CPU seconds `tool` was seen to use within the hang time."
  [tool]
  (reduce + 0.0 (map second (:samples tool))))

(defn- works?
  "Does `tool` use CPU, or is it too new to tell?"
  [tool {:keys [hang-ms busy-cpu]} now]
  (or (< (- (long now) (long (:since tool))) (long hang-ms))
      (>= (double (cpu-seconds tool)) (* (double busy-cpu) (/ (double hang-ms) 3600000.0)))))

;; ------------------------------------------------------------ the log

(defn log-entries
  "What the rule needs of `log`, the entries `tik log --edn` printed:
  {:at :type :actor :path :digest} each. The log prints no event ids, so
  the digest of an entry stands for it."
  [log]
  (vec (for [{:keys [at type actor body]} log
             :let [event {:at at :type type :actor actor :body body}]]
         {:at (.toEpochMilli ^Instant at)
          :type type
          :actor actor
          :path (:fact/path body)
          :digest (subs (canonical/sha256-hex (canonical/emit event)) 0 32)})))

(defn last-event-of
  "The time of the last entry of `actor` in `entries`, or nil."
  [entries actor]
  (transduce (comp (filter #(= actor (:actor %))) (map :at))
             (completing (fn [a b] (if a (max (long a) (long b)) b)))
             nil entries))

;; ------------------------------------------------------------ the rule

(defn- minutes
  "The duration `ms` in whole minutes, for a reason."
  [ms]
  (str (quot (long ms) 60000) " min"))

(defn silent-since
  "When `session` fell silent: its last output or its start, whichever is
  later, since one that continues a conversation carries that one's output.
  Nil when the list gives no last output."
  [{:keys [last-output started]}]
  (when last-output (max (long last-output) (long (or started 0)))))

(defn judge
  "What the session `s` is at `now`, as {:verdict :why}. `tools` are its
  tool calls (`track`), `unread` names the readings this look lacks, and
  `log` is {:own instant-or-nil} once its ticket's log was read. The log is
  needed only for a session everything else calls stalled; the answer then
  carries :needs-log?. The first line that applies wins, and :stalled is
  what no line spares."
  [{:keys [session tools unread log now]} {:keys [quiet-ms hang-ms queue busy-cpu] :as cfg}]
  (let [{:keys [state status missing waiting-for]} session
        silent (some->> (silent-since session) long (- (long now)))
        verdict (fn [v & why] {:verdict v :why (str/join why)})]
    (cond
      (seq missing) (verdict :not-judged "the list gives no " (str/join ", " missing))
      (seq unread) (verdict :not-judged "not read: " (str/join ", " unread))

      (= "blocked" state)
      (if (str/includes? (str/lower-case (str waiting-for)) "permission")
        (verdict :permission "waits for a permission")
        (verdict :question "waits for " (or waiting-for "an answer")))

      (or (contains? #{"done" "stopped" "failed"} state)
          (and (= "working" state) (= "idle" status)))
      (verdict :ended-turn "its turn ended: " (if (= "working" state) status state))

      (not (and (= "working" state) (= "busy" status)))
      (verdict :not-judged "unknown state " state (when status (str ", status " status)))

      (< (long silent) (long quiet-ms)) (verdict :active "last output " (minutes silent) " ago")
      (some :waits tools) (verdict :tool-waits "a tool call waits in the queue")

      (some #(works? % cfg now) tools)
      (verdict :tool-works "a tool call uses CPU or was not yet watched for " (minutes hang-ms))

      (and (seq tools) (nil? queue))
      (verdict :tool-unknown "a tool call runs, and no :queue says whether it waits")

      (nil? log) (assoc (verdict :not-judged "the log of its ticket was not read") :needs-log? true)

      (and (:own log) (< (- (long now) (long (:own log))) (long quiet-ms)))
      (verdict :own-event "signed an event " (minutes (- (long now) (long (:own log)))) " ago")

      :else
      (verdict :stalled "no output for " (minutes silent)
               (if (seq tools)
                 (str ", and its tool calls used less than " busy-cpu " CPU seconds an hour")
                 " and no tool call")))))

(defn- silent?
  "Would the session of the judged `j` be stalled if no silence were too
  short and its log named no event?"
  [{:keys [input]} cfg]
  (= :stalled (:verdict (judge (assoc input :log {}) (assoc cfg :quiet-ms 0)))))

(defn- clusters
  "`members` ({:since …}) in runs whose neighbours fell silent within
  `together-ms` of each other."
  [members together-ms]
  (reduce (fn [runs m]
            (let [prev (peek (peek runs))]
              (if (and prev (<= (- (long (:since m)) (long (:since prev))) (long together-ms)))
                (conj (pop runs) (conj (peek runs) m))
                (conj runs [m]))))
          [] (sort-by :since members)))

(defn group
  "Hold back the stalled sessions of `judged` ({:input :verdict :why} each)
  that fell silent together with another one, which a usage limit or an
  outage looks like: [judged' memory']. Such a session is :held-group until
  every member of its group was silent for the hang time; it then is
  :stalled again and marked :grouped?.

  A session counts as a member before its own silence is long enough to be
  stalled: the first of a group reaches the quiet time up to `:together`
  before the last, and would be ended as if it were alone. A run without a
  stalled member is no group, since working sessions write all the time.
  `memory`, {session id start of its silence}, keeps a session grouped while
  it stays silent, also when the others recover or are ended."
  [judged memory {:keys [together-ms hang-ms] :as cfg}]
  (let [now-of #(long (:now (:input %)))
        member (fn [j] (let [s (:session (:input j))] {:id (:id s) :since (silent-since s) :verdict (:verdict j)}))
        runs (->> judged (filter #(silent? % cfg)) (map member))
        runs (clusters runs together-ms)
        run-of (into {} (for [run runs, m run] [(:id m) run]))
        memory' (into {} (for [run runs, {:keys [id since]} run
                               :when (or (and (next run) (some #(= :stalled (:verdict %)) run))
                                         (= since (get memory id)))]
                           [id since]))
        hold (fn [{:keys [verdict] :as j}]
               (let [{:keys [id]} (member j)
                     run (run-of id)]
                 (if (and (= :stalled verdict) (contains? memory' id))
                   (if (every? #(>= (- (now-of j) (long (:since %))) (long hang-ms)) run)
                     (assoc j :grouped? true)
                     (assoc j :verdict :held-group
                            :why (str (:why j) "; fell silent together with "
                                      (if (next run) (str (dec (count run)) " more") "others"))))
                   j)))]
    [(mapv hold judged) memory']))

;; ------------------------------------------------------------ ends and marks

(def ^:private fact-events #{:fact/assert :fact/retract :fact/dispute})

(defn- unseen
  "The `entries` that `entry`, what is remembered of a ticket, does not hold."
  [entry entries]
  (remove #(contains? (:seen entry #{}) (:digest %)) entries))

(defn after-end
  "What is remembered of a ticket once its stalled session, whose process
  is `pid`, is ended at `now`. `entry` is what was remembered and `entries`
  its log. An event the own `actor` signed since the last end is progress
  and starts the count again; output is none, since a restarted session
  always writes some. An end that does not count (`counted?`) leaves the
  count alone. At :give-up-after ends the ticket is given up instead of
  being offered for a restart."
  [entry entries {:keys [actor pid now counted?]} {:keys [give-up-after]}]
  (let [progress? (some #(= actor (:actor %)) (unseen entry entries))
        stalls (cond-> (if progress? 0 (long (:stalls entry 0))) counted? inc)
        given-up (or (:given-up entry) (when (>= stalls (long give-up-after)) now))]
    (cond-> {:stalls stalls :seen (into #{} (map :digest) entries) :pid pid :ended-at now
             :restart? (nil? given-up)}
      given-up (assoc :given-up given-up))))

(defn cleared?
  "Does the log `entries` hold a new event that deals with the given-up
  ticket of `entry`: a migration, or a fact event on a path no prefix in
  `observed` covers? Who signed it does not matter, since one actor can
  hold a bridge's role and answer a need."
  [entry entries observed]
  (boolean (some (fn [{:keys [type path]}]
                   (or (= :process/migrate type)
                       (and (fact-events type)
                            (not-any? #(= % (vec (take (count %) path))) observed))))
                 (unseen entry entries))))

(defn forget
  "`tickets` after `tik dispatch retry` named the ids `retried`: no count
  and no mark is left of them, and each is offered for a restart, since no
  event moved it."
  [tickets retried]
  (reduce (fn [m id]
            (if-let [entry (get m id)]
              (assoc m id (-> (dissoc entry :given-up) (assoc :stalls 0 :restart? true)))
              m))
          tickets retried))

(defn restarted
  "`tickets` without the restart offer of each one that a session in
  `sessions` works on again, in another process than the ended one."
  [tickets sessions]
  (reduce (fn [m {:keys [ticket state pid]}]
            (if (and (= "working" state) pid (get-in m [ticket :restart?])
                     (not= pid (get-in m [ticket :pid])))
              (assoc-in m [ticket :restart?] false)
              m))
          tickets sessions))

;; ------------------------------------------------------------ status

(defn iso
  "The instant `ms` as an ISO-8601 string, nil for nil."
  [ms]
  (some-> ms long Instant/ofEpochMilli str))

(defn session-row
  "The judged session `j` as the status shows it."
  [{:keys [input verdict why]}]
  (let [{:keys [session tools log now]} input
        {:keys [ticket id state status started last-output]} session]
    {:ticket ticket :id id :state state :status status
     :age-s (when started (quot (- (long now) (long started)) 1000))
     :last-output (iso last-output)
     :last-own-event (iso (:own log))
     :tools (mapv (fn [t] {:pid (:pid t) :waits (:waits t) :cpu-s (math/round (cpu-seconds t))})
                  (sort-by :pid tools))
     :verdict (name verdict) :why why}))

(def state-version
  "The version of the state file's format."
  1)

(defn valid-state?
  "Is `x` a state file this version wrote?"
  [x]
  (and (map? x) (= state-version (:tik/dispatch x)) (map? (:tickets x)) (vector? (:sessions x))))

(defn status
  "What `tik dispatch status` prints for `role` from the state file's
  `state`, nil when there is none; `running?` says whether a dispatcher
  holds the lock."
  [role running? state]
  (let [tickets (sort-by key (:tickets state))]
    {:running running?
     :role role
     :mode (some-> (:mode state) name)
     :looked-at (iso (:looked-at state))
     :sessions (vec (:sessions state))
     :restart (vec (for [[id e] tickets :when (:restart? e)] id))
     :given-up (vec (for [[id e] tickets :when (:given-up e)]
                      {:ticket id :since (iso (:given-up e)) :stalls (:stalls e)}))
     :last-start (iso (:last-start state))
     :last-end (iso (:last-end state))
     :problems (vec (:problems state))}))
