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
    sessions x marks --plan-readings--> what the server is asked with
    entry of its answer --prompt--> what a started session reads
    all of it --status--> what `tik dispatch status` prints

  An instant is a number of epoch milliseconds in here and an ISO-8601
  string in the status. A reading that could not be made is :unread, never
  an empty one, so nothing is concluded from it."
  (:require [briko.json :as json]
            [clojure.math :as math]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.dispatch-marks :as marks])
  (:import (java.time Duration Instant LocalDateTime ZoneOffset)
           (java.time.format DateTimeFormatter)
           (java.util Locale)))

;; ------------------------------------------------------------ config

(def defaults
  "The settings of a config file that leaves them out. :observed names the
  facts bridges and probes record; one of them says nothing about whether
  somebody dealt with a ticket. :echo names those a start or an end of a
  session causes itself."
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
   :start nil
   :readings nil
   :prompt nil
   :start-timeout "PT5M"
   :echo [[:session]]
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

(def ^:private placeholder #"\{([^{}\s]*)\}")

(def ^:private prompt-fields
  #{"ticket" "title" "role" "why" "request" "explain" "status"})

(defn- templates
  "The prompt texts `x`, {:start text :wake text}."
  [x]
  (when-not (and (map? x) (= #{:start :wake} (set (keys x))) (every? #(and (string? %) (not (str/blank? %))) (vals x)))
    (refuse :prompt "must be {:start text :wake text}"))
  (doseq [text (vals x) [_ field] (re-seq placeholder text)]
    (when-not (prompt-fields field)
      (refuse :prompt (str "holds {" field "}; it can hold " (str/join ", " (map #(str "{" % "}") (sort prompt-fields)))))))
  x)

(defn- fact-paths
  "The fact paths `x` of setting `k`."
  [k x]
  (if (and (vector? x) (every? #(and (vector? %) (seq %) (every? keyword? %)) x))
    x
    (refuse k "must be a vector of fact paths, such as [[:pr] [:ci :standing]]")))

(defn check-config
  "The settings of the parsed config file `c`, durations in milliseconds
  under a key ending in -ms. Throws an ex-info naming the key that is
  unknown, missing or malformed."
  [c]
  (when-not (map? c)
    (throw (ex-info "dispatch config: the file must hold a map" {:reason :dispatch/config})))
  (when-let [k (first (sort-by str (remove (conj (set (keys defaults)) :list :end) (keys c))))]
    (refuse k "is not a setting"))
  (let [{:keys [mode queue busy-cpu give-up-after state-dir] :as m} (merge defaults c)
        optional (fn [k f] (when (some? (get m k)) (f (get m k))))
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
             :observed (fact-paths :observed (:observed m))
             :start (optional :start #(argv :start %))
             :readings (optional :readings #(argv :readings %))
             :prompt (optional :prompt templates)
             :start-timeout-ms (millis :start-timeout (:start-timeout m))
             :echo (fact-paths :echo (:echo m))
             :state-dir state-dir}]
    (when-not (contains? #{:report :end :run} mode) (refuse :mode "must be :report, :end or :run"))
    (doseq [k (when (= :run mode) [:start :readings :prompt])]
      (when-not (get cfg k) (refuse k "is missing: :mode :run needs it")))
    (when-not (or (nil? (:start cfg)) (some #(str/includes? % "{ticket}") (:start cfg)))
      (refuse :start "must hold {ticket}, the ticket whose session it starts"))
    (when-not (some #(str/includes? % "{ticket}") (:end cfg))
      (refuse :end "must hold {ticket}, the ticket whose session it ends"))
    (when (< (long (:hang-ms cfg)) (long (:quiet-ms cfg))) (refuse :hang "must not be shorter than :quiet"))
    (when-not (and (number? busy-cpu) (pos? (double busy-cpu)))
      (refuse :busy-cpu "must be a positive number of CPU seconds an hour"))
    (when-not (and (int? give-up-after) (pos? (long give-up-after)))
      (refuse :give-up-after "must be a positive integer"))
    (when-not (or (nil? state-dir) (and (string? state-dir) (seq state-dir)))
      (refuse :state-dir "must be a path"))
    cfg))

(defn- for-ticket [argv ticket] (mapv #(str/replace % "{ticket}" ticket) argv))

(defn end-argv
  "The command `cfg` configures to end the session of `ticket`."
  [cfg ticket]
  (for-ticket (:end cfg) ticket))

(defn start-argv
  "The command `cfg` configures to start, resume or wake the session of
  `ticket`."
  [cfg ticket]
  (for-ticket (:start cfg) ticket))

;; ------------------------------------------------------------ readings

(def ^:private uuid-pattern
  #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

(defn ticket-id?
  "Is `x` a full ticket id? Only such a string goes into a command or a
  file name."
  [x]
  (boolean (and (string? x) (re-matches uuid-pattern x))))

(defn one-line
  "`text` as one line of a log or a status: every run of control characters
  and line breaks is a space."
  [text]
  (str/trim (str/replace (str text) #"[\p{Cc}\u2028\u2029]+" " ")))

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
    (assoc (cond-> s (:waiting-for s) (update :waiting-for one-line))
           :missing (vec (for [k (needed-keys (:state s) (:status s)) :when (not (contains? s k))]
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

;; ------------------------------------------------------------ the server's answer

(defn- small-count? [x] (and (int? x) (<= 0 (long x))))

(defn parse-readings
  "{:cap :open :unstartable} of `text`, what the readings command printed,
  or :unread when it is no JSON object with a cap. :open is absent when the
  command does not name it: the server then knows that nobody counted."
  [text]
  (let [v (parse-json text)
        {:strs [cap open unstartable]} (when (map? v) v)]
    (if (and (small-count? cap) (<= (long cap) 1000)
             (or (nil? open) (and (map? open) (every? small-count? (vals open))))
             (or (nil? unstartable) (and (map? unstartable) (every? ticket-id? (keys unstartable))
                                         (every? text? (vals unstartable)))))
      (cond-> {:cap cap :unstartable (or unstartable {})} open (assoc :open open))
      :unread)))

(defn- activity
  "How much a session occupies its ticket, lowest first."
  [{:keys [state status]}]
  (cond (and (= "working" state) (not= "idle" status)) 0
        (= "blocked" state) 1
        (= "working" state) 2
        (contains? #{"done" "stopped" "failed"} state) 3
        :else 0))

(defn by-ticket
  "{ticket session} of `sessions`: of several sessions of one ticket the one
  that is at work, else the youngest."
  [sessions]
  (into {} (for [[ticket ss] (group-by :ticket sessions) :when ticket]
             [ticket (first (sort-by (juxt activity #(- (long (:started % 0)))) ss))])))

(def ^:private most-sessions
  "How many sessions the server takes in one question."
  100)

(defn- shortened [s n] (let [s (str s)] (if (< (long n) (count s)) (str (subs s 0 (dec (long n))) "…") s)))

(defn- asked-session
  "The session `s` as the server reads it, with the last start of `mark`.
  A state this version does not know counts as working, so that no second
  session starts beside it."
  [{:keys [ticket id state status pid waiting-for]} mark]
  (let [known? (contains? #{"working" "blocked" "done" "stopped" "failed"} state)]
    (cond-> {:ticket ticket :id (shortened (or id "unnamed") 200) :state (if known? state "working") :process (some? pid)}
      (and known? (contains? #{"busy" "idle"} status)) (assoc :status status)
      waiting-for (assoc :waiting-for (shortened waiting-for 200))
      mark (assoc :started (cond-> {:heads (:heads mark)}
                             (:request mark) (assoc :request (Instant/ofEpochMilli (:request mark))))))))

(defn plan-readings
  "The readings of one question to the server: the sessions with their
  marks, what the readings command answered (`account`, nil when it failed),
  the tickets to start again, and `held`, {ticket reason} the marks hold
  back."
  [{:keys [sessions marks tickets account held starter]}]
  (let [listed (by-ticket sessions)
        [asked beyond] (split-at most-sessions (sort-by (juxt activity :ticket) (vals listed)))
        again (into (sorted-set) (for [[id e] tickets :when (:restart? e)] id))
        again (into again (for [id (keys listed) :when (marks/restart? (get marks id) starter)] id))]
    (cond-> {:sessions (mapv #(asked-session % (get marks (:ticket %))) asked)
             :restart (vec again)
             :unstartable (update-vals (merge (:unstartable account)
                                              (into {} (map #(vector (:ticket %) "its session is one too many for a question")) beyond)
                                              held)
                                       #(shortened % 300))}
      account (assoc :cap (:cap account))
      (:open account) (assoc :open (:open account)))))

(defn parse-answer
  "The server's answer in `text` for `role`, its ticket ids as strings,
  {:refused why} when it is one this version must not act on, or :unread."
  [text role]
  (let [v (try (canonical/parse text) (catch Exception _ :unread))
        lists [:continue :start :next :end :keep]
        entry? (fn [e] (and (map? e) (ticket-id? (str (:ticket e)))))]
    (cond
      (not (map? v)) :unread
      (not= 1 (:format v)) {:refused (str "the server's answer has the format " (pr-str (:format v)) ", and this tik knows 1")}
      (not (and (keyword? (:role v)) (= role (subs (str (:role v)) 1))))
      {:refused (str "the server answered for the role " (pr-str (:role v)) " instead of " role)}
      (not (and (every? #(and (sequential? (get v %)) (every? entry? (get v %))) lists)
                (every? #(and (sequential? (:heads %)) (every? text? (:heads %))) (mapcat v [:continue :start :next])))) :unread
      :else (reduce (fn [v k] (update v k (partial mapv #(update % :ticket str)))) v (conj lists :held)))))

(defn why-text
  "The reason of the answer's `entry` in words."
  [{:keys [why]}]
  (let [k (if (map? why) (:key why) why)]
    (case k
      :requested "asked for"
      :restart "to be started again"
      :moved "its ticket moved"
      :settled "its ticket is settled"
      :other-role "its ticket waits on another role"
      (if (keyword? k) (str "next in the order, by " (name k)) "next in the order"))))

;; ------------------------------------------------------------ the prompt

(def ^:private most-prompt-bytes (* 200 1024))

(defn- cut
  "`text` within `budget` UTF-8 bytes, with a line that says so when it was
  longer."
  [text budget]
  (let [bs (.getBytes ^String text "UTF-8")
        note "\n[cut here: the text is longer than a prompt may hold]\n"]
    (if (<= (alength bs) (long budget))
      text
      (str (str/replace (String. bs 0 (int (- (long budget) (count note))) "UTF-8") #"\uFFFD+$" "") note))))

(defn- share
  "[a b] cut to fit together: each has half, and what one leaves the other
  takes."
  [a b]
  (let [size #(alength (.getBytes ^String % "UTF-8"))
        half (quot (long most-prompt-bytes) 2)
        budget (fn [other] (max half (- (long most-prompt-bytes) (long (size other)))))]
    [(cut a (budget b)) (cut b (budget a))]))

(defn prompt-needs
  "Which of :explain and :status the prompt `template` holds."
  [template]
  (filterv #(str/includes? template (str "{" (name %) "}")) [:explain :status]))

(defn prompt
  "`template` filled for the answer's `entry`. `texts` holds what
  `tik explain` and `tik status` printed. Inserted text is not read for
  placeholders again."
  [template role {:keys [ticket title requested] :as entry} {:keys [explain status]}]
  (let [[explain status] (share (str explain) (str status))
        fields {"ticket" ticket "title" (str title) "role" role "why" (why-text entry)
                "request" (if requested (str (:note requested) " (by " (:by requested) ")") "")
                "explain" explain "status" status}]
    (str/replace template placeholder (fn [[_ field]] (fields field)))))

(defn last-line
  "The last line of `text` for a log, nil when there is none: without
  control characters and at most 600 characters."
  [text]
  (some-> (last (remove str/blank? (str/split-lines (str text))))
          one-line (shortened 600)))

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
  (and (map? x) (= state-version (:tik/dispatch x)) (map? (:tickets x)) (vector? (:sessions x))
       (or (nil? (:marks x)) (and (map? (:marks x)) (every? marks/mark? (vals (:marks x)))))))

(defn retried
  "`state` after `tik dispatch retry` named the ids: the count, the give-up
  mark, the mark of the last start and the time of the last end are gone,
  and each is offered for a restart. A start that is not settled keeps its mark, so that no second one
  runs beside it. `sessions` are those listed now: only a session in another
  process ends the offer. An id the state does not know is left out."
  [state ids sessions]
  (let [listed (by-ticket sessions)
        row? (into #{} (map :ticket) (:sessions state))]
    (reduce (fn [state id]
              (let [mark (get-in state [:marks id])
                    pid (:pid (listed id))]
                (if-not (or mark (row? id) (listed id) (get-in state [:tickets id]))
                  state
                  (cond-> (update state :tickets
                                  #(forget (update % id (fn [e] (or e {:stalls 0 :seen #{}}))) [id]))
                    (and mark (not (marks/open? mark))) (update :marks dissoc id)
                    (get-in state [:ends id]) (update :ends dissoc id)
                    pid (assoc-in [:tickets id :pid] pid)))))
            state ids)))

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
     :marks (vec (for [[id m] (sort-by key (:marks state))]
                   {:ticket id :outcome (name (:outcome m)) :since (iso (:at m)) :why (:why m)}))
     :slots (:slots (:answer state))
     :policy (:policy (:answer state))
     :next (vec (:next (:answer state)))
     :last-refused (some-> (:last-refused state) (update :at iso))
     :problems (vec (:problems state))}))
