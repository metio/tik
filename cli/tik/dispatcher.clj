;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatcher
  "`tik dispatch`: watch the agent sessions of one role in this account,
  end a stalled one, carry out what the server answers for the role, and
  show them all. The decisions are pure functions in tik.dispatch and
  tik.dispatch-marks; this namespace runs the configured commands, keeps
  the state file and signals what an ended session left behind.

  A session is no child of this process. It is known only through the
  :list command, read afresh on every look, ended only through the :end
  command and started, resumed or woken only through the :start command. A
  look that could not read the sessions, the processes, the queue or a
  ticket's log ends nothing that depends on it, and says so.

  Which ticket is next is the server's answer to `tik dispatch plan`, asked
  again before every action. This process holds no order, limit or
  selector, and it signs no event.

  What it keeps is the working state of one machine, about processes and
  never about tickets: a lock that admits one dispatcher per state
  directory, the last look, per ticket the count of stalled ends in a row
  with the give-up mark, the mark of its last start, and when its session
  was last ended. Losing it can repeat a start and changes no stage. The CPU
  readings of tool calls live in memory only, so after a restart a tool
  call is watched for a full :hang before it can count as hanging."
  (:require [briko.fs :as bfs]
            [briko.json :as json]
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
            [tik.dispatch-marks :as marks]
            [tik.dispatching :as dispatching]
            [tik.render :refer [emit-data]]
            [tik.self :as self]
            [tik.store-registry :as registry])
  (:import (java.io File)
           (java.lang ProcessHandle)
           (java.nio.file Files)))

(def ^:private log-reuse-ms
  "How long a ticket's log that was read answers for: reading it costs the
  server a fold of the whole ticket."
  600000)

(def ^:private leave-alone-ms
  "How long a session in one process is left alone after an end, one that
  failed as well as one that worked: the session can stay on the list for a while, and a
  second end of it would count twice."
  1800000)

(def ^:private end-repeat-ms
  "How long a session that stays on the list after it was ended is not
  ended again for the same reason."
  86400000)

(def ^:private stop-wait-ms
  "How long a session may take to stop after an end command that failed."
  30000)

(def ^:private most-logs "How many logs the marks of one look may ask for." 10)
(def ^:private most-acts "How many starts and ends one look may carry out." 50)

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
    (println (d/one-line (str/join " " (cons "tik dispatch:" parts))))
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
                     (or (d/last-line err) "no message"))})))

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
  [{:keys [tik-argv] :as ctx} ticket]
  (reading ctx (str "the log of " ticket) (tik-argv ["log" ticket "--edn"]) (context/child-env-options) parse-log))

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

(defn- retries-in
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
  "Does the session `id` still run in the process `pid` after an end command
  that failed? A session can stop a while after the command gave up on it,
  so it is asked for half a minute. True as well when the list cannot be
  read, since nothing then shows that it ended."
  [{:keys [now sleep] :as ctx} id pid]
  (let [deadline (+ (long (now)) (long stop-wait-ms))]
    (loop []
      (let [{:keys [value]} (read-sessions ctx)]
        (cond
          (= :unread value) true
          (not-any? #(and (= [id pid] ((juxt :id :pid) %)) (not (contains? #{"done" "stopped" "failed"} (:state %)))) value) false
          (< (long (now)) deadline) (do (sleep 5000) (recur))
          :else true)))))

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

;; ------------------------------------------------------------ the server's answer

;; A RUN is one look's work on the answer: {:mem :state :sessions :account
;; :starter :held :seen :asking :answer :said :stop?}. :held are the tickets
;; the marks hold back, {ticket reason}, :seen the digests of the logs read,
;; :asking the blocked sessions that asked in two looks in a row, and :said
;; the lines that stand as long as their decision does.

(defn- decision
  "Print one decision: its time, tag, ticket and reason."
  [{:keys [now]} tag ticket why]
  (log (d/iso (now)) tag ticket (or why "")))

(defn- say
  "Print a decision that stands, unless it was printed before and stood
  since. One per `tag` and `about` stands at a time."
  ([ctx run tag ticket why] (say ctx run tag ticket why ticket))
  ([ctx run tag ticket why about]
   (let [k [tag about]]
     (when-not (or (= why (get-in run [:said k])) (= why (get-in run [:mem :said k])))
       (decision ctx tag ticket why))
     (assoc-in run [:said k] why))))

(defn- problem
  "`run` with the problem `why`, which is printed once while it lasts."
  [ctx run why]
  (-> (say ctx run "PROBLEM" "-" why why)
      (update-in [:state :problems] #(vec (distinct (conj (vec %) why))))))

(defn- hold [ctx run ticket why]
  (-> (say ctx run "HELD" ticket why) (assoc-in [:held ticket] why)))

(defn- save! [ctx run] (write-state! ctx (:state run)) run)

(defn- advance
  "`state` after the `event` of the start of `ticket`. A start that took
  place or failed has used the offer of a restart; one that never ran leaves
  it."
  [state ticket event]
  (let [before (get-in state [:marks ticket])
        after (marks/step before event)]
    (cond-> (if after (assoc-in state [:marks ticket] after) (update state :marks dissoc ticket))
      (and (marks/open? before) (not= after (:prior before)) (get-in state [:tickets ticket]))
      (assoc-in [:tickets ticket :restart?] false))))

(defn- settle
  "`state` with every open start that the listed `sessions` settle."
  [{:keys [cfg now]} state sessions]
  (let [listed (d/by-ticket sessions)]
    (reduce-kv (fn [state ticket mark]
                 (if-let [event (marks/settling mark (listed ticket) (now) (:start-timeout-ms cfg))]
                   (advance state ticket event)
                   state))
               state (:marks state))))

(defn- file-bytes
  "The content of the file `path`, nil when it is none, cannot be read or is
  larger than `most` bytes."
  [path most]
  (let [f (io/file path)]
    (when (and (.isFile f) (<= (.length f) (long most)))
      (try (Files/readAllBytes (.toPath f)) (catch java.io.IOException _ nil)))))

(defn- ask
  "[run answer] of one question to the server, by this build's own CLI as a
  child process: an unreachable server is then a failed reading. nil for an
  answer that cannot be acted on."
  [{:keys [dir role tik-argv] :as ctx} {:keys [state sessions account held starter] :as run}]
  (let [file (str (io/file (str dir) "readings.edn"))
        _ (bfs/atomic-write! file
                             (canonical/emit (d/plan-readings {:sessions sessions :marks (:marks state) :tickets (:tickets state)
                                                               :account account :held held :starter starter}))
                             {:private? true})
        {:keys [value] why :problem}
        (reading ctx "the server's answer" (tik-argv ["dispatch" "plan" "--role" role "--readings" file "--edn"])
                 (context/child-env-options) #(d/parse-answer % role))]
    (cond
      why [(problem ctx run why) nil]
      (:refused value) [(problem ctx run (:refused value)) nil]
      :else [(assoc run :answer value) value])))

(defn- digest-log
  "[run digest] of what counts in the log of `ticket`, nil with a problem
  when it cannot be read. A log is read once per look."
  [{:keys [cfg] :as ctx} run ticket]
  (if-let [digest (get-in run [:seen ticket])]
    [run digest]
    (let [{:keys [value] why :problem} (read-log ctx ticket)]
      (if (= :unread value)
        [(problem ctx run why) nil]
        (let [digest (marks/seen value (:echo cfg))]
          [(assoc-in run [:seen ticket] digest) digest])))))

(defn- sift
  "`run` with the ticket of the answer's `entry` held when its mark says so."
  [ctx {:keys [state starter] :as run} {:keys [ticket] :as entry}]
  (let [facts {:mark (get-in state [:marks ticket])
               :restart? (get-in state [:tickets ticket :restart?])
               :given-up? (some? (get-in state [:tickets ticket :given-up]))
               :starter starter}
        verdict (marks/sift entry facts)
        read-log? (= :read-log (:do verdict))]
    (if (and read-log? (not (get-in run [:seen ticket])) (<= (long most-logs) (long (:logs run 0))))
      (hold ctx run ticket "not judged yet, this look read enough logs")
      (let [[run digest] (if read-log? (digest-log ctx (update run :logs (fnil inc 0)) ticket) [run nil])
            {:keys [why] :as verdict} (cond (not read-log?) verdict
                                            digest (marks/sift entry (assoc facts :seen digest))
                                            :else {:do :hold :why "its log could not be read"})]
        (case (:do verdict)
          :go run
          :hold (hold ctx run ticket why)
          :echo (-> run
                    (update :state advance ticket {:event :echoed :heads (:heads entry)})
                    (as-> run (hold ctx run ticket why))))))))

(defn- offers [answer] (mapcat answer [:continue :start :next]))

(defn- ask-sifted
  "[run answer] once the answer offers no ticket a mark holds back. Each
  round holds at least one more ticket, so the rounds end."
  [ctx run]
  (loop [run run]
    (let [[run answer] (ask ctx run)
          sifted (when answer (reduce (partial sift ctx) run (remove #(contains? (:held run) (:ticket %)) (offers answer))))]
      (cond
        (nil? answer) [run nil]
        (= (:held run) (:held sifted)) [sifted answer]
        :else (recur sifted)))))

(defn- end-due?
  "May the session of `ticket` be ended for `cause` now? One that stays on the
  list is not ended for the same reason on every look."
  [{:keys [now]} state ticket cause]
  (let [{before :cause :keys [until]} (get-in state [:ends ticket])]
    (or (nil? until) (not= cause before) (<= (long until) (long (now))))))

(defn- actions
  "What the `answer` asks for, in the order it is carried out: ends, then
  sessions that go on, then starts."
  [ctx {:keys [state asking]} answer]
  (concat (for [{:keys [ticket why] :as e} (:end answer) :when (end-due? ctx state ticket why)]
            (assoc e :do :end :cause why :text (d/why-text e)))
          (for [{:keys [ticket why]} (:keep answer)
                :when (and (= :blocked why) (asking ticket) (end-due? ctx state ticket :question))]
            {:do :end :ticket ticket :cause :question :text (asking ticket)})
          (for [e (:continue answer)] (assoc e :do :wake :text (d/why-text e)))
          (for [e (:start answer)] (assoc e :do :start :text (d/why-text e)))))

(defn- texts
  "[texts problem]: what `tik explain` and `tik status` print for `ticket`,
  as far as the prompt `template` holds them."
  [{:keys [cfg actor tik-argv] :as ctx} ticket template]
  (reduce (fn [[found _] k]
            (let [args (case k :explain ["explain" ticket "--actor" actor] :status ["status" ticket])
                  out (captured ctx (str "tik " (name k) " " ticket) (tik-argv args) (:read-timeout-ms cfg) (context/child-env-options))]
              (if (map? out) (reduced [nil (:problem out)]) [(assoc found k out) nil])))
          [{} nil] (d/prompt-needs template)))

(defn- start!
  "Start, resume or wake the session of the offered `entry`. The mark is on
  disk before the command runs, so a dispatcher that dies in between finds
  an open start and settles it from the session list."
  [{:keys [cfg runner now role] :as ctx} run {:keys [ticket] how :do :as entry}]
  (let [template (get (:prompt cfg) how)
        [run digest] (digest-log ctx run ticket)
        [found why] (when digest (texts ctx ticket template))]
    (if-not found
      (hold ctx (cond-> run why (as-> run (problem ctx run why))) ticket "what its prompt needs could not be read")
      (let [request (some-> (get-in entry [:requested :at]) inst-ms)
            pid (:pid ((d/by-ticket (:sessions run)) ticket))
            run (-> run
                    (update :state advance ticket {:event :start :heads (:heads entry) :seen digest :request request :pid pid
                                                   :starter (:starter run) :at (now)})
                    (update-in [:state :ends] dissoc ticket)
                    (update-in [:mem :said] dissoc ["HELD" ticket])
                    (cond-> (get-in run [:state :tickets ticket :given-up])
                      (update-in [:state :tickets ticket] #(-> (dissoc % :given-up) (assoc :stalls 0)))))]
        (save! ctx run)
        (decision ctx (if (= :wake how) "WAKE" "START") ticket (:text entry))
        (let [{:keys [exit out err]} (self/run-captured (d/start-argv cfg ticket)
                                                        {:timeout-ms (:start-timeout-ms cfg) :runner runner
                                                         :in (d/prompt template role entry found)})
              why (or (d/last-line err) (d/last-line out) (str "it exited " exit))
              run (update run :state advance ticket
                          (if (= 124 exit) {:event :deadline} {:event :exited :exit exit :why why}))
              refused (fn [run tag]
                        (decision ctx tag ticket why)
                        (assoc-in run [:state :last-refused] {:ticket ticket :at (now) :why why}))]
          (save! ctx (case (long exit)
                       0 (assoc-in run [:held ticket] "it was started in this look")
                       75 (assoc (refused run "REFUSED") :stop? true)
                       (-> (refused run "FAILED") (assoc-in [:held ticket] (str "the start failed: " why))))))))))

(defn- end-for!
  "End the session of `ticket` for `cause`. What the end leaves is on disk
  before the command runs and is taken back when the session outlives a
  command that failed. Until the command returned, the end is noted as one
  that may have failed, so that a dispatcher that dies in between ends the
  session soon after. The digest of the log is dropped afterwards: what is
  signed while the command runs is news to the session."
  [{:keys [cfg now] :as ctx} run {:keys [ticket cause text]}]
  (let [session ((d/by-ticket (:sessions run)) ticket)
        [run digest] (if (= :question cause) (digest-log ctx (update run :seen dissoc ticket) ticket) [run nil])]
    (if (and (= :question cause) (nil? digest))
      (update run :asking dissoc ticket)
      (let [before (:state run)
            event {:event :ended :cause cause :listed? true :seen digest :why text :at (now)}
            noted (fn [state ms & {:as more}]
                    (assoc-in state [:ends ticket] (merge {:cause cause :until (+ (long (now)) (long ms))} more)))
            ended (-> before (advance ticket event) (cond-> (= :settled cause) (update :tickets dissoc ticket)))
            _ (write-state! ctx (noted ended leave-alone-ms))
            _ (decision ctx "END" ticket text)
            r (captured ctx "the end command" (d/end-argv cfg ticket) (:end-timeout-ms cfg) {})
            failure (when (map? r) (:problem r))
            run (update run :seen dissoc ticket)]
        (if (and failure (still-runs? ctx (:id session) (:pid session)))
          (let [why (str "the session of " ticket " was not ended: " failure)]
            (decision ctx "FAILED" ticket why)
            (save! ctx (-> (assoc run :state (noted before leave-alone-ms :problem why))
                           (update-in [:state :problems] conj why))))
          (let [{:keys [value]} (read-sessions ctx)
                listed? (or (= :unread value) (contains? (d/by-ticket value) ticket))
                run (assoc run :state (if (and (= :other-role cause) (not listed?))
                                        (-> ended (advance ticket (assoc event :listed? false)) (update :ends dissoc ticket))
                                        (noted ended end-repeat-ms)))]
            (save! ctx (if failure (problem ctx run (str "the session of " ticket " ended, but " failure)) run))))))))

(defn- standing-questions
  "[memory {ticket reason}]: for how many looks in a row each session of
  `judged` stood at a question while the answer kept it as blocked, and the
  tickets of those that did in two."
  [before judged answer]
  (let [blocked (into #{} (comp (filter #(= :blocked (:why %))) (map :ticket)) (:keep answer))
        found (for [{:keys [verdict why input]} judged
                    :let [{:keys [id ticket pid]} (:session input)]
                    :when (and (= :question verdict) (blocked ticket))]
                [[id pid] ticket why (inc (long (get before [id pid] 0)))])]
    [(into {} (for [[k _ _ n] found] [k n]))
     (into {} (for [[_ ticket why n] found :when (<= 2 (long n))] [ticket why]))]))

(defn- summary
  "What the state file keeps of the last `answer` for the status. `left` are
  the actions it asks for that were not carried out."
  [answer left]
  (let [row (fn [slot? {:keys [ticket title text] what :do}]
              {:ticket ticket :title (some-> title d/one-line) :do (name what) :why (some-> text d/one-line) :slot slot?})]
    {:slots (select-keys (:slots answer) [:cap :policy :held :free])
     :policy {:state (some-> (:state (:policy answer)) name)
              :broken (mapv pr-str (:broken (:policy answer)))}
     :next (into (mapv (partial row true) left)
                 (map #(row false (assoc % :do (if (:how %) :wake :start) :text (d/why-text %))))
                 (:next answer))}))

(defn- carry-out!
  "`run` after the actions the server's answers ask for, each on an answer of
  its own; in a mode other than :run they are only named."
  [{:keys [cfg] :as ctx} run judged]
  (loop [run run n 0]
    (let [[run answer] (ask-sifted ctx run)
          run (if (or (nil? answer) (pos? n))
                run
                (let [[questions asking] (standing-questions (get-in run [:mem :questions]) judged answer)]
                  (-> run (assoc :asking asking) (assoc-in [:mem :questions] questions))))
          left (when answer (actions ctx run answer))
          finish (fn [run left]
                   (assoc-in run [:state :answer] (summary answer left)))]
      (cond
        (nil? answer) (cond-> run (zero? n) (update :mem dissoc :questions))
        (not= :run (:mode cfg))
        (finish (reduce (fn [run {:keys [ticket text] what :do}]
                          (say ctx run (str "WOULD-" (str/upper-case (name what))) ticket text))
                        run left)
                left)
        (or (empty? left) (<= (long most-acts) n)) (finish run left)
        :else
        (let [action (first left)
              run ((if (= :end (:do action)) end-for! start!) ctx run action)
              {:keys [value] why :problem} (when-not (:stop? run) (read-sessions ctx))]
          (cond
            (:stop? run) (finish run left)
            (= :unread value) (finish (problem ctx run why) (rest left))
            :else (recur (assoc run :sessions value) (inc n))))))))

(defn- serve!
  "[mem state] after this look asked the server and did what it answers."
  [{:keys [cfg now] :as ctx} mem state sessions judged]
  (let [{account :value why :problem} (if (:readings cfg)
                                        (reading ctx "the readings command" (:readings cfg) {} d/parse-readings)
                                        {:value :unread})
        t (long (now))
        ends (into {} (filter (fn [[_ e]] (< t (long (:until e))))) (:ends state))
        run {:mem mem :sessions sessions :account (when-not (= :unread account) account) :asking {} :held {} :said {}
             :starter (when (:start cfg) (marks/fingerprint (:start cfg) file-bytes))
             :state (-> (assoc state :ends ends)
                        (update :problems #(vec (distinct (into (vec %) (keep :problem) (vals ends))))))}
        {:keys [answer] :as run} (carry-out! ctx (if why (problem ctx run why) run) judged)
        named (when answer
                (into (into #{} (map :ticket) (:sessions run))
                      (comp (mapcat answer) (map :ticket)) [:continue :start :next :end :keep :held]))
        run (cond-> run answer (update-in [:state :marks] marks/named named (now)))]
    (save! ctx run)
    ;; a ticket is judged only in looks whose answer offers it, and stays
    ;; held in between for as long as it has its mark
    [(update (:mem run) :said
             #(into (:said run) (filter (fn [[[tag ticket] _]] (and (= "HELD" tag) (get-in run [:state :marks ticket]) (not (contains? (:said run) [tag ticket]))))) %))
     (:state run)]))

;; ------------------------------------------------------------ adopting

(defn- adoption-file ^File [dir] (io/file (str dir) "adopt.edn"))

(defn- adopt-waiting
  "[state text]: `state` with the marks `tik dispatch adopt` left in `dir`,
  and the text they were read from, nil for none. A dispatcher that starts
  sessions keeps the marks of its own starts."
  [{:keys [cfg dir]} state]
  (let [f (adoption-file dir)
        text (when (.exists f) (slurp f))
        found (when text (try (edn/read-string text) (catch Exception _ nil)))]
    [(cond
       (nil? text) state
       (not (and (map? found) (every? marks/mark? (vals found))))
       (update state :problems conj (str f " holds no list of marks and was dropped"))
       (and (= :run (:mode cfg)) (seq (:marks state)))
       (update state :problems conj "the marks to adopt were dropped: this dispatcher has marks of its own")
       :else (assoc state :marks found))
     text]))

(defn- drop-adoption! [{:keys [dir]} text]
  (let [f (adoption-file dir)]
    (when (and text (.exists f) (= text (slurp f))) (.delete f))))

(defn- drop-retries!
  "Remove the retry requests for `tickets`, which the state file holds."
  [{:keys [dir]} tickets]
  (doseq [t tickets] (.delete (io/file (retry-dir dir) t))))

(defn look!
  "One look: apply the adopted marks and the retries, read and judge every
  session, write the state file, end at most one stalled session in the
  modes :end and :run, and with a :start command ask the server what the
  role does now. Only :run carries the answer out. `mem` is what this process remembers between looks and `state` what the
  file holds; returns both as they are after the look."
  [{:keys [cfg dir now] :as ctx} mem state]
  (let [retries (retries-in dir)
        [mem {:keys [sessions judged problems held]}] (observe ctx mem nil)
        read? (not= :unread sessions)
        [state adoption] (adopt-waiting ctx (assoc state :problems []))
        problems (into (:problems state) problems)
        ;; settled first, so that a retry of an open start is not taken for
        ;; the start it came after
        state (d/retried (if read? (settle ctx state sessions) state) retries (if read? sessions []))
        [mem tickets log-problems] (clear-marks ctx mem (:tickets state))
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
    (drop-adoption! ctx adoption)
    (let [stalled (when (contains? #{:end :run} (:mode cfg)) (candidate ctx mem state judged))
          [mem state] (if stalled (end! ctx mem state stalled) [mem state])
          _ (when stalled (write-state! ctx state))
          sessions (if (and stalled (:start cfg)) (:value (read-sessions ctx)) sessions)]
      (if (and (:start cfg) (not= :unread sessions))
        (serve! ctx mem state sessions judged)
        [mem state]))))

;; ------------------------------------------------------------ the verbs

(defn- signal-process!
  "Send TERM, or KILL with `kill?`, to the process `pid`, if it exists."
  [pid kill?]
  (let [h (ProcessHandle/of (long pid))]
    (when (.isPresent h)
      (let [^ProcessHandle p (.get h)]
        (if kill? (.destroyForcibly p) (.destroy p))))))

(defn- own-argv
  "The argv of this build's CLI that runs `args` on the store this invocation
  chose, as its actor unless `args` name one."
  [opts args]
  (self/argv (or (self/cli-command!) (die "dispatch: this process cannot name its own tik executable"))
             (self/runtime-properties)
             (concat (when registry/*selected* ["--store" registry/*selected*])
                     args
                     (when (and (:actor opts) (not-any? #{"--actor"} args)) ["--actor" (:actor opts)]))))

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
  "What the looks of `cfg` need: `more` names the :role and replaces the
  clock, the sleep, the signals or the runner."
  [cfg dir opts more]
  (merge {:cfg cfg :dir dir :actor (args/actor opts)
          :tik-argv (partial own-argv opts)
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
  (when-let [{:keys [cap policy held free]} (:slots st)]
    (println (str "  slots: " free " free, " held " held, cap " (or cap "unknown") ", policy " (or policy "the cap"))))
  (when-let [{:keys [state broken]} (:policy st)]
    (when-not (= "in-force" state) (println (str "  policy " state ": nothing starts")))
    (doseq [b broken] (println (str "  broken: " b))))
  (doseq [{:keys [ticket title why slot] what :do} (:next st)]
    (println (str "  " (if slot "now" "with more slots") ": " what " " ticket (when title (str "  " title)) " - " why)))
  (doseq [{:keys [ticket outcome since why]} (:marks st)]
    (println (str "  mark: " ticket " " outcome " " since (when why (str " - " why)))))
  (when-let [{:keys [ticket at why]} (:last-refused st)]
    (println (str "  last refused: " ticket " " at " - " why)))
  (doseq [p (:problems st)] (println (str "  problem: " p))))

(defn- cmd-check
  "Try every command once and print the verdicts. Reads only."
  [opts runner]
  (let [role (role-of opts)
        cfg (required-config opts)
        ctx (context cfg nil opts {:runner runner :role role})
        [_ {:keys [judged problems held]}] (observe ctx {} nil)
        unread (when (:readings cfg) (:problem (reading ctx "the readings command" (:readings cfg) {} d/parse-readings)))
        problems (cond-> problems unread (conj unread))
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
        state (some-> (read-state dir) (d/retried (retries-in dir) []))
        st (cond-> (d/status role (dispatching? dir) state)
             (nil? state) (update :problems conj (str "no dispatcher has written a state file in " dir)))]
    (when-not (emit-data opts st)
      (print-status st))))

(defn- cmd-adopt
  "Hand the dispatcher the marks of another starter, a JSON array on stdin."
  [opts]
  (let [role (role-of opts)
        cfg (required-config opts)
        dir (state-dir cfg role)
        records (try (json/parse-string (slurp *in*)) (catch Exception _ nil))
        found (marks/adopted records d/ticket-id? (System/currentTimeMillis))]
    (when (and (= :run (:mode cfg)) (seq (:marks (read-state dir))))
      (die (str "the dispatcher of " role " starts sessions and has marks of its own; nothing was adopted")))
    (bfs/ensure-private-directory! dir {:existing :narrow})
    (bfs/atomic-write! (str (adoption-file dir)) (pr-str found) {:private? true})
    (println (str (count found) " mark(s) for the next look of the dispatcher of " role))))

(defn- cmd-retry
  "Ask the dispatcher to forget the stalled ends of a ticket, that it was
  given up and the mark of its last start."
  [opts prefix]
  (let [role (role-of opts)
        dir (state-dir (when (:config opts) (read-config opts)) role)
        {:keys [tickets marks sessions]} (read-state dir)
        known (distinct (concat (keys tickets) (keys marks) (keep :ticket sessions)))
        found (when-not (str/blank? prefix) (filterv #(str/starts-with? % prefix) known))]
    (case (count found)
      0 (die (str "the dispatcher of " role " knows no stalled end, start or session of ticket " (pr-str prefix)))
      1 (let [rd (retry-dir dir)]
          (bfs/ensure-private-directory! (str rd) {:existing :narrow})
          (spit (io/file rd (first found)) "")
          (println (str (first found) " may be started again")))
      (die (str (pr-str prefix) " names several tickets: " (str/join ", " (sort found)))))))

(defn cmd-dispatch
  "dispatch run | check | status | adopt | retry <ticket>, and plan, why and
  policy, which ask the store (tik.dispatching)."
  [{:keys [pos opts runner] :as parsed}]
  (case (first pos)
    ("plan" "why" "policy") (dispatching/cmd-dispatch parsed)
    "run" (let [role (role-of opts)
                cfg (required-config opts)]
            (run-dispatcher! (context cfg (state-dir cfg role) opts {:runner runner :role role}) role))
    "check" (cmd-check opts runner)
    "status" (cmd-status opts)
    "adopt" (cmd-adopt opts)
    "retry" (cmd-retry opts (second pos))
    (die "usage: tik dispatch run|check|adopt --role R --config F | status --role R | retry <ticket> --role R | plan --role R | why <ticket> --role R | policy … --role R")))
