;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pipeline-run
  "Running a multi-store backend's pipelines: the impure half of the
  scheduler (`tik.schedule` decides, this executes). Each run is a child
  process of the same binary, started through briko.process with its
  store's variables only (`tik.context/child-env`), its output streamed
  line by line into the backend's own, labelled with the pipeline, and
  stopped when it outlives its timeout: SIGTERM to its whole process
  tree, then SIGKILL after `stop-grace-ms`. See ADR 0042 for why a run
  is a process and not a call.

  Output is labelled `[store/pipeline]`. When the backend's output goes
  to the journal (systemd sets JOURNAL_STREAM), each line also carries
  an sd-daemon priority prefix, so `journalctl -p warning` shows the
  pipelines' error output and the failure reports without the sweeps'
  progress lines."
  (:require [briko.backoff :as backoff]
            [briko.process :as process]
            [briko.template :as template]
            [clojure.string :as str]
            [tik.context :as context]
            [tik.schedule :as schedule]
            [tik.self :as self])
  (:import (java.time Instant)
           (java.util.concurrent LinkedBlockingQueue TimeUnit)))

;; ------------------------------------------------------------ output

(def levels
  "sd-daemon(3) priorities of the lines the backend writes."
  {:err 3 :warning 4 :notice 5 :info 6})

(defn journal-line
  "One output line: `text` labelled with `label`, and prefixed with the
  priority of `level` when `journal?`. Line breaks inside `text` are
  flattened, so one line written is one journal entry."
  ^String [journal? level label text]
  (str (when journal? (str "<" (levels level 6) ">"))
       label " "
       (str/replace (str text) #"[\r\n]+" " ")))

(defn label
  "The label of a pipeline's lines: `[store/id]`."
  [{:keys [id] :as p}]
  (str "[" (when-let [s (:tik/store p)] (str (:name s) "/")) (name id) "]"))

(defn- journal?
  "Does the backend's output go to the journal? Read per line, never at
  load time: the native image initializes namespaces when it is built."
  []
  (some? (System/getenv "JOURNAL_STREAM")))

(def ^:private out-lock (Object.))

(defn emit!
  "Write one labelled line to the backend's stdout (`:info`, `:notice`) or
  stderr (`:warning`, `:err`), whole, never interleaved with another."
  [level lbl text]
  (let [line (journal-line (journal?) level lbl text)]
    (locking out-lock
      (if (#{:warning :err} level)
        (binding [*out* *err*] (println line) (flush))
        (do (println line) (flush))))))

;; ------------------------------------------------------------ the command

(defn run-argv
  "The full argv of one run: the CLI command `self` ([prefix suffix], see
  tik.self/command), the forwarded properties of `props`, the pipeline's
  verb as `tick-argv` gives it for the fire instant `at`, and its config
  file. A server verb such as `bridge github --webhook` runs on tik-server
  in its server form (tik.self/server-form), and through the CLI's shim
  when this build cannot name tik-server."
  [self props ^Instant at tick-argv {:keys [config-path] :as p}]
  (let [argv (vec (concat (tick-argv at p) (when config-path ["--config" config-path])))
        server-argv (self/server-form argv)
        server (when server-argv (self/command! :server))]
    (if server
      (self/argv server props server-argv)
      (self/argv self props argv))))

(def dropped-variables
  "Variables a run never inherits: its output is a pipe read by the
  backend, so it must not believe it writes to the journal itself."
  #{"JOURNAL_STREAM"})

(defn child-env
  "The environment of a run of pipeline `p`: the backend's, with the
  store variables of the pipeline's store context and nothing of any
  other store's."
  [p]
  (let [env (context/with-store (:tik/store p) (context/child-env))]
    (apply dissoc env dropped-variables)))

;; ------------------------------------------------------------ one run

(def stop-grace-ms
  "How long a run that is stopped, at its timeout or when the backend
  exits, may take after SIGTERM before SIGKILL ends what is left of its
  process tree. A run cleans up from shutdown hooks (its temporary
  directories, a notifier's socket), which SIGKILL would skip."
  5000)

(defn- daemon!
  "Start `f` on a daemon thread named `thread-name`."
  ^Thread [^String thread-name ^Runnable f]
  (doto (Thread. f thread-name)
    (.setDaemon true)
    (.start)))

(defn run-child!
  "Run `argv` with exactly `env` as one run labelled `lbl`, its output
  streamed line by line as it comes (stdout as `:info`, stderr as
  `:warning`), and stop it after `timeout-ms` (nil: no bound). A run
  still going when the backend exits is stopped the same way. Returns
  {:exit :ms :timed-out?}; a command that cannot start is exit 127 and
  a timed-out run exit 124.

  With `:capture-out n` stdout is an answer for the caller and no journal
  text: its first n bytes come back as :out, :out-truncated? says that
  there was more, and none of it is streamed."
  [lbl argv env timeout-ms & [{:keys [capture-out]}]]
  (let [t0 (System/currentTimeMillis)
        r (process/run argv (cond-> {:env env
                                     :timeout-ms (or timeout-ms :none)
                                     :max-out-bytes (or capture-out 0)
                                     :max-err-bytes 0
                                     :on-err-line (bound-fn* (fn [line] (emit! :warning lbl line)))
                                     :stop-grace-ms stop-grace-ms}
                              (not capture-out)
                              (assoc :on-out-line (bound-fn* (fn [line] (emit! :info lbl line))))))]
    (when-not (:launched? r)
      (emit! :err lbl (str "cannot start " (first argv) ": " (:err r))))
    (cond-> {:exit (:exit r)
             :ms (if (:launched? r) (- (System/currentTimeMillis) t0) 0)
             :timed-out? (:timed-out? r)}
      capture-out (assoc :out (:out r) :out-truncated? (boolean (:out-truncated? r))))))

;; ------------------------------------------------------------ failure reports

(def report-keys
  "The placeholders a failure report command may name."
  #{:store :pipeline :exit :reason})

(defn report-argv
  "The failure report command with its placeholders filled: {store},
  {pipeline}, {exit} and {reason}, by briko.template in one pass, so a
  value holding a placeholder arrives as written. Every value comes from
  the backend (names from its config, a number, a sentence it wrote),
  never from a remote, and the command runs without a shell. The backend
  config check refuses any other placeholder; one that reaches this
  point anyway stays as written, so a failure is still reported."
  [run {:keys [store pipeline exit reason]}]
  (template/render-argv (mapv str run)
                        {:store (str store) :pipeline (str pipeline) :exit (str exit) :reason (str reason)}
                        {:keys report-keys :unknown :keep}))

(defn seconds
  "Milliseconds as seconds for a person: whole when they are whole."
  [ms]
  (let [ms (long ms)]
    (if (zero? (rem ms 1000)) (str (quot ms 1000)) (format "%.1f" (/ (double ms) 1000)))))

(defn reason
  "One sentence on how a run ended, or nil when it succeeded."
  [{:keys [exit timed-out?]} timeout-ms]
  (cond
    timed-out? (str "timed out after " (seconds timeout-ms) " s and was killed")
    (= 127 exit) "could not start"
    (not (zero? (long exit))) (str "exited with code " exit)))

(defn report!
  "Send one failure report: label it, and run the `:on-failure` command
  when there is one, bounded to 30 seconds."
  [{:keys [on-failure]} p r why]
  (let [lbl (label p)]
    (emit! :err lbl (str "FAILED: " why))
    (when-let [cmd (:run on-failure)]
      (let [argv (report-argv cmd {:store (some-> p :tik/store :name) :pipeline (name (:id p))
                                   :exit (:exit r) :reason why})
            res (run-child! (str lbl " [on-failure]") argv (into {} (System/getenv)) 30000)]
        (when-not (zero? (long (:exit res)))
          (emit! :err lbl (str "the failure report itself failed: "
                               (reason res 30000))))))))

;; ------------------------------------------------------------ the loops

(defn run-scheduled!
  "Run the scheduled pipelines until `more?` says stop: each fires on its
  grid with jitter, at most one run of a pipeline at a time, each run
  bounded by its timeout and reported when it fails. Returns once
  `more?` is false and every started run has ended.

  `env` is {:self … :props … :tick-argv … :on-failure … :repeat-ms …}."
  [pipelines {:keys [self props tick-argv repeat-ms more? on-fire]
              :or {repeat-ms 3600000 more? (constantly true) on-fire (fn [])} :as env}]
  (let [ended (LinkedBlockingQueue.)
        by-id (into {} (map (juxt :id identity)) pipelines)
        rnd #(rand)
        now #(System/currentTimeMillis)
        t0 (now)]
    (loop [scheds (into {} (for [p pipelines] [(:id p) (schedule/initial t0 p (rnd))]))
           outcomes {}]
      (let [running (count (filter :running? (vals scheds)))]
        (if (and (not (more?)) (zero? running))
          outcomes
          (let [t (now)
                [scheds started]
                (if (more?)
                  (reduce (fn [[ss started] [id s]]
                            (let [p (by-id id)
                                  [action s'] (schedule/decide s p t (rnd))]
                              (case action
                                :skip (do (emit! :notice (label p) "skipped: the previous run is still running")
                                          [(assoc ss id s') started])
                                :start [(assoc ss id s') (conj started p)]
                                [(assoc ss id s') started])))
                          [scheds []]
                          (sort-by key scheds))
                  [scheds []])]
            (doseq [p started]
              (on-fire)
              (let [at (Instant/now)
                    fired (tick-argv at p)
                    argv (run-argv self props at tick-argv p)
                    tmo (schedule/timeout-ms p)]
                (daemon! (str "tik-run " (label p))
                         (bound-fn []
                           (let [r (try (run-child! (label p) argv (child-env p) tmo)
                                        (catch Throwable e
                                          (emit! :err (label p) (str "run threw: " (ex-message e)))
                                          {:exit 1 :ms 0}))]
                             (.put ended [(:id p) r fired]))))))
            (let [wait (schedule/sleep-ms (vals scheds) (now))
                  done (.poll ended wait TimeUnit/MILLISECONDS)]
              (if-not done
                (recur scheds outcomes)
                (let [[id r fired] done
                      p (by-id id)
                      t (now)
                      why (reason r (schedule/timeout-ms p))
                      last-o (get outcomes id)
                      report? (schedule/report? last-o (some? why) t repeat-ms)]
                  (emit! (if why :err :info) (label p)
                         (str (str/join " " fired) " -> "
                              (if why (str "exit " (:exit r)) "ok")
                              " (" (format "%.1f" (/ (double (:ms r 0)) 1000)) " s)"))
                  (when report? (report! env p r why))
                  (when (and (not why) last-o (not (:ok? last-o)))
                    (emit! :info (label p) "recovered"))
                  (recur (update scheds id #(schedule/finished % p t (rnd)))
                         (assoc outcomes id {:ok? (nil? why)
                                             :reported-at (if report? t (:reported-at last-o))
                                             :last r})))))))))))

(def restart-policy
  "The briko.backoff options of a continuous pipeline's restarts: after
  1 s, doubling up to a minute while it keeps failing fast, and after 1 s
  again once a run lasted a minute, since it was working and a single
  drop should not wait as long as a crash loop."
  {:first-ms 1000 :max-ms 60000 :factor 2 :stable-ms 60000})

(defn start-watcher!
  "Run a continuous pipeline as a child process, restarted with
  `restart-policy` whenever it exits, on a daemon thread, until `stop?`
  (tests) says stop. A non-zero exit is a failure and reported like a
  scheduled run's. Returns the thread."
  [p {:keys [self props tick-argv repeat-ms stop?] :or {repeat-ms 3600000 stop? (constantly false)} :as env}]
  (let [last-o (atom nil)]
    (daemon!
     (str "tik-backend-" (name (:id p)))
     (bound-fn []
       (backoff/supervise!
        (fn []
          (try (run-child! (label p) (run-argv self props (Instant/now) tick-argv p) (child-env p) nil)
               (catch Exception e
                 (emit! :err (label p) (str "run threw: " (ex-message e)))
                 {:exit 1 :ms 0})))
        (assoc restart-policy
               :on-exit (fn [{r :value :keys [wait-ms]}]
                          (let [why (reason r nil)
                                t (System/currentTimeMillis)
                                report? (schedule/report? @last-o (some? why) t repeat-ms)]
                            (emit! (if why :err :notice) (label p)
                                   (str "exited with code " (:exit r) " after "
                                        (format "%.1f" (/ (double (:ms r 0)) 1000)) " s; restarting in "
                                        (quot (long wait-ms) 1000) " s"))
                            (when report? (report! env p r why))
                            (reset! last-o {:ok? (nil? why)
                                            :reported-at (if report? t (:reported-at @last-o))})))
               :stop? (fn [_] (stop?))))))))
