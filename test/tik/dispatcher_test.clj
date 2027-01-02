;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatcher-test
  "`tik dispatch` against scripted commands and a clock the test moves:
  what is ended, what is on disk when, and what a failing command stops.
  The last tests run real processes: what a session leaves behind, and
  the lock that admits one dispatcher."
  (:require [briko.fs :as bfs]
            [briko.json :as json]
            [briko.process :as proc]
            [briko.process.fake :as fake]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cli-core :as core]
            [tik.dispatch :as d]
            [tik.dispatcher :as dispatcher]
            [tik.harness :as h])
  (:import (java.lang ProcessHandle)
           (java.time Instant)))

(def ^:private minute 60000)
(def ^:private hour (* 60 minute))
(def ^:private start (.toEpochMilli (Instant/parse "2026-12-26T12:00:00Z")))
(def ^:private ticket-a "11111111-1111-4111-8111-111111111111")
(def ^:private ticket-b "22222222-2222-4222-8222-222222222222")

;; syncing every state file to the disk takes most of a simulated day
(use-fixtures :once
  (fn [run] (with-redefs [bfs/atomic-write! (fn [path content _] (spit path content) path)] (run))))

;; ------------------------------------------------------------ a scripted account

(defn- session
  "A busy session of `ticket` that last wrote at `last-output`."
  [ticket last-output & {:as more}]
  (merge {"ticket" ticket "id" (subs ticket 0 8) "state" "working" "status" "busy" "pid" 100
          "startedAt" (- (long start) (* 20 hour)) "lastOutputAt" last-output "toolPids" []}
         more))

(defn- event [at actor type body]
  {:at (Instant/ofEpochMilli at) :type type :actor actor :body body :derived []})
(defn- asserted [at actor path] (event at actor :fact/assert {:fact/path path :fact/value "a value"}))

(def ^:private minted (event (- (long start) (* 9 hour)) "claude" :ticket/create {:ticket/title "x"}))

(defn- world
  "An account whose commands answer from the atom this returns:
  :sessions, :ps rows [pid ppid cpu-s], :waiters, :logs {ticket entries},
  :answer {command response} in place of an answer, and :ended, the
  tickets the end command ran for, which stops their sessions."
  [& {:as more}]
  (atom (merge {:now start :sessions [] :ps [[1 0 0]] :waiters [] :logs {} :answer {} :ended [] :signals []}
               more)))

(defn- ps-line [[pid ppid cpu]]
  (format "%5d %5d Fri Dec 25 10:00:%02d 2026 %d:%02d.00" pid ppid (mod (long pid) 60) (quot (long cpu) 60)
          (mod (long cpu) 60)))

(defn- runner
  "The scripted runner over the world `w`."
  [w]
  (letfn [(answer [k f] (fn [argv _] (let [r (get-in @w [:answer k])]
                                       (cond (fn? r) (r argv) r r :else (f argv)))))]
    (fake/runner
     [[["sessions"] (answer :list (fn [_] {:out (json/write-string (:sessions @w))}))]
      [["queue"] (answer :queue (fn [_] {:out (json/write-string {"waiters" (mapv #(hash-map "pid" %) (:waiters @w))})}))]
      [d/processes-argv (answer :ps (fn [_] {:out (str/join "\n" (map ps-line (:ps @w)))}))]
      [#(= "log" (first %)) (answer :log (fn [[_ t]] {:out (pr-str (get-in @w [:logs t] [minted]))}))]
      [#(= "end" (first %))
       (answer :end (fn [[_ t]]
                      (swap! w (fn [m] (-> m (update :ended conj t)
                                           (update :sessions (partial mapv #(if (= t (get % "ticket"))
                                                                              (assoc % "state" "stopped") %))))))
                      {}))]])))

(defn- ctx
  "The dispatcher's context over the world `w`, with a state directory of its own."
  [w & {:as config}]
  (dispatcher/context
    (d/check-config (merge {:mode :end :list ["sessions"] :end ["end" "{ticket}"] :queue ["queue"]} config))
    (str (h/temp-dir! "tik-dispatch"))
    {:actor "worker"}
    {:runner (runner w)
     :now #(:now @w)
     :sleep (fn [ms] (swap! w update :now + ms))
     :signal! (fn [pid kill?] (swap! w update :signals conj [pid kill?]))
     :tik-argv identity}))

(defn- looks!
  "`n` looks of `c`, a minute apart, from [mem state]; returns both after the last."
  ([c w n] (looks! c w n [{} {:tik/dispatch 1 :sessions [] :tickets {} :problems []}]))
  ([c w n from]
   (binding [*err* (java.io.StringWriter.)]
     (reduce (fn [[mem state] _]
               (let [r (dispatcher/look! c mem state)]
                 (swap! w update :now + minute)
                 r))
             from (range n)))))

(defn- on-disk [c] (d/status "worker" true (dispatcher/read-state (:dir c))))
(defn- verdicts [c] (mapv :verdict (:sessions (on-disk c))))

;; ------------------------------------------------------------ ending

(deftest a_stalled_session_is_ended_once_after_two_looks
  (let [w (world :sessions [(session ticket-a (- (long start) hour))])
        c (ctx w)
        after-one (looks! c w 1)]
    (is (= [[] ["stalled"]] [(:ended @w) (verdicts c)]))
    (looks! c w 5 after-one)
    (is (= [ticket-a] (:ended @w)))
    (is (= ["ended-turn"] (verdicts c)) "its slot is free in the next list")
    (is (= [ticket-a] (:restart (on-disk c))))
    (is (some? (:last-end (on-disk c))))))

(deftest an_ended_session_that_stays_on_the_list_is_not_ended_twice
  (let [w (world :sessions [(session ticket-a (- (long start) hour))] :answer {:end {}})
        c (ctx w)]
    (looks! c w 20)
    (is (= 1 (count (filter (comp #{"end"} first :argv) (fake/calls (:runner c))))))
    (is (= [ticket-a] (:restart (on-disk c))))))

(deftest a_report_only_dispatcher_ends_nothing_in_a_day
  (let [w (world :sessions [(session ticket-a (- (long start) hour))])
        c (ctx w :mode :report)]
    (looks! c w (* 24 60))
    (is (= [] (:ended @w)))
    (is (= ["stalled"] (verdicts c)) "the status names what would be ended")
    (is (>= 150 (count (filter #(= "log" (first (:argv %))) (fake/calls (:runner c)))))
        "the log is read every ten minutes, not on every look")))

(deftest output_between_the_judgement_and_the_end_cancels_it
  (let [w (world :sessions [(session ticket-a (- (long start) hour))])
        reads (atom 0)
        c (ctx w)]
    ;; the third read of the list is the fresh look before the end
    (swap! w assoc-in [:answer :list]
           (fn [_] {:out (json/write-string [(session ticket-a (if (= 3 (swap! reads inc))
                                                                 (:now @w)
                                                                 (- (long start) hour)))])}))
    (looks! c w 2)
    (is (= 3 @reads))
    (is (= [[] []] [(:ended @w) (:restart (on-disk c))]))))

(deftest an_own_event_is_progress_and_a_bridge_event_is_not
  (let [w (world :sessions [(session ticket-a (- (long start) (* 2 hour)))]
                 :logs {ticket-a [minted (asserted (- (long start) (* 5 minute)) "worker" [:note])]})
        c (ctx w)]
    (looks! c w 3)
    (is (= [[] ["own-event"]] [(:ended @w) (verdicts c)]))
    (swap! w assoc-in [:logs ticket-a] [minted (asserted (- (long start) (* 5 minute)) "bridge" [:pr :checks])])
    (looks! c w 13)
    (is (= [ticket-a] (:ended @w)))))

(deftest a_tool_call_that_waits_or_works_spares_its_session
  (let [w (world :sessions [(session ticket-a (- (long start) hour) "toolPids" [200])]
                 :ps [[1 0 0] [100 1 50] [200 100 0] [201 200 0]] :waiters [201])
        c (ctx w)
        from (looks! c w (* 5 60))]
    (is (= [[] ["tool-waits"]] [(:ended @w) (verdicts c)]))
    (testing "it leaves the queue and uses CPU"
      (swap! w assoc :waiters [])
      (let [from (reduce (fn [from i] (swap! w assoc-in [:ps 3 2] (* 2 (long i))) (looks! c w 1 from)) from (range (* 4 60)))]
        (is (= [[] ["tool-works"]] [(:ended @w) (verdicts c)]))
        (testing "it stops using CPU and hangs"
          (looks! c w (* 3 60) from)
          (is (= [ticket-a] (:ended @w))))))))

(deftest a_restarted_dispatcher_ends_no_tool_call_it_did_not_watch
  (let [w (world :sessions [(session ticket-a (- (long start) (* 9 hour)) "toolPids" [200])]
                 :ps [[1 0 0] [200 100 0]])
        c (ctx w)
        [_ state] (looks! c w (* 2 60))]
    (looks! c w (* 2 60) [{} state])
    (is (= [[] ["tool-works"]] [(:ended @w) (verdicts c)]))))

(deftest sessions_that_fell_silent_together_are_not_given_up
  (let [w (world :sessions [(session ticket-a (- (long start) hour))
                            (session ticket-b (- (long start) (* 55 minute)))])
        c (ctx w :give-up-after 1)
        from (looks! c w 60)]
    (is (= [[] ["held-group" "held-group"]] [(:ended @w) (verdicts c)]))
    (is (some #(str/includes? % "fell silent together") (:problems (on-disk c))))
    (looks! c w 70 from)
    (is (= #{ticket-a ticket-b} (set (:ended @w))))
    (is (= [] (:given-up (on-disk c))))))

;; ------------------------------------------------------------ count and mark

(defn- again!
  "Start the session of ticket-a in `w` once more, silent for an hour."
  [w pid]
  (swap! w assoc :sessions [(session ticket-a (- (long (:now @w)) hour) "pid" pid)]))

(deftest the_mark_is_on_disk_before_the_end_command_runs
  (let [w (world)
        c (ctx w)
        seen (atom [])]
    (again! w 100)
    (swap! w assoc-in [:answer :end] (fn [_] (swap! seen conj (get (:tickets (dispatcher/read-state (:dir c))) ticket-a))
                                       (swap! w assoc :sessions [])
                                       {}))
    (let [from (looks! c w 2)]
      (again! w 101)
      (looks! c w 2 from)
      (is (= [[1 false] [2 true]] (mapv (juxt :stalls (comp some? :given-up)) @seen)))
      (is (= [ticket-a] (map :ticket (:given-up (on-disk c)))))
      (is (= [] (:restart (on-disk c)))))))

(deftest a_failing_end_takes_count_and_mark_back
  (doseq [answer [{:exit 1 :err "refused"} (fake/timed-out)]]
    (let [w (world :sessions [(session ticket-a (- (long start) hour))] :answer {:end answer})
          c (ctx w :give-up-after 1)
          ends #(count (filter (comp #{"end"} first :argv) (fake/calls (:runner c))))
          from (looks! c w 5)]
      (is (= [[] []] [(:given-up (on-disk c)) (:restart (on-disk c))]))
      (is (some #(str/includes? % "was not ended") (:problems (on-disk c))))
      (is (= 1 (ends)))
      (testing "it is tried again after half an hour"
        (looks! c w 30 from)
        (is (= 2 (ends)))))))

(deftest a_failed_end_that_stopped_the_session_took_place
  (doseq [answer [{:exit 1 :err "cleanup failed"} (fake/timed-out)]]
    (let [w (world :sessions [(session ticket-a (- (long start) hour) "toolPids" [200])]
                   :ps [[1 0 0] [200 100 0]])
          c (ctx w)]
      (swap! w assoc-in [:answer :end]
             (fn [_] (swap! w assoc-in [:sessions 0 "state"] "stopped") answer))
      (looks! c w 185)
      (is (some #(str/includes? % "ended, but") (:problems (on-disk c))))
      (is (= [ticket-a] (:restart (on-disk c))))
      (is (= 1 (get-in (dispatcher/read-state (:dir c)) [:tickets ticket-a :stalls])))
      (is (= [[200 false] [200 true]] (:signals @w)) "what its tool call left running is stopped"))))

(deftest a_failed_end_is_judged_by_what_the_session_does_within_half_a_minute
  (doseq [[what after-end restart] [["it turned idle in the same process" (fn [_ s] (assoc s "status" "idle")) []]
                                    ["it stopped late" (fn [waited s] (cond-> s (<= 10000 (long waited)) (assoc "state" "stopped"))) [ticket-a]]]]
    (testing what
      (let [w (world :sessions [(session ticket-a (- (long start) hour))])
            c (ctx w)]
        (swap! w assoc-in [:answer :end]
               (fn [_] (let [ended (:now @w)
                             s (first (:sessions @w))]
                         (swap! w assoc-in [:answer :list]
                                (fn [_] {:out (json/write-string [(after-end (- (long (:now @w)) (long ended)) s)])})))
                 {:exit 1}))
        (looks! c w 3)
        (is (= restart (:restart (on-disk c))))))))

(deftest a_failed_end_is_taken_back_when_the_list_cannot_be_read
  (let [w (world :sessions [(session ticket-a (- (long start) hour))])
        c (ctx w :give-up-after 1)]
    (swap! w assoc-in [:answer :end]
           (fn [_] (swap! w assoc-in [:answer :list] {:exit 1}) {:exit 1}))
    (looks! c w 4)
    (is (= [[] []] [(:given-up (on-disk c)) (:restart (on-disk c))]))))

(deftest a_restarted_dispatcher_does_not_count_one_stall_twice
  (let [w (world :sessions [(session ticket-a (- (long start) hour))] :answer {:end {}})
        c (ctx w)]
    (looks! c w 3)
    (looks! c w 10 [{} (dispatcher/read-state (:dir c))])
    (is (= 1 (count (filter (comp #{"end"} first :argv) (fake/calls (:runner c))))))
    (is (= [[ticket-a] []] [(:restart (on-disk c)) (:given-up (on-disk c))]))))

(deftest a_status_without_a_state_file_names_the_directory
  (let [dir (h/temp-dir! "tik-dispatch-none")
        config (io/file dir "d.edn")
        missing (str (io/file dir "nowhere"))
        _ (spit config (pr-str {:list ["sessions"] :end ["end" "{ticket}"] :state-dir missing}))
        {:keys [exit out]} (h/run-tik! {:root dir} "dispatch" "status" "--role" "worker"
                                       "--config" (str config) "--format" "json")
        st (json/parse-string out)]
    (is (zero? (long exit)))
    (is (= [false [] []] (map st ["running" "restart" "given-up"])))
    (is (some #(str/includes? % missing) (st "problems")))
    (is (not (.exists (io/file missing))) "asking creates nothing")))

(defn- given-up
  "[context world [mem state]] with ticket-a given up."
  []
  (let [w (world)
        c (ctx w :give-up-after 1)]
    (again! w 100)
    [c w (looks! c w 2)]))

(deftest each_way_out_of_a_mark
  (testing "an event somebody signs on the ticket"
    (let [[c w from] (given-up)
          from (do (swap! w assoc-in [:logs ticket-a] [minted (asserted (:now @w) "claude" [:pr :checks])])
                   (looks! c w 15 from))]
      (is (= [ticket-a] (map :ticket (:given-up (on-disk c)))) "a bridge's fact is none")
      (swap! w update-in [:logs ticket-a] conj (asserted (:now @w) "claude" [:needs :what]))
      (looks! c w 15 from)
      (is (= [] (:given-up (on-disk c))))))
  (testing "tik dispatch retry"
    (let [[c w from] (given-up)
          config (io/file (h/temp-dir! "tik-dispatch-config") "d.edn")
          root (h/temp-dir! "tik-dispatch-root")
          tik #(apply h/run-tik! {:root root} "dispatch" (concat %& ["--role" "worker" "--config" (str config)]))
          lists #(let [st (json/parse-string (:out (tik "status" "--format" "json")))]
                   [(get st "restart") (count (get st "given-up"))])]
      (spit config (pr-str {:list ["sessions"] :end ["end" "{ticket}"] :state-dir (:dir c)}))
      (is (= [[] 1] (lists)))
      (is (= 1 (:exit (tik "retry" "9999"))))
      (is (zero? (long (:exit (tik "retry" "1111")))))
      (is (= [[ticket-a] 0] (lists)) "the status respects it before the next look")
      (let [from (looks! c w 1 from)]
        (is (= [] (vec (.list (io/file (:dir c) "retry")))))
        (is (= [[ticket-a] 0] (lists)))
        (testing "the offer ends once a session works on the ticket again"
          (swap! w assoc :sessions [(session ticket-a (:now @w) "pid" 101)])
          (looks! c w 1 from)
          (is (= [[] 0] (lists))))))))

(deftest counts_and_marks_survive_a_restart
  (let [[c w _] (given-up)]
    (looks! c w 2 [{} (dispatcher/read-state (:dir c))])
    (is (= [ticket-a] (map :ticket (:given-up (on-disk c)))))))

;; ------------------------------------------------------------ failing commands

(deftest a_reading_that_fails_ends_nothing_and_is_named
  (doseq [k [:list :queue :ps :log]
          answer [{:exit 1 :err "broken"} (fake/timed-out) {:out "nonsense {"} (fake/not-launched)]]
    (let [w (world :sessions [(session ticket-a (- (long start) hour))] :answer {k answer})
          c (ctx w)]
      (looks! c w 4)
      (is (= [] (:ended @w)) (pr-str k answer))
      (is (seq (:problems (on-disk c))) (pr-str k answer)))))

(deftest a_list_that_fails_keeps_what_was_last_seen
  (let [w (world :sessions [(session ticket-a (:now @(world)))])
        c (ctx w)
        from (looks! c w 1)]
    (swap! w assoc-in [:answer :list] {:exit 1})
    (looks! c w 1 from)
    (is (= ["active"] (verdicts c)))))

(deftest run_refuses_to_start_when_a_command_does_not_work
  (let [w (world :answer {:queue (fake/timed-out)})
        c (ctx w)
        err (java.io.StringWriter.)]
    (is (thrown? clojure.lang.ExceptionInfo
                 (binding [*err* err
                           core/*exit-fn* (fn [code] (throw (ex-info "exit" {:code code})))]
                   (dispatcher/run-dispatcher! c "worker"))))
    (is (str/includes? (str err) "the queue failed (exit 124)"))))

(deftest an_unreadable_state_file_is_refused
  (let [dir (h/temp-dir! "tik-dispatch-bad")
        config (io/file dir "d.edn")]
    (spit config (pr-str {:list ["echo" "[]"] :end ["end" "{ticket}"] :state-dir (str dir)}))
    (doseq [text ["" "{" "{:tik/dispatch 99}" "[]"]
            verb ["run" "status"]]
      (spit (io/file dir "state.edn") text)
      (let [{:keys [exit err]} (h/run-tik! {:root dir} "dispatch" verb "--role" "worker" "--config" (str config))]
        (is (= 1 exit) (pr-str verb text))
        (is (str/includes? err "cannot be read"))))))

;; ------------------------------------------------------------ real processes

(defn- alive? [pid]
  (let [p (ProcessHandle/of (long pid))]
    (and (.isPresent p) (.isAlive ^ProcessHandle (.get p)))))

(deftest what_an_ended_session_leaves_behind_is_stopped_and_nothing_else
  (let [dir (h/temp-dir! "tik-dispatch-real")
        file #(str (io/file dir %))
        stubborn (proc/start ["sh" "-c" "trap '' TERM; echo ready; while :; do sleep 1; done"])
        neighbour (proc/start ["sh" "-c" "echo ready; while :; do sleep 1; done"])
        clock (atom start)]
    (try
      (doseq [p [stubborn neighbour]] (proc/wait-ready p {:pattern #"ready" :timeout-ms 30000}))
      (spit (file "sessions") (json/write-string [(session ticket-a (- (long start) hour) "toolPids" [(:pid stubborn)])]))
      (spit (file "log") (pr-str [minted]))
      (let [c (dispatcher/context
                (d/check-config {:mode :end :list ["cat" (file "sessions")] :queue ["echo" "{\"waiters\":[]}"]
                                 :end ["sh" "-c" "echo '[]' > \"$1\"" "{ticket}" (file "sessions")]})
                (str dir) {:actor "worker"}
                {:now #(deref clock) :sleep #(swap! clock + %) :tik-argv (constantly ["cat" (file "log")])})
            state {:tik/dispatch 1 :sessions [] :tickets {} :problems []}]
        (binding [*err* (java.io.StringWriter.)]
          (let [[mem state] (dispatcher/look! c {} state)
                _ (swap! clock + (* 3 hour))
                [mem state] (dispatcher/look! c mem state)]
            (is (alive? (:pid stubborn)) "one look is not enough")
            (dispatcher/look! c mem state)))
        (is (= "[]" (str/trim (slurp (file "sessions")))) "the end command ran")
        (is (loop [n 100] (cond (not (alive? (:pid stubborn))) true
                                (zero? (long n)) false
                                :else (do (Thread/sleep 50) (recur (dec (long n)))))))
        (is (alive? (:pid neighbour))))
      (finally (run! proc/close [stubborn neighbour])))))

(defn- dispatcher-process
  "A JVM of its own that runs `tik dispatch run` with `config`. It loads the
  dispatcher alone, since compiling the whole CLI takes minutes on a busy host."
  [config]
  (proc/start [(str (io/file (System/getProperty "java.home") "bin" "java"))
               (str "-Djava.io.tmpdir=" (h/temp-root!))
               "-cp" (System/getProperty "java.class.path") "clojure.main" "-e"
               (pr-str `(do (require 'tik.dispatcher)
                            ((resolve 'tik.dispatcher/cmd-dispatch)
                             {:pos ["run"] :opts {:role "worker" :config ~(str config)}})))]
              {:extra-env {"TIK_ROOT" (str (.getParent (io/file config)))}}))

(deftest ^{:ci-full "starts two JVMs"} one_dispatcher_per_state_directory
  (let [dir (h/temp-dir! "tik-dispatch-lock")
        config (io/file dir "d.edn")
        tik #(h/run-tik! {:root dir} "dispatch" % "--role" "worker" "--config" (str config) "--edn")
        ready {:pattern #"watching" :stream :err :timeout-ms 600000}
        _ (spit config (pr-str {:list ["echo" "[]"] :end ["end" "{ticket}"] :state-dir (str (io/file dir "state"))}))
        first-one (dispatcher-process config)]
    (try
      (proc/wait-ready first-one ready)
      (is (str/includes? (:out (tik "status")) ":running true"))
      (let [{:keys [exit err]} (tik "run")]
        (is (= 1 exit))
        (is (str/includes? err (str "pid " (:pid first-one))) err))
      (.destroyForcibly ^ProcessHandle (.get (ProcessHandle/of (long (:pid first-one)))))
      (let [second-one (dispatcher-process config)]
        (try
          (is (some? (proc/wait-ready second-one ready)) "a killed dispatcher holds nothing")
          (finally (proc/close second-one))))
      (is (str/includes? (:out (tik "status")) ":running false"))
      (finally (proc/close first-one)))))
