;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatch-test
  "The rule of `tik dispatch`: which session of a role is stalled, what
  spares one, and when a ticket is given up."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.dispatch :as d])
  (:import (java.time Instant)))

(def ^:private minute 60000)
(def ^:private hour (* 60 minute))
(def ^:private now (.toEpochMilli (Instant/parse "2026-12-26T12:00:00Z")))
(defn- ago [ms] (- (long now) (long ms)))

(deftest the_settings_that_start_sessions
  (let [run {:mode :run :list ["l"] :end ["e" "{ticket}"] :start ["s" "{ticket}"] :readings ["r"]
             :prompt {:start "{ticket} {title} {role} {why} {request} {explain} {status}" :wake "go on"}}
        refused #(try (d/check-config %) nil (catch clojure.lang.ExceptionInfo e [(:key (ex-data e)) (str/includes? (ex-message e) (str (:key (ex-data e))))]))]
    (is (nil? (refused run)))
    (doseq [[k bad] [[:start [nil [] "s" ["s"]]] [:readings [nil [] "r"]] [:start-timeout ["5m" nil 5]] [:echo [nil :session [[]] ["x"]]]
                     [:prompt [nil "text" {} {:start "x"} {:start "x" :wake ""} {:start "{tikcet}" :wake "x"} {:start "x" :wake "{}"}]]
                     [:mode [:start nil]] [:strat [["s"]]]]
            v bad]
      (is (= [k true] (refused (assoc run k v))) (pr-str k v)))
    (is (nil? (refused (-> (dissoc run :start :readings :prompt) (assoc :mode :end)))))))

(deftest a_prompt_is_filled_once_and_cut_to_its_size
  (let [fill #(d/prompt % "worker" {:ticket "t" :title "{status}" :why :moved} %2)
        size #(alength (.getBytes ^String % "UTF-8"))
        long-text (str/join (repeat 90000 "äb"))]
    (is (= "t {status} its ticket moved  e" (fill "{ticket} {title} {why} {request} {explain}" {:explain "e"})))
    (is (str/includes? (fill "{explain}{status}" {:explain "$1 \\ {title}" :status "s"}) "$1 \\ {title}s"))
    (doseq [texts [{:explain long-text :status "s"} {:explain "e" :status long-text} {:explain long-text :status long-text}]
            :let [text (fill "{explain}{status}" texts)]]
      (is (<= (- (* 200 1024) 400) (size text) (* 200 1024)))
      (is (str/includes? text "cut here"))
      (is (not (str/includes? text "\uFFFD"))))
    (is (not (str/includes? (fill "{explain}{status}" {:explain (subs long-text 0 1000) :status "s"}) "cut here")))))

(deftest of_two_sessions_of_a_ticket_the_working_one_counts
  (let [s (fn [id state status started] {:ticket "t" :id id :state state :status status :started started})]
    (is (= "b" (:id (get (d/by-ticket [(s "a" "stopped" nil 9) (s "b" "working" "busy" 1)]) "t"))))
    (is (= "a" (:id (get (d/by-ticket [(s "a" "stopped" nil 9) (s "b" "stopped" nil 1)]) "t"))))))

(def ^:private required {:list ["sessions"] :end ["end" "{ticket}"]})
(def ^:private cfg (d/check-config (assoc required :queue ["queue"])))

(def ^:private ticket-a "11111111-1111-4111-8111-111111111111")
(def ^:private ticket-b "22222222-2222-4222-8222-222222222222")

(defn- busy
  "A working and busy session silent for `silent` ms."
  ([silent] (busy "a" silent))
  ([id silent]
   {:id id :ticket ticket-a :state "working" :status "busy" :pid 100 :started (ago (* 20 hour))
    :last-output (ago silent) :tool-pids [] :missing []}))

(defn- tool
  "A tool call watched for `watched` ms that used `cpu` seconds."
  [watched cpu & {:keys [waits]}]
  {:pid 200 :waits (boolean waits) :since (ago watched) :samples [[(ago minute) cpu]] :used {}})

(defn- verdict
  "The verdict on `session`, with the log read and no own event unless `more` says so."
  [session & {:as more}]
  (:verdict (d/judge (merge {:session session :tools [] :unread [] :log {} :now now} (dissoc more :cfg))
                     (get more :cfg cfg))))

;; ------------------------------------------------------------ the rule

(deftest each_line_of_the_rule
  (is (= :not-judged (verdict (assoc (busy (* 2 hour)) :missing ["toolPids"]))))
  (is (= :not-judged (verdict (busy (* 2 hour)) :unread ["the queue"])))
  (is (= :not-judged (verdict (busy (* 2 hour)) :log nil)))
  (is (= :not-judged (verdict (assoc (busy (* 2 hour)) :state "resting"))))
  (is (= :permission (verdict (assoc (busy (* 2 hour)) :state "blocked" :waiting-for "permission prompt"))))
  (is (= :question (verdict (assoc (busy (* 2 hour)) :state "blocked" :waiting-for "input needed"))))
  (doseq [s ["done" "stopped" "failed"]]
    (is (= :ended-turn (verdict (assoc (busy (* 2 hour)) :state s)))))
  (is (= :ended-turn (verdict (assoc (busy (* 2 hour)) :status "idle"))))
  (testing "a silence of the quiet time is stalled, a shorter one is not"
    (is (= :active (verdict (busy (dec hour)))))
    (is (= :stalled (verdict (busy hour)))))
  (testing "a session that just started is not silent for longer than it runs"
    (is (= :active (verdict (assoc (busy (* 9 hour)) :started (ago minute))))))
  (is (= :tool-waits (verdict (busy (* 9 hour)) :tools [(tool (* 9 hour) 0 :waits true)])))
  (testing "a tool call is watched for the hang time before it can hang"
    (is (= :tool-works (verdict (busy (* 9 hour)) :tools [(tool (dec (* 3 hour)) 0)])))
    (is (= :stalled (verdict (busy (* 9 hour)) :tools [(tool (* 3 hour) 0)]))))
  (testing "60 CPU seconds an hour are 180 within three hours"
    (is (= :tool-works (verdict (busy (* 9 hour)) :tools [(tool (* 4 hour) 180)])))
    (is (= :stalled (verdict (busy (* 9 hour)) :tools [(tool (* 4 hour) 179.9)]))))
  (testing "without a queue command a running tool call is never judged hanging"
    (is (= :tool-unknown (verdict (busy (* 9 hour)) :tools [(tool (* 4 hour) 0)] :cfg (assoc cfg :queue nil))))
    (is (= :stalled (verdict (busy (* 9 hour)) :cfg (assoc cfg :queue nil)))))
  (testing "an own event within the quiet time spares, an older one does not"
    (is (= :own-event (verdict (busy (* 2 hour)) :log {:own (ago (dec hour))})))
    (is (= :stalled (verdict (busy (* 2 hour)) :log {:own (ago hour)})))))

(deftest the_log_is_asked_for_only_when_nothing_else_spares_the_session
  (let [needs? (fn [s & {:as more}]
                 (:needs-log? (d/judge (merge {:session s :tools [] :unread [] :log nil :now now} more) cfg)))]
    (is (needs? (busy hour)))
    (is (not (needs? (busy minute))))
    (is (not (needs? (busy (* 2 hour)) :tools [(tool hour 0 :waits true)])))
    (is (not (needs? (assoc (busy (* 2 hour)) :state "done"))))))

;; ------------------------------------------------------------ readings

(defn- table
  "A process table of [pid ppid start cpu-s] rows."
  [& rows]
  (into {} (for [[pid ppid start cpu] rows] [pid {:pid pid :ppid ppid :start start :cpu-s (double cpu)}])))

(defn- watched
  "The tool calls of session a after looks at each of `looks`,
  [ms table waiters], its tool call being pid 200."
  [& looks]
  (vals (get (reduce (fn [m [at t waiters]]
                       (d/track m {:sessions [(assoc (busy hour) :tool-pids [200])] :table t :waiters waiters}
                                at (:hang-ms cfg)))
                     {} looks)
             "a")))

(defn- hourly
  "Looks every ten minutes over `hours` at a tool call using `rate` CPU seconds an hour."
  [hours rate]
  (for [i (range (inc (* 6 (long hours))))]
    [(+ (long now) (* (long i) 10 minute)) (table [200 100 1 5] [201 200 2 (* i (/ rate 6.0))]) #{}]))

(deftest a_polling_tool_call_hangs_and_a_working_one_does_not
  (let [at (+ (long now) (* 4 hour))
        judged (fn [rate] (:verdict (d/judge {:session (assoc (busy hour) :tool-pids [200])
                                              :tools (apply watched (hourly 4 rate)) :unread [] :log {} :now at}
                                             cfg)))]
    (is (= :stalled (judged 5.5)))
    (is (= :tool-works (judged 100)))))

(deftest a_burst_of_cpu_spares_a_tool_call_only_within_the_hang_time
  (let [at (fn [m] (+ (long now) (* (long m) minute)))
        burst (cons [now (table [200 100 1 0]) #{}]
                    (for [m (range 10 300 10)] [(at m) (table [200 100 1 1000]) #{}]))
        used (fn [n] (d/cpu-seconds (first (apply watched (take n burst)))))]
    (is (= 1000.0 (double (used 10))))
    (is (zero? (double (used 29))))))

(deftest time_in_the_queue_restarts_the_watch
  (let [t (table [200 100 1 0] [201 200 2 0])
        [w] (watched [now t #{201}])
        [after] (watched [now t #{}] [(+ (long now) hour) t #{201}] [(+ (long now) (* 2 hour)) t #{}])]
    (is (:waits w))
    (is (not (:waits after)))
    (is (= (+ (long now) hour) (:since after)))))

(deftest a_helper_outside_the_tool_calls_changes_nothing
  (let [with-helper (d/track {} {:sessions [(busy (* 2 hour))] :table (table [100 1 1 9] [300 100 1 9999])
                                 :waiters #{300}} now (:hang-ms cfg))]
    (is (= {} with-helper))
    (is (= :stalled (verdict (busy (* 2 hour)) :tools (vals (get with-helper "a")))))))

(deftest a_reused_pid_inherits_no_readings
  (let [[t] (watched [now (table [200 100 1 5]) #{}] [(+ (long now) hour) (table [200 100 777 5]) #{}])]
    (is (= (+ (long now) hour) (:since t)))
    (is (zero? (double (d/cpu-seconds t)))))
  (testing "the CPU time of a process at first sight does not count, a later one's does"
    (let [[t] (watched [now (table [200 100 1 500]) #{}]
                       [(+ (long now) minute) (table [200 100 1 501] [201 200 2 7]) #{}])]
      (is (= 8.0 (double (d/cpu-seconds t)))))))

(deftest an_unread_table_leaves_the_readings_alone
  (let [m {"a" {[200 1] (tool hour 3)}}
        s [(assoc (busy hour) :tool-pids [200])]]
    (is (= m (d/track m {:sessions s :table :unread :waiters #{}} now 1)))
    (is (= m (d/track m {:sessions s :table {} :waiters :unread} now 1)))))

(deftest process_lists_of_macos_and_linux_parse
  (let [cpu #(:cpu-s (val (first (d/parse-processes (str "  10     1 Thu Dec 17 22:24:30 2026 " % "\n")))))]
    (is (= 12151.62 (cpu "  202:31.62")))
    (is (= 0.01 (cpu "0:00.01")))
    (is (= 93784.0 (cpu "1-02:03:04")))
    (is (= 3723.0 (cpu "01:02:03"))))
  (is (= {:pid 10 :ppid 1 :start (.toEpochMilli (Instant/parse "2026-12-07T02:24:30Z")) :cpu-s 0.0}
         (get (d/parse-processes "10 1 Mon Dec  7 02:24:30 2026 0:00.00") 10)))
  (testing "a damaged line makes the whole table unread"
    (is (= :unread (d/parse-processes "10 1 Mon Dec  7 02:24:30 2026 0:00.00\n11 1 Mon Dec\n"))))
  (is (= :unread (d/parse-processes ""))))

(deftest lists_and_queues_parse_or_are_unread
  (let [[s] (d/parse-list (str "[{\"ticket\":\"" ticket-a "\",\"id\":\"x\",\"state\":\"working\",\"status\":\"busy\","
                               "\"pid\":7,\"startedAt\":1,\"lastOutputAt\":2,\"toolPids\":[8],\"cwd\":\"/\"}]"))]
    (is (= {:ticket ticket-a :id "x" :state "working" :status "busy" :pid 7 :started 1 :last-output 2
            :tool-pids [8] :missing []}
           s)))
  (testing "what a busy session lacks is named; one that is done is judged without it"
    (is (= ["pid" "startedAt" "lastOutputAt" "toolPids"]
           (:missing (first (d/parse-list (str "[{\"ticket\":\"" ticket-a "\",\"id\":\"x\",\"state\":\"working\",\"status\":\"busy\"}]"))))))
    (is (= [] (:missing (first (d/parse-list (str "[{\"ticket\":\"" ticket-a "\",\"id\":\"x\",\"state\":\"done\"}]")))))))
  (is (= ["ticket"] (:missing (first (d/parse-list "[{\"ticket\":\"--all\",\"id\":\"x\",\"state\":\"done\"}]")))))
  (doseq [bad ["" "{}" "[1]" "no json" "null"]] (is (= :unread (d/parse-list bad)) bad))
  (is (= #{7 9} (d/parse-queue "{\"waiters\":[{\"pid\":7},{\"pid\":9,\"account\":\"x\"}],\"slots\":3}")))
  (is (= #{} (d/parse-queue "{\"waiters\":[]}")))
  (doseq [bad ["" "[]" "{}" "{\"waiters\":[{\"pid\":\"7\"}]}" "{\"waiters\":[7]}"]]
    (is (= :unread (d/parse-queue bad)) bad)))

;; ------------------------------------------------------------ groups

(defn- judged
  "The judgements of `sessions` with their logs read."
  [sessions at]
  (for [s sessions :let [input {:session s :tools [] :unread [] :log {} :now at}]]
    (assoc (d/judge input cfg) :input input)))

(defn- grouped
  "[{id verdict} memory] of `sessions` after grouping."
  ([sessions] (grouped sessions {} now))
  ([sessions memory at]
   (let [[js memory] (d/group (judged sessions at) memory cfg)]
     [(into {} (map (juxt (comp :id :session :input) :verdict)) js) memory js])))

(deftest sessions_that_fell_silent_together_are_held
  (is (= {"a" :held-group "b" :held-group} (first (grouped [(busy "a" (* 80 minute)) (busy "b" (* 70 minute))]))))
  (is (= {"a" :stalled "b" :stalled} (first (grouped [(busy "a" (* 81 minute)) (busy "b" (* 70 minute))]))))
  (testing "a member counts before its own silence is long enough"
    (is (= {"a" :held-group "b" :active} (first (grouped [(busy "a" (* 60 minute)) (busy "b" (* 55 minute))])))))
  (testing "sessions that write all the time are no group once one of them falls silent"
    (let [[_ memory] (grouped [(busy "a" 1000) (busy "b" 2000)])
          later (+ (long now) (* 2 hour))]
      (is (= {} memory))
      (is (= {"a" :stalled "b" :active}
             (first (grouped [(busy "a" 1000) (assoc (busy "b" 0) :last-output later)] memory later)))))))

(deftest a_held_group_is_ended_after_the_hang_time_without_a_count
  (let [sessions [(busy "a" (* 80 minute)) (busy "b" (* 75 minute))]
        [_ memory] (grouped sessions)
        at (+ (long now) (* 2 hour))
        [verdicts memory' js] (grouped sessions memory at)]
    (is (= {"a" :stalled "b" :stalled} verdicts))
    (is (every? :grouped? js))
    (testing "the last one is still a member once the others are gone"
      (is (:grouped? (first (nth (grouped (take 1 sessions) memory' at) 2))))
      (is (= {"a" :held-group} (first (grouped (take 1 sessions) memory now)))))))

(deftest a_group_measures_silence_as_the_judgement_does
  (let [resumed (fn [id started] (assoc (busy id (* 48 hour)) :started (ago started)))
        sessions [(resumed "a" (* 70 minute)) (resumed "b" (* 65 minute))]
        [verdicts memory] (grouped sessions)]
    (is (= {"a" :held-group "b" :held-group} verdicts))
    (is (= {"a" :stalled "b" :stalled} (first (grouped sessions memory (+ (long now) (* 2 hour))))))
    (testing "sessions resumed far apart fell silent apart, however old their output"
      (is (= {"a" :stalled "b" :stalled}
             (first (grouped [(resumed "a" (* 90 minute)) (resumed "b" (* 65 minute))])))))))

;; ------------------------------------------------------------ counts and marks

(defn- event [n actor type body]
  {:at (.plusSeconds (Instant/parse "2026-12-26T00:00:00Z") n) :type type :actor actor :body body :derived []})

(def ^:private minted (event 0 "claude" :ticket/create {:ticket/title "x"}))
(defn- asserted [n actor path value] (event n actor :fact/assert {:fact/path path :fact/value value}))

(defn- after
  "What is remembered after an end with the log `log`."
  [entry log & {:keys [counted?] :or {counted? true}}]
  (d/after-end entry (d/log-entries log) {:actor "worker" :pid 100 :now now :counted? counted?} cfg))

(deftest stalled_ends_without_an_own_event_give_the_ticket_up
  (let [once (after nil [minted])
        twice (after once [minted (asserted 1 "github" [:pr :checks] :green)])]
    (is (= [1 true nil] ((juxt :stalls :restart? :given-up) once)))
    (is (= [2 false now] ((juxt :stalls :restart? :given-up) twice))))
  (testing "an own event since the last end starts the count again"
    (let [again (after (after nil [minted]) [minted (asserted 1 "worker" [:pr :url] "u")])]
      (is (= [1 true nil] ((juxt :stalls :restart? :given-up) again)))
      (is (= 2 (:stalls (after again [minted (asserted 1 "worker" [:pr :url] "u")]))) "and counts once")))
  (testing "an end of a group does not count"
    (is (= [1 true nil] ((juxt :stalls :restart? :given-up) (after (after nil [minted]) [minted] :counted? false))))))

(deftest the_event_decides_whether_a_mark_goes_and_not_its_actor
  (let [entry (after (after nil [minted]) [minted])
        cleared? #(d/cleared? entry (d/log-entries [minted %]) (:observed cfg))]
    (is (some? (:given-up entry)))
    (is (not (d/cleared? entry (d/log-entries [minted]) (:observed cfg))))
    (is (not (cleared? (asserted 1 "claude" [:pr :checks] :green))))
    (is (not (cleared? (asserted 1 "claude" [:ci :standing] :red))))
    (is (cleared? (asserted 1 "claude" [:ci :diagnosis] "x")))
    (is (cleared? (asserted 1 "claude" [:needs :what] "an answer")))
    (is (cleared? (event 1 "claude" :fact/retract {:fact/path [:needs :what]})))
    (is (cleared? (event 1 "claude" :process/migrate {:ticket/process-hash "x"})))
    (is (not (cleared? (event 1 "claude" :artifact/attach {:artifact/name "comment"}))))))

(deftest retry_and_restart
  (let [tickets {ticket-a (after (after nil [minted]) [minted]) ticket-b (after nil [minted])}
        forgotten (get (d/forget tickets [ticket-a "33333333-3333-4333-8333-333333333333"]) ticket-a)]
    (is (= [0 true nil] ((juxt :stalls :restart? :given-up) forgotten)))
    (is (= 2 (count (d/forget tickets ["33333333-3333-4333-8333-333333333333"]))))
    (testing "an offer ends once a session works on the ticket in another process"
      (let [offered? (fn [s] (:restart? (get (d/restarted tickets [(assoc (busy 0) :ticket ticket-b :pid (:pid s) :state (:state s))]) ticket-b)))]
        (is (offered? {:pid 100 :state "working"}))
        (is (offered? {:pid 101 :state "stopped"}))
        (is (not (offered? {:pid 101 :state "working"})))))))

;; ------------------------------------------------------------ config

(deftest a_bad_config_is_refused_with_its_key_named
  (doseq [[k v] {:slots 3 :mode :kill :list [] :end ["end"] :queue "q" :interval "1m" :quiet "PT0S" :hang "PT30M"
                 :together 5 :busy-cpu 0 :give-up-after 0 :read-timeout nil :end-timeout "PT-1S"
                 :observed [:pr] :state-dir 7}]
    (let [e (try (d/check-config (assoc required k v)) nil (catch clojure.lang.ExceptionInfo e e))]
      (is (= k (:key (ex-data e))) (pr-str k v))
      (is (str/includes? (str (ex-message e)) (str k)))))
  (doseq [k [:list :end]]
    (is (= k (:key (ex-data (try (d/check-config (dissoc required k)) (catch clojure.lang.ExceptionInfo e e)))))))
  (is (= :report (:mode cfg)) "ending is switched on, never the default")
  (is (= ["end" ticket-a] (d/end-argv cfg ticket-a))))

;; ------------------------------------------------------------ the property

(def ^:private gen-input
  (gen/let [state (gen/elements ["working" "blocked" "done" "stopped" "failed" "other"])
            status (gen/elements ["busy" "idle" nil])
            silent (gen/choose 0 (* 10 hour))
            missing (gen/frequency [[5 (gen/return [])] [1 (gen/return ["pid"])]])
            unread (gen/frequency [[5 (gen/return [])] [1 (gen/return ["the queue"])]])
            own (gen/one-of [(gen/return nil) (gen/fmap (fn [ms] {:own (ago ms)}) (gen/choose 0 (* 5 hour)))
                             (gen/return {})])
            tools (gen/vector (gen/let [w (gen/choose 0 (* 6 hour)) c (gen/choose 0 400) q gen/boolean]
                                (tool w c :waits q))
                              0 3)]
    {:session (assoc (busy silent) :state state :status status :missing missing)
     :tools tools :unread unread :log own :now now}))

(defspec only_a_silent_busy_session_nothing_spares_is_stalled 500
  (prop/for-all [{:keys [session tools unread log] :as input} gen-input]
    (or (not= :stalled (:verdict (d/judge input cfg)))
        (and (= ["working" "busy"] ((juxt :state :status) session))
             (<= (long hour) (- (long now) (long (:last-output session))))
             (empty? (:missing session))
             (empty? unread)
             (some? log)
             (not-any? :waits tools)
             (every? #(<= (long (* 3 hour)) (- (long now) (long (:since %)))) tools)))))
