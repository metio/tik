;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatch-run-test
  "`tik dispatch run` carrying out the server's answer: a scripted account
  whose sessions start, ask, end and vanish, a clock the test moves, and
  the real rule of the server (tik.dispatch-plan) behind the scripted CLI."
  (:require [briko.fs :as bfs]
            [briko.json :as json]
            [briko.process.fake :as fake]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.canonical :as canonical]
            [tik.dispatch :as d]
            [tik.dispatch-plan :as plan]
            [tik.dispatch-policy :as policy]
            [tik.dispatcher :as dispatcher]
            [tik.dispatching :as dispatching]
            [tik.harness :as h])
  (:import (java.time Instant)))

(def ^:private minute 60000)
(def ^:private hour (* 60 minute))
(def ^:private start (.toEpochMilli (Instant/parse "2026-12-26T12:00:00Z")))
(def ^:private id-of (into {} (for [[k n] {:a 1 :b 2 :c 3 :d 4}] [k (str/replace "xxxxxxxx-7c1a-4000-8000-000000000000" "x" (str n))])))
(def ^:private a (id-of :a))
(def ^:private b (id-of :b))

;; syncing every state file to the disk takes most of a simulated day
(use-fixtures :once
  (fn [run] (with-redefs [bfs/atomic-write! (fn [path content _] (spit path content) path)] (run))))

;; ------------------------------------------------------------ a scripted account

(defn- event [at actor type body] {:at (Instant/ofEpochMilli at) :type type :actor actor :body body :derived []})

(defn- sign!
  "An event on `path` of `ticket`, which moves its heads."
  [w ticket path]
  (swap! w (fn [{:keys [now n] :as m}]
             (-> m (update :n inc)
                 (update-in [:logs ticket] conj (event (+ (long now) (long n)) "someone" :fact/assert {:fact/path path :fact/value n}))))))

(defn- world
  "An account with `tickets`, {ticket role}, each open and waiting on that
  role. :answer {command response or function} replaces what a command does."
  [tickets & {:as more}]
  (atom (merge {:now start :n 0 :pid 1000 :sessions {} :turns tickets :settled #{} :requests [] :acts [] :prompts []
                :logs (into {} (for [t (keys tickets)] [t [(event (- (long start) (* 99 hour)) "minter" :ticket/create {:ticket/title t})]]))
                :account {"cap" 2 "open" {}} :answer {} :leaves #{}}
               more)))

(defn- listed [w]
  (for [[t s] (:sessions w) :when s]
    (merge {"ticket" t "id" (subs t 0 8) "startedAt" (:now w) "lastOutputAt" (:now w) "toolPids" []} s)))

(defn- begin!
  "The session of `ticket` works in a new process."
  [w ticket]
  (swap! w (fn [m] (-> m (update :pid inc)
                       (assoc-in [:sessions ticket] {"state" "working" "status" "busy" "pid" (:pid m)})))))

(defn- set-session! [w ticket & {:as more}]
  (swap! w update-in [:sessions ticket] merge (update-keys more name)))

(defn- heads [w ticket] [(str "sha256-" (canonical/sha256-hex (pr-str (get-in w [:logs ticket]))))])

(defn- server
  "What the server answers for the readings in `text`."
  [{:keys [now turns settled requests] :as w} text]
  (let [at (Instant/ofEpochMilli now)
        before (Instant/ofEpochMilli (- (long start) (* 90 hour)))
        board {:settled (map parse-uuid settled) :unread []
               :tickets (vec (for [[t role] turns :when (not (settled t))]
                               {:ticket (parse-uuid t) :title (str "title of " t) :current #{:todo} :process :p :heads (heads w t)
                                :acts-next {:kind :declared :steps [{:stage :todo :roles [role]}]}
                                :trail [{:at before :current #{:todo} :waits-on #{role} :open #{}}] :facts {} :blocked-by []}))}]
    (plan/decide board
                 {:state :in-force :turns :all :notes [] :broken [] :unclaimed []
                  :fields (update-vals policy/defaults #(hash-map :value % :from [:worker :standing]))
                  :order (policy/compose {})
                  :requests (vec (for [{:keys [ticket at note]} requests]
                                   {:ticket (parse-uuid ticket) :note note :by "steers" :at (Instant/ofEpochMilli at)
                                    :until (.plusSeconds (Instant/ofEpochMilli now) 3600) :expired? false}))}
                 (dispatching/read-readings text) :worker at)))

(defn- leave!
  "The session of `ticket` stops; some stay on the list."
  [w ticket]
  (if (contains? (:leaves @w) ticket)
    (swap! w assoc-in [:sessions ticket] {"state" "stopped"})
    (swap! w update :sessions dissoc ticket)))

(defn- runner [w]
  (letfn [(answer [k f] (fn [argv opts] (let [r (get-in @w [:answer k])]
                                          (cond (fn? r) (r argv opts) r r :else (f argv opts)))))]
    (fake/runner
     [[["sessions"] (answer :list (fn [_ _] {:out (json/write-string (vec (listed @w)))}))]
      [d/processes-argv {:out "    1     0 Fri Dec 25 10:00:01 2026 0:00.00"}]
      [["account"] (answer :account (fn [_ _] {:out (json/write-string (:account @w))}))]
      [#(= ["dispatch" "plan"] (take 2 %))
       (answer :plan (fn [argv _] {:out (canonical/emit (server @w (slurp (nth argv 5))))}))]
      [#(= "log" (first %)) (answer :log (fn [[_ t] _] {:out (pr-str (get-in @w [:logs t]))}))]
      [#(= "explain" (first %)) (answer :explain (fn [[_ t] _] {:out (str "explained " t)}))]
      [#(= "status" (first %)) (answer :status (fn [[_ t] _] {:out (str "status of " t " {title}")}))]
      [#(= "start" (first %))
       (fn [[_ t] {:keys [in]}]
         (swap! w #(-> % (update :acts conj [:start t]) (update :prompts conj in)))
         (let [r (get-in @w [:answer :start])]
           (cond (fn? r) (r t) r r :else (do (begin! w t) {:out "started"}))))]
      [#(= "end" (first %))
       (fn [[_ t] _]
         (swap! w update :acts conj [:end t])
         (let [r (get-in @w [:answer :end])]
           (cond (fn? r) (r t) r r :else (do (leave! w t) {}))))]])))

(def ^:private config
  {:mode :run :list ["sessions"] :end ["end" "{ticket}"] :start ["start" "{ticket}"] :readings ["account"]
   :prompt {:start "begin {ticket} as {role}: {title}, {why}. {request} / {explain} / {status}" :wake "go on with {ticket}: {why}. {request}"}})

(defn- ctx [w & {:as more}]
  (dispatcher/context (d/check-config (merge config more)) (str (h/temp-dir! "tik-dispatch-run")) {:actor "worker"}
    {:role "worker" :runner (runner w) :now #(:now @w) :tik-argv identity
     :sleep (fn [ms] (swap! w update :now + ms)) :signal! (fn [_ _])}))

(def ^:private fresh [{} {:tik/dispatch 1 :sessions [] :tickets {} :problems []}])

(defn- looks!
  "`n` looks a minute apart; the lines printed go to :log of `w`."
  ([c w n] (looks! c w n fresh))
  ([c w n from]
   (let [err (java.io.StringWriter.)]
     (try
       (binding [*err* err]
         (reduce (fn [[mem state] _]
                   (let [r (dispatcher/look! c mem state)]
                     (swap! w update :now + minute)
                     r))
                 from (range n)))
       (finally (swap! w update :log str err))))))

(defn- again [c] [{} (dispatcher/read-state (:dir c))])
(defn- status [c] (d/status "worker" true (dispatcher/read-state (:dir c))))
(defn- marks [c] (into {} (map (juxt :ticket :outcome)) (:marks (status c))))
(defn- acts
  "What ran since the last call."
  [w]
  (let [done (:acts @w)] (swap! w assoc :acts []) done))
(defn- said [w tag] (filterv #(str/includes? % (str " " tag " ")) (str/split-lines (str (:log @w)))))

;; ------------------------------------------------------------ the answer's parts

(deftest each_part_of_the_answer_leads_to_its_command_in_order
  (let [[c' d'] (map id-of [:c :d])
        w (world {a :verifier b :worker c' :worker d' :worker} :account {"cap" 3 "open" {}})
        c (ctx w)]
    (begin! w a) (begin! w b)
    (set-session! w a :status "idle")
    (set-session! w b :status "idle")
    (swap! w update :turns assoc b :verifier)
    (let [from (looks! c w 1)]
      (is (= [[:end a] [:end b] [:start c'] [:start d']] (acts w)))
      (set-session! w c' :status "idle")
      (sign! w c' [:note])
      (looks! c w 1 from)
      (is (= [[:start c']] (acts w)))
      (is (str/starts-with? (peek (:prompts @w)) (str "go on with " c' ": its ticket moved")))
      (is (= [2 1 2] (map (comp count (partial said w)) ["START" "WAKE" "END"]))))))

(deftest no_free_slot_takes_the_mark_back_and_ends_the_look
  (let [w (world {a :worker b :worker} :answer {:start {:exit 75 :err "all slots are taken\n"}})
        c (ctx w)
        from (looks! c w 1)]
    (is (= 1 (count (acts w))) "the second start is not tried")
    (is (= {} (marks c)))
    (is (= "all slots are taken" (:why (:last-refused (status c)))))
    (is (= 1 (count (said w "REFUSED"))))
    (swap! w assoc :answer {})
    (looks! c w 1 from)
    (is (= #{[:start a] [:start b]} (set (acts w))))))

(deftest a_ticket_that_left_the_role_between_two_actions_is_not_started
  (let [w (world {a :worker b :worker})
        c (ctx w)]
    (swap! w assoc-in [:answer :start]
           (fn [t] (begin! w t)
             (doseq [other [a b] :when (not= other t)] (sign! w other [:note]) (swap! w assoc-in [:turns other] :verifier))
             {}))
    (looks! c w 3)
    (is (= 1 (count (acts w))))))

(deftest a_slot_is_kept_free_by_what_the_account_counts
  (let [w (world {a :worker b :worker} :account {"cap" 1})
        c (ctx w)]
    (looks! c w 3)
    (is (= 1 (count (acts w))))
    (is (= {:cap 1 :held 1 :free 0} (select-keys (:slots (status c)) [:cap :held :free])))
    (is (= [["start" false]] (map (juxt :do :slot) (:next (status c)))))))

;; ------------------------------------------------------------ marks

(deftest a_start_is_repeated_only_when_its_ticket_moved
  (testing "a failed start"
    (let [w (world {a :worker} :answer {:start {:exit 1 :out "cloning\n" :err "no\u0007such repository\n"}})
          c (ctx w)
          from (looks! c w 5)]
      (is (= [[:start a]] (acts w)))
      (is (= ["failed" "no such repository"] ((juxt :outcome :why) (first (:marks (status c))))))
      (is (= 1 (count (said w "HELD"))) "a decision is printed once while it stands")
      (let [from (reduce (fn [from _] (sign! w a [:session :state]) (looks! c w 2 from)) from (range 3))]
        (is (= [] (acts w)) "what the probe of sessions records is an echo")
        (is (= 1 (count (said w "HELD"))))
        (sign! w a [:note])
        (looks! c w 2 from)
        (is (= [[:start a]] (acts w))))))
  (testing "a session that vanished"
    (let [w (world {a :worker})
          c (ctx w)
          from (looks! c w 1)]
      (swap! w update :sessions dissoc a)
      (let [from (looks! c w 5 from)]
        (is (= [[:start a]] (acts w)))
        (sign! w a [:pr :mergeable])
        (looks! c w 1 from)
        (is (= [[:start a]] (acts w)))))))

(deftest a_repaired_start_command_is_tried_again
  (let [script (io/file (h/temp-dir! "tik-dispatch-starter") "start.sh")
        _ (spit script "broken")
        w (world {a :worker} :answer {:start {:exit 1}})
        c (ctx w :start ["start" "{ticket}" (str script)])
        from (looks! c w 3)]
    (is (= 1 (count (acts w))))
    (spit script "repaired")
    (looks! c w 3 from)
    (is (= 1 (count (acts w))))))

(deftest a_request_continues_a_ticket_once_and_its_note_reaches_the_prompt
  (doseq [[what answer after] [["failed" {:start {:exit 1}} (fn [_])]
                               ["vanished" {} (fn [w] (swap! w update :sessions dissoc a))]
                               ["asked" {} (fn [w] (set-session! w a :state "blocked" :status nil :waitingFor "input needed"))]]]
    (testing what
      (let [w (world {a :worker} :answer answer)
            c (ctx w)
            from (looks! c w 1)
            _ (after w)
            from (looks! c w 4 from)]
        (acts w)
        (swap! w #(assoc % :requests [{:ticket a :note "the release waits" :at (:now %)}] :answer {}))
        (let [from (looks! c w 1 from)]
          (is (= [[:start a]] (acts w)))
          (is (str/includes? (peek (:prompts @w)) "the release waits (by steers)"))
          (swap! w update :sessions dissoc a)
          (looks! c w 5 from)
          (is (= [] (acts w)) "the same request counts once"))
        (is (not (str/includes? (:log @w) "the release waits")))))))

(deftest retry_drops_a_mark_and_continues_a_session_without_one
  (let [w (world {a :worker b :worker} :answer {:start {:exit 1}})
        c (ctx w)
        retry (fn [t] (let [f (io/file (:dir c) "retry" t)] (io/make-parents f) (spit f "")))]
    (begin! w b)
    (set-session! w b :status "idle")
    (let [from (looks! c w 3)]
      (is (= [[:start a]] (acts w)) "a session nobody recorded is left alone")
      (swap! w assoc :answer {})
      (run! retry [a b])
      (let [from (looks! c w 1 from)]
        (is (= #{[:start a] [:start b]} (set (acts w))))
        (run! #(set-session! w % :status "idle") [a b])
        (looks! c w 3 from)
        (is (= [] (acts w)))
        (is (= [] (:restart (status c))))))))

(deftest the_restart_offer_wins_over_the_mark_and_the_give_up_mark_over_both
  (let [w (world {a :worker})
        c (ctx w)
        silent! #(swap! w assoc-in [:sessions a "lastOutputAt"] (- (long start) (* 2 hour)))
        old! #(swap! w assoc-in [:sessions a "startedAt"] (- (long start) (* 20 hour)))
        from (looks! c w 1)]
    (acts w)
    (silent!) (old!)
    (let [from (looks! c w 2 from)]
      (is (= [[:end a] [:start a]] (acts w)) "the stalled session starts again in the same look")
      (silent!) (old!)
      (let [from (looks! c w 6 from)]
        (is (= [[:end a]] (acts w)))
        (is (= [a] (map :ticket (:given-up (status c)))))
        (swap! w #(assoc % :requests [{:ticket a :note "once more" :at (:now %)}]))
        (looks! c w 1 from)
        (is (= [[:start a]] (acts w)))
        (is (= [] (:given-up (status c))))))))

;; ------------------------------------------------------------ a dispatcher that dies

(defn- dies!
  "Looks of `c` until its start command kills the dispatcher, after the
  command did `f`."
  [c w f]
  (let [on-disk (atom nil)]
    (swap! w assoc-in [:answer :start] (fn [t] (reset! on-disk (marks c)) (f t) (throw (ex-info "killed" {}))))
    (is (thrown-with-msg? Exception #"killed" (looks! c w 1)))
    (swap! w assoc :answer {})
    @on-disk))

(deftest a_kill_around_the_start_command_neither_loses_nor_doubles_it
  (testing "before the session started"
    (let [w (world {a :worker}) c (ctx w)]
      (is (= {a "starting"} (dies! c w (fn [_]))) "the mark is on disk when the command begins")
      (acts w)
      (let [from (looks! c w 4 (again c))]
        (is (= [] (acts w)) "the command may still run")
        (looks! c w 3 from)
        (is (= [[:start a]] (acts w))))))
  (testing "after it"
    (let [w (world {a :worker}) c (ctx w)]
      (dies! c w #(begin! w %))
      (acts w)
      (set-session! w a :status "idle")
      (looks! c w 10 (again c))
      (is (= [] (acts w)))
      (is (= {a "started"} (marks c))))))

(deftest a_retry_of_a_start_that_is_still_open_counts
  (let [w (world {a :worker}) c (ctx w)]
    (dies! c w #(begin! w %))
    (acts w)
    (set-session! w a :status "idle")
    (let [f (io/file (:dir c) "retry" a)] (io/make-parents f) (spit f ""))
    (looks! c w 3 (again c))
    (is (= [[:start a]] (acts w)))))

(deftest a_start_command_that_hangs_is_settled_from_the_list
  (doseq [[started? outcome] [[true "started"] [false "failed"]]]
    (let [w (world {a :worker}) c (ctx w)]
      (swap! w assoc-in [:answer :start] (fn [t] (when started? (begin! w t)) (fake/timed-out)))
      (looks! c w 10)
      (is (= [[[:start a]] {a outcome}] [(acts w) (marks c)])))))

;; ------------------------------------------------------------ ends

(deftest a_question_is_ended_after_two_looks_and_a_permission_never
  (let [w (world {a :worker b :worker}) c (ctx w)
        from (looks! c w 1)]
    (acts w)
    (set-session! w a :state "blocked" :status nil :waitingFor "input needed")
    (set-session! w b :state "blocked" :status nil :waitingFor "permission prompt")
    (let [from (looks! c w 1 from)]
      (is (= [] (acts w)))
      (let [from (looks! c w 20 from)]
        (is (= [[:end a]] (acts w)))
        (is (= "asked" ((marks c) a)))
        (sign! w a [:session :state])
        (let [from (looks! c w 3 from)]
          (is (= [] (acts w)))
          (sign! w a [:needs :what])
          (looks! c w 1 from)
          (is (= [[:start a]] (acts w))))))))

(deftest a_session_that_stays_listed_is_ended_once_a_day_and_goes_on_with_the_turn
  (let [w (world {a :worker} :leaves #{a}) c (ctx w)
        from (looks! c w 1)]
    (acts w)
    (set-session! w a :status "idle")
    (sign! w a [:note])
    (swap! w assoc-in [:turns a] :verifier)
    (let [from (looks! c w (* 23 60) from)]
      (is (= [[:end a]] (acts w)))
      (is (= {a "ended"} (marks c)))
      (let [from (looks! c w 120 from)]
        (is (= [[:end a]] (acts w)))
        (swap! w assoc-in [:turns a] :worker)
        (looks! c w 1 from)
        (is (= [[:start a]] (acts w)))))))

(defn- asking
  "[world ctx memory-and-state] of an account whose one session asks."
  []
  (let [w (world {a :worker}) c (ctx w)
        from (looks! c w 1)]
    (acts w)
    (set-session! w a :state "blocked" :status nil :waitingFor "input needed")
    [w c from]))

(deftest an_answer_signed_while_the_question_is_ended_is_not_lost
  (let [[w c from] (asking)]
    (swap! w assoc-in [:answer :end] (fn [t] (sign! w t [:needs :what]) (leave! w t) {}))
    (looks! c w 3 from)
    (is (= [[:end a] [:start a]] (acts w)))))

(deftest a_dispatcher_killed_in_the_end_command_ends_the_session_soon
  (let [killed (fn [f]
                 (let [[w c from] (asking)]
                   (swap! w assoc-in [:answer :end] (fn [t] (f w t) (throw (ex-info "killed" {}))))
                   (is (thrown-with-msg? Exception #"killed" (looks! c w 3 from)))
                   (swap! w assoc :answer {})
                   (is (= [[:end a]] (acts w)))
                   [w c]))]
    (testing "before the command did its work"
      (let [[w c] (killed (fn [_ _]))
            from (looks! c w 25 (again c))]
        (is (= [] (acts w)) "the command may still run")
        (looks! c w 10 from)
        (is (= [[:end a]] (acts w)))
        (is (= {a "asked"} (marks c)))))
    (testing "after it"
      (let [[w c] (killed leave!)]
        (looks! c w 120 (again c))
        (is (= [] (acts w)))
        (is (= {a "asked"} (marks c)))))))

(deftest retry_lifts_the_wait_after_an_end
  (let [w (world {a :verifier} :leaves #{a}) c (ctx w)]
    (begin! w a)
    (set-session! w a :status "idle")
    (let [from (looks! c w 5)]
      (is (= [[:end a]] (acts w)))
      (let [f (io/file (:dir c) "retry" a)] (io/make-parents f) (spit f ""))
      (looks! c w 2 from)
      (is (= [[:end a]] (acts w))))))

(deftest a_failed_end_is_named_and_tried_again_after_half_an_hour
  (let [w (world {a :worker}) c (ctx w)
        from (looks! c w 1)]
    (acts w)
    (set-session! w a :status "idle")
    (swap! w #(-> % (assoc :settled #{a}) (assoc-in [:answer :end] {:exit 1 :err "busy"})))
    (let [from (looks! c w 20 from)]
      (is (= [[:end a]] (acts w)))
      (is (= {a "started"} (marks c)) "the mark is taken back")
      (is (some #(str/includes? % "was not ended") (:problems (status c))))
      (looks! c w 15 from)
      (is (= [[:end a]] (acts w))))))

;; ------------------------------------------------------------ inputs that fail

(deftest an_input_that_fails_starts_and_ends_nothing
  (doseq [[k answer named] [[:plan {:exit 69 :err "the server cannot be reached"} "cannot be reached"]
                            [:plan (fake/timed-out) "the server's answer failed"]
                            [:plan {:out "nonsense {"} "something else than expected"]
                            [:plan {:format 2} "format 2"]
                            [:plan {:role :verifier} "role :verifier"]
                            [:plan {:out "{:format 1 :role :worker :start [{:ticket \"x\"}]}"} "something else than expected"]
                            [:list {:exit 1 :err "broken"} "the session list failed"]]]
    (let [w (world {a :worker b :verifier} :answer {k answer}) c (ctx w)]
      (begin! w b)
      (set-session! w b :status "idle")
      ;; a whole answer that would start and end a session, but for one field
      (when-not (some answer [:out :exit :timed-out?])
        (swap! w assoc-in [:answer :plan] (fn [argv _] {:out (canonical/emit (merge (server @w (slurp (nth argv 5))) answer))})))
      (looks! c w 3)
      (is (= [] (acts w)) (pr-str k answer))
      (is (some #(str/includes? % named) (:problems (status c))) (pr-str k answer (:problems (status c)))))))

(deftest a_readings_command_that_fails_starts_nothing_and_ends_go_on
  (doseq [answer [{:exit 1} {:out "[]"} {:out "{\"open\":{}}"} {:out "{\"cap\":-1}"} {:out "{\"cap\":2,\"unstartable\":{\"x\":\"y\"}}"}]]
    (let [w (world {a :worker b :verifier} :answer {:account answer}) c (ctx w)]
      (begin! w b)
      (set-session! w b :status "idle")
      (looks! c w 3)
      (is (= [[:end b]] (acts w)) (pr-str answer))
      (is (some #(str/includes? % "the readings command") (:problems (status c)))))))

(deftest what_the_account_reports_is_passed_on
  (let [asked (fn [account]
                (let [w (world {a :worker} :account account) c (ctx w)]
                  (looks! c w 1)
                  [(acts w) (canonical/parse (slurp (io/file (:dir c) "readings.edn")))]))]
    (is (not (contains? (second (asked {"cap" 1})) :open)) "a count nobody made is passed as missing")
    (is (= {"tik" 4} (:open (second (asked {"cap" 1 "open" {"tik" 4}})))))
    (is (= [] (first (asked {"cap" 1 "unstartable" {a "its need waits on the architect"}}))))))

(deftest a_prompt_that_cannot_be_written_starts_nothing
  (doseq [k [:log :explain :status]]
    (let [w (world {a :worker} :answer {k {:exit 1 :err "gone"}}) c (ctx w)
          from (looks! c w 2)]
      (is (= [[] {}] [(acts w) (marks c)]) (str k))
      (swap! w assoc :answer {})
      (looks! c w 1 from)
      (is (= [[:start a]] (acts w))))))

(deftest a_session_the_list_describes_badly_gets_no_second_one
  (doseq [session [{"state" "resting"} {"state" "working"} {"state" "working" "status" "humming" "id" nil}]]
    (let [w (world {a :worker}) c (ctx w)]
      (swap! w assoc-in [:sessions a] session)
      (looks! c w 3)
      (is (= [] (acts w)) (pr-str session)))))

(deftest problems_that_stand_together_are_each_printed_once
  (let [w (world {a :worker b :worker}) c (ctx w)
        from (looks! c w 1)]
    (swap! w assoc :sessions {} :log "")
    (run! #(sign! w % [:note]) [a b])
    (swap! w assoc-in [:answer :log] (fn [_ _] {:exit 69 :err "no server\n"}))
    (let [from (looks! c w 10 from)]
      (is (= 2 (count (:problems (status c)))))
      (is (= 2 (count (said w "PROBLEM"))))
      (swap! w assoc-in [:answer :log] nil)
      (let [from (looks! c w 1 from)]
        (swap! w assoc :sessions {})
        (run! #(sign! w % [:note]) [a b])
        (swap! w assoc-in [:answer :log] (fn [_ _] {:exit 69 :err "no server\n"}))
        (looks! c w 2 from)
        (is (= 4 (count (said w "PROBLEM"))) "one that went away and came back is printed again")))))

(deftest what_others_write_stays_on_its_line
  (let [bad "x\n\u001b[2J\u009by" one "x [2J y"
        w (world {a :worker b :worker} :account {"cap" 1}) c (ctx w)]
    (swap! w assoc-in [:logs b 0 :body :ticket/title] bad)
    (begin! w a)
    (set-session! w a :state "blocked" :status nil :waitingFor bad)
    (swap! w assoc-in [:answer :plan]
           (fn [argv _] {:out (canonical/emit (update (server @w (slurp (nth argv 5))) :next (partial mapv #(assoc % :title bad))))}))
    (looks! c w 1)
    (is (= [one] (map :title (:next (status c)))))
    (looks! c w 3 (again c))
    (is (= [(str "waits for " one)] (map #(subs % (str/index-of % "waits")) (said w "END"))))
    (is (not (re-find #"[\u001b\u009b]" (str (:log @w) (pr-str (status c))))))))

(deftest one_look_acts_fifty_times
  (let [ids (mapv #(format "%08d-7c1a-4000-8000-000000000000" %) (range 60))
        w (world (zipmap ids (repeat :worker)) :account {"cap" 100 "open" {}})
        c (ctx w)
        from (looks! c w 1)]
    (is (= 50 (count (acts w))))
    (looks! c w 1 from)
    (is (= 10 (count (acts w))))))

(deftest one_look_reads_ten_logs_for_its_marks
  (let [ids (mapv #(format "%08d-7c1a-4000-8000-000000000000" %) (range 14))
        w (world (zipmap ids (repeat :worker)) :account {"cap" 20 "open" {}})
        c (ctx w)
        from (looks! c w 1)
        _ (swap! w assoc :sessions {})
        _ (run! #(sign! w % [:session :state]) ids)
        logs #(count (filter (comp #{"log"} first :argv) (fake/calls (:runner c))))
        before (logs)
        from (looks! c w 1 from)]
    (is (= 10 (- (long (logs)) (long before))))
    (is (= 14 (count (acts w))))
    (looks! c w 1 from)
    (is (= 14 (- (long (logs)) (long before))))
    (is (= [] (acts w)))))

;; ------------------------------------------------------------ modes, adoption

(deftest the_other_modes_name_what_would_happen
  (doseq [mode [:report :end]]
    (let [w (world {a :worker b :verifier}) c (ctx w :mode mode)]
      (begin! w b)
      (set-session! w b :status "idle")
      (looks! c w 60)
      (is (= [] (acts w)))
      (is (= [1 1] (map (comp count (partial said w)) ["WOULD-START" "WOULD-END"])))
      (is (= #{["start" a] ["end" b]} (set (map (juxt :do :ticket) (:next (status c)))))))))

(deftest without_a_start_command_the_server_is_never_asked
  (let [w (world {a :worker}) c (ctx w :mode :end :start nil :prompt nil :readings nil)]
    (looks! c w 60)
    (is (= #{"sessions" "ps"} (into #{} (map (comp first :argv)) (fake/calls (:runner c)))))))

(deftest over_a_whole_day_the_cli_only_reads
  (let [w (world {a :worker b :worker (id-of :c) :worker}) c (ctx w)]
    (is (empty? (:problems (second (reduce (fn [from i]
                                             (let [t (nth [a b (id-of :c)] (mod (long i) 3))]
                                               (when (zero? (mod (long i) 7)) (sign! w t [:note]))
                                               (when (zero? (mod (long i) 5)) (set-session! w t :status "idle" :state "working" :pid 1))
                                               (looks! c w 1 from)))
                                           fresh (range (* 24 60)))))))
    (is (< 50 (count (acts w))))
    (is (= #{["dispatch" "plan"] ["log"] ["explain"] ["status"]}
           (into #{} (comp (map :argv)
                           (remove #(#{"sessions" "ps" "account" "start" "end"} (first %)))
                           (map #(if (= "dispatch" (first %)) (vec (take 2 %)) [(first %)])))
                 (fake/calls (:runner c)))))))

(deftest marks_are_adopted_before_the_switch_and_refused_after_it
  (let [root (h/temp-dir! "tik-dispatch-adopt")
        w (world {a :worker b :worker})
        report (ctx w :mode :report)
        config-file (io/file root "d.edn")
        adopt (fn [mode records]
                (spit config-file (pr-str (assoc config :mode mode :state-dir (:dir report))))
                (h/run-tik! {:root root :in (json/write-string records)} "dispatch" "adopt" "--role" "worker" "--config" (str config-file)))
        record (fn [t outcome] {"ticket" t "heads" (heads @w t) "outcome" outcome})]
    (is (= 1 (:exit (adopt :report [(assoc (record a "started") "heads" "x")]))))
    (is (zero? (long (:exit (adopt :report [(record a "asked")])))))
    (let [from (looks! report w 1)]
      (is (= {a "asked"} (marks report)))
      (adopt :report [(record a "started") (record b "started")])
      (let [from (looks! report w 1 from)
            run (merge (ctx w) (select-keys report [:dir]))]
        (is (= {a "started" b "started"} (marks report)) "a second list replaces the first")
        (let [{:keys [exit err]} (adopt :run [(record a "parked")])]
          (is (= 1 exit))
          (is (str/includes? err "marks of its own")))
        (sign! w a [:note])
        (looks! run w 3 from)
        (is (= [[:start a]] (acts w)) "the moved one wakes once, the other stays")))))

(deftest adopted_marks_do_not_replace_those_of_a_running_dispatcher
  (let [w (world {a :worker}) c (ctx w)
        from (looks! c w 1)]
    (spit (io/file (:dir c) "adopt.edn") "{}")
    (looks! c w 1 from)
    (is (= {a "started"} (marks c)))
    (is (not (.exists (io/file (:dir c) "adopt.edn"))))))

;; ------------------------------------------------------------ generated accounts

(def ^:private gen-op
  (let [t (gen/elements (vals id-of))]
    (gen/frequency
     [[6 (gen/tuple (gen/return :event) t)] [4 (gen/tuple (gen/return :echo) t)] [2 (gen/tuple (gen/return :request) t)]
      [3 (gen/tuple (gen/return :turn) t)] [8 (gen/tuple (gen/return :idle) t)] [2 (gen/tuple (gen/return :gone) t)]
      [6 (gen/tuple (gen/return :ask) t)] [1 (gen/tuple (gen/return :retry) t)] [2 (gen/tuple (gen/return :wait) t)]
      [1 (gen/tuple (gen/return :repair) t)]
      [6 (gen/tuple (gen/return :next-end) (gen/elements [:moves :moves :dies-before :dies-after]))]
      [5 (gen/tuple (gen/return :next-start) (gen/elements [:ok :full :fails :dies-before :dies-after :hangs :hangs-started]))]])))

(defn- simulate
  "An account that lives through `ops`, a look after each, then through 60
  looks in which only echoes arrive and every session ends its turn.
  Answers the starts in order, each with what had happened on its ticket by
  then, the same for the last end of each ticket, and the world."
  [ops]
  (let [script (io/file (h/temp-dir! "tik-dispatch-world") "start.sh")
        _ (spit script "0")
        w (world (zipmap (vals id-of) (repeat :worker)) :starts [] :ends {} :counts {} :next-start :ok :next-end :ok :leaves (set (take 2 (vals id-of))))
        c (ctx w :start ["start" "{ticket}" (str script)])
        note! (fn [k t] (swap! w update-in [:counts t k] (fnil inc 0)))
        working? #(= ["working" "busy"] (map (get-in @w [:sessions %] {}) ["state" "status"]))
        start-command
        (fn [t]
          (let [how (:next-start @w)]
            (swap! w #(-> % (assoc :next-start :ok)
                          (update :starts conj {:ticket t :how how :busy? (working? t) :now (:now @w)
                                                :counts (get-in % [:counts t]) :script (slurp script)})))
            (when (#{:ok :dies-after :hangs-started} how) (begin! w t))
            (case how
              :ok {} :full {:exit 75} :fails {:exit 1}
              (:hangs :hangs-started) (fake/timed-out)
              (throw (ex-info "killed" {})))))
        end-command
        (fn [t]
          (let [how (:next-end @w)]
            (swap! w #(-> % (assoc :next-end :ok) (assoc-in [:ends t] (get-in % [:counts t]))))
            (when (= :moves how) (sign! w t [:note]) (note! :counted t))
            (when-not (= :dies-before how) (leave! w t))
            (if (#{:dies-before :dies-after} how) (throw (ex-info "killed" {})) {})))
        act! (fn [[op t]]
               (let [session (get-in @w [:sessions t])]
                 (case op
                   :event (do (sign! w t [:note]) (note! :counted t))
                   :echo (sign! w t [:session :state])
                   :request (do (swap! w (fn [m] (-> m (update :requests (partial filterv #(not= t (:ticket %))))
                                                     (update :requests conj {:ticket t :note "n" :at (:now m)}))))
                                (note! :counted t))
                   :turn (do (swap! w update-in [:turns t] {:worker :verifier :verifier :worker}) (sign! w t [:stage]) (note! :counted t))
                   :idle (when (= "working" (get session "state")) (set-session! w t :status "idle"))
                   ;; a session that came and went between two looks of a
                   ;; dispatcher that died leaves no trace of its start
                   :gone (let [latest (last (filter #(= t (:ticket %)) (:starts @w)))]
                           (when (and (= :dies-after (:how latest)) (<= (- (long (:now @w)) (long (:now latest))) (long minute)))
                             (note! :counted t))
                           (swap! w update :sessions dissoc t))
                   :ask (when (working? t) (set-session! w t :state "blocked" :status nil :waitingFor "input needed"))
                   :retry (let [f (io/file (:dir c) "retry" t)] (io/make-parents f) (spit f "") (note! :counted t))
                   :repair (spit script (str (inc (parse-long (slurp script)))))
                   :wait (swap! w update :now + (* 6 minute))
                   :next-start (swap! w assoc :next-start t)
                   :next-end (swap! w assoc :next-end t))))
        look! (fn [from] (try (looks! c w 1 from) (catch clojure.lang.ExceptionInfo _ (swap! w update :now + minute) (again c))))]
    (swap! w assoc :answer {:start start-command :end end-command})
    (let [from (reduce (fn [from op] (act! op) (look! from)) fresh ops)]
      (swap! w assoc :next-start :ok :next-end :ok)
      (reduce (fn [from i]
                (act! [:echo (nth (vals id-of) (mod (long i) 4))])
                (doseq [t (vals id-of)]
                  (act! [:idle t])
                  (when (= "blocked" (get-in @w [:sessions t "state"])) (set-session! w t :state "done")))
                (look! from))
              from (range 60)))
    (assoc @w :marks (marks c))))

(def ^:private never-ran #{:full :dies-before})

(defspec ^{:ci-full "simulates 120 accounts of over 60 looks each"} starts_have_a_cause_and_none_is_lost 120
  (prop/for-all [ops (gen/vector gen-op 5 45)]
    (let [{:keys [starts ends counts turns now marks]} (simulate ops)
          per-ticket (group-by :ticket starts)
          repeated (for [[_ ss] per-ticket, [before after] (partition 2 1 ss)
                         :when (not (or (never-ran (:how before))
                                        (not= (:counts before) (:counts after))
                                        (and (#{:fails :hangs :hangs-started} (:how before)) (not= (:script before) (:script after)))))]
                     [before after])
          beside-work (filter :busy? starts)
          late (filter #(< (- (long now) (* 30 (long minute))) (long (:now %))) starts)
          stranded (for [[t role] turns
                         :let [latest (last (remove (comp never-ran :how) (get per-ticket t)))
                               ;; an event that arrives while a session asks is part of what it asked about
                               known (if (= "asked" (get marks t)) (get ends t) (:counts latest))]
                         :when (and (= :worker role) (or (nil? latest) (not= known (get counts t))))]
                     t)]
      (is (empty? repeated) "a second start without a cause")
      (is (empty? beside-work) "a start beside a working session")
      (is (empty? late) "the dispatcher does not come to rest on echoes")
      (is (empty? stranded) "a ticket of the role that moved and was not started")
      (every? empty? [repeated beside-work late stranded]))))
