;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatch-marks-test
  "The marks of `tik dispatch`: each transition, each line of the sifting
  rule, what counts as a movement, and the marks taken over from another
  starter."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.dispatch :as d]
            [tik.dispatch-marks :as m])
  (:import (java.time Instant)))

(def ^:private at 1000)
(def ^:private head-a (str "sha256-" (str/join (repeat 64 "a"))))
(def ^:private head-b (str "sha256-" (str/join (repeat 64 "b"))))
(def ^:private ticket-a "11111111-1111-4111-8111-111111111111")
(def ^:private ticket-b "22222222-2222-4222-8222-222222222222")

(def ^:private start {:event :start :heads [head-b] :seen "digest-b" :request 7 :pid 100 :starter "s" :at 2000})
(def ^:private started {:outcome :started :heads [head-a] :seen "digest-a" :request nil :at at})
(def ^:private failed {:outcome :failed :heads [head-a] :seen "digest-a" :request nil :at at :why "broken" :starter "s"})
(def ^:private starting (m/step started start))

(defn- steps
  "The mark after `events`, each step checked to leave a well-formed mark."
  [mark & events]
  (reduce (fn [mark e]
            (let [after (m/step mark e)]
              (is (or (nil? after) (m/mark? after)) (pr-str e after))
              after))
          mark events))

;; ------------------------------------------------------------ transitions

(deftest each_end_of_a_start
  (is (= :starting (:outcome starting)))
  (is (= started (:prior starting)))
  (is (= {:outcome :started :heads [head-b] :seen "digest-b" :request 7 :at 2000} (steps starting {:event :exited :exit 0})))
  (testing "no free slot: the start never happened"
    (is (= started (steps starting {:event :exited :exit 75})))
    (is (nil? (steps nil start {:event :exited :exit 75}))))
  (testing "any other exit is a failure with its reason and the starter"
    (is (= {:outcome :failed :heads [head-b] :seen "digest-b" :request 7 :at 2000 :why "no clone" :starter "s"}
           (steps starting {:event :exited :exit 3 :why "no clone"}))))
  (testing "a mark holds the one before it, never a chain"
    (is (nil? (:prior (:prior (steps starting {:event :exited :exit 0} start)))))))

(deftest an_open_start_is_settled_from_the_session_list
  (let [timeout 300
        settle (fn [mark session now] (some->> (m/settling mark session now timeout) (m/step mark)))]
    (testing "the command may still run until the deadline passed"
      (is (nil? (m/settling starting nil 2299 timeout)))
      (is (nil? (m/settling starting {:pid 100} 2299 timeout))))
    (testing "left by a crash"
      (is (= :started (:outcome (settle starting {:pid 101} 2001))) "a new process is proof at once")
      (is (= started (settle starting {:pid 100} 2300)) "the process is the one from before")
      (is (= started (settle starting nil 2300))))
    (testing "stopped at its deadline"
      (let [overdue (steps starting {:event :deadline})]
        (is (= :overdue (:outcome overdue)))
        (is (= :started (:outcome (settle overdue {:pid 101} 2001))))
        (is (= :failed (:outcome (settle overdue nil 2001))))
        (is (m/mark? (settle overdue nil 2001)))))
    (testing "a closed mark is settled"
      (is (nil? (m/settling started {:pid 101} 99999 timeout))))))

(deftest each_end_of_a_session
  (let [ended {:event :ended :at 3000 :seen "digest-c" :why "waits for input"}]
    (is (nil? (steps started (assoc ended :cause :settled :listed? true))))
    (is (nil? (steps started (assoc ended :cause :other-role :listed? false))))
    (is (= :ended (:outcome (steps started (assoc ended :cause :other-role :listed? true)))))
    (is (= :ended (:outcome (steps nil (assoc ended :cause :other-role :listed? true)))))
    (doseq [before [nil started starting]]
      (let [asked (steps before (assoc ended :cause :question))]
        (is (= [:asked [] "digest-c" 3000 "waits for input"] ((juxt :outcome :heads :seen :at :why) asked)))))
    (is (= 7 (:request (steps starting (assoc ended :cause :question)))) "its request stays consumed")))

(deftest an_event_that_cannot_happen_changes_nothing
  (doseq [mark [nil started failed]
          e [{:event :exited :exit 0} {:event :exited :exit 75} {:event :deadline} {:event :ran} {:event :never-ran}]]
    (is (= mark (m/step mark e)) (pr-str mark e)))
  (is (= starting (m/step starting {:event :echoed :heads [head-a]}))))

(deftest a_mark_has_the_keys_of_its_phase
  (doseq [mark [started failed starting]] (is (m/mark? mark)))
  (doseq [mark [nil {} {:outcome :resting} (dissoc failed :why) (assoc started :why "x") (assoc started :heads nil)
                (assoc started :heads [1]) (assoc started :request "now") (assoc starting :prior {:outcome :x})]]
    (is (not (m/mark? mark)) (pr-str mark))))

(deftest a_mark_no_answer_names_is_dropped_after_thirty_days
  (let [day 86400000
        kept (fn [marks ids now] (set (keys (m/named marks ids now))))]
    (is (= #{ticket-a} (kept {ticket-a started ticket-b started} #{ticket-a} (+ (long at) (* 30 (long day))))))
    (let [marks (m/named {ticket-a started} #{ticket-a} (* 20 (long day)))]
      (is (= #{ticket-a} (kept marks #{} (* 49 (long day)))))
      (is (= #{} (kept marks #{} (* 50 (long day))))))))

;; ------------------------------------------------------------ sifting

(deftest each_line_of_the_sifting
  (let [entry {:ticket ticket-a :heads [head-b]}
        requested (assoc entry :requested {:at (Instant/ofEpochMilli 7)})
        ruling (fn [entry & {:as facts}] (:do (m/sift entry (merge {:starter "s"} facts))))]
    (is (= :go (ruling entry)))
    (is (= :go (ruling entry :mark {:outcome :ended :heads [head-b] :at at})))
    (is (= :hold (ruling requested :mark starting :restart? true)) "an open start comes first")
    (is (= :go (ruling (assoc entry :heads [head-a]) :mark started :restart? true)))
    (testing "a request counts once"
      (is (= :go (ruling requested :mark started)))
      (is (= :go (ruling requested :mark failed)))
      (is (= :go (ruling requested :given-up? true)))
      (is (= :hold (ruling requested :mark (assoc started :request 7 :heads [head-b])))))
    (testing "a given-up ticket is held, marked or not"
      (is (= :hold (ruling entry :given-up? true)))
      (is (= :hold (ruling entry :given-up? true :mark started :seen "digest-b"))))
    (testing "a failed start ends with another start command"
      (is (= :hold (ruling (assoc entry :heads [head-a]) :mark failed)))
      (is (= :go (ruling (assoc entry :heads [head-a]) :mark failed :starter "repaired")))
      (is (= :hold (ruling (assoc entry :heads [head-a]) :mark started :starter "repaired"))))
    (testing "the order of the heads says nothing"
      (is (= :hold (ruling (assoc entry :heads [head-b head-a]) :mark (assoc started :heads [head-a head-b])))))
    (testing "other heads: the log decides"
      (is (= :read-log (ruling entry :mark started)))
      (is (= :echo (ruling entry :mark started :seen "digest-a")))
      (is (= :go (ruling entry :mark started :seen "digest-b")))
      (is (= :go (ruling entry :mark (dissoc started :seen))) "an adopted mark does not know its log"))
    (doseq [mark [started failed starting (assoc started :outcome :asked :why "waits")]]
      (is (string? (:why (m/sift (assoc entry :heads (:heads mark)) {:mark mark :starter "s"})))))))

(deftest a_listed_session_is_offered_again_by_its_mark
  (is (m/restart? {:outcome :ended} "s"))
  (is (m/restart? failed "repaired"))
  (is (not-any? #(m/restart? % "s") [nil started failed starting])))

;; ------------------------------------------------------------ movement

(defn- logged [n type path & [value]]
  {:at (Instant/ofEpochMilli n) :type type :actor "bridge" :body {:fact/path path :fact/value (or value "x")}})

(deftest only_what_a_session_causes_itself_is_an_echo
  (let [digest (fn [& events] (m/seen (d/log-entries events) (:echo d/defaults)))
        minted (logged 1 :ticket/create nil)
        conflicting #(logged % :fact/assert [:pr :mergeable] "conflicting")]
    (is (= (digest minted) (digest minted (logged 2 :fact/assert [:session :state] "busy")
                                   (logged 3 :fact/retract [:session :state]))))
    (is (not= (digest minted (conflicting 2)) (digest minted (conflicting 2) (conflicting 9)))
        "a pull request that conflicts a second time wakes its resolver")
    (is (not= (digest minted) (digest minted (logged 2 :attestation/add nil))))
    (is (= (digest minted (conflicting 2)) (digest (conflicting 2) minted)) "a log is a set")))

;; ------------------------------------------------------------ the starter

(deftest the_fingerprint_follows_the_words_and_the_files_they_name
  (let [files (atom {"start.sh" (.getBytes "one")})
        print #(m/fingerprint % (fn [word _] (get @files word)))
        before (print ["sh" "start.sh" "{ticket}"])]
    (is (= before (print ["sh" "start.sh" "{ticket}"])))
    (is (not= before (print ["sh" "start.sh" "-v" "{ticket}"])))
    (is (not= before (print ["sh start.sh" "{ticket}"])))
    (swap! files assoc "start.sh" (.getBytes "two"))
    (is (not= before (print ["sh" "start.sh" "{ticket}"])))
    (reset! files {})
    (is (not= before (print ["sh" "start.sh" "{ticket}"])) "a file that cannot be read any more")))

;; ------------------------------------------------------------ adoption

(deftest marks_of_another_starter
  (let [record (fn [& {:as more}] (merge {"ticket" ticket-a "heads" [head-a] "outcome" "started"} (update-keys more name)))
        adopt #(m/adopted % d/ticket-id? at)
        refusal #(try (adopt %) nil (catch clojure.lang.ExceptionInfo e (ex-message e)))
        outcome (fn [o] (:outcome (get (adopt [(record :outcome o)]) ticket-a)))]
    (is (= [:started :asked :ended] (map outcome ["started" "asked" "parked"])))
    (is (every? m/mark? (vals (adopt [(record) (record :ticket ticket-b :outcome "asked")]))))
    (testing "an unmoved session stays, a moved one wakes whatever moved it"
      (let [mark (get (adopt [(record)]) ticket-a)]
        (is (= :hold (:do (m/sift {:ticket ticket-a :heads [head-a]} {:mark mark}))))
        (is (= :go (:do (m/sift {:ticket ticket-a :heads [head-b]} {:mark mark}))))))
    (testing "one bad entry refuses the list and is named"
      (doseq [bad [(record :ticket "1111") (record :heads []) (record :heads "x") (record :heads ["abc"]) (record :outcome "failed")
                   (record :why "x") "text" (record)]]
        (is (str/includes? (str (refusal [(record) bad])) "entry 2") (pr-str bad))))
    (is (= {} (adopt [])))
    (is (some? (refusal nil)))
    (is (some? (refusal {"ticket" ticket-a})))))
