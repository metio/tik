;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "starts a JVM under a pseudo-terminal per case, more than 10 s together"} tik.pick-tty-test
  "`tik review --pick` under a real pseudo-terminal: the marked items are
  signed and nothing else, a changed one stops the signing, and the
  terminal is as it was however the command ends.

  The driver is script(1), part of macOS and of bsdutils on Linux. The
  command runs in a JVM of its own, since its subject is the controlling
  terminal of the process. Without script the tests print SKIPPED, except
  in CI, where they fail."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.harness :as h]
            [tik.review-fixtures :as fx]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.io File InputStream)
           (java.util.concurrent TimeUnit)))

;; ---------------------------------------------------------------- driver

(def ^:private driver
  "The path of script(1), or nil."
  (some #(let [f (io/file % "script")] (when (.canExecute f) (str f)))
        (str/split (str (System/getenv "PATH")) (re-pattern File/pathSeparator))))

(defn- driven?
  "Whether the driver is there; says SKIPPED, or fails in CI, when not."
  []
  (or (some? driver)
      (if (System/getenv "CI")
        (is driver "script(1) has to be installed in CI")
        (println "SKIPPED tik.pick-tty-test: it needs script(1)"))))

(defn- quoted [s] (str "'" (str/replace (str s) "'" "'\\''") "'"))

(defn- clojure-argv
  "The argv of a JVM with this class path that runs clojure.main with `args`."
  [& args]
  (into [(str (io/file (System/getProperty "java.home") "bin" "java"))
         "-XX:TieredStopAtLevel=1" "-cp" (System/getProperty "java.class.path") "clojure.main"]
        args))

(defn- start!
  "Start `argv` on a pseudo-terminal of 40 by 100 with the variables `env`.
  The session is {:press :wait :pid :end}: (press text) types, (wait text)
  waits until the terminal shows `text` after what was waited for before,
  (pid) is the program's process id, and (end) closes the session and
  answers everything shown. After the program the terminal shows
  `exit=<code>` and its settings."
  [argv env]
  (let [pid-file (h/temp-file! "pick-tty" ".pid")
        ;; a run in the background hands its children an ignored SIGINT,
        ;; which a shell cannot undo and a JVM keeps
        inner (str "echo $$ > " (quoted pid-file)
                   "; exec perl -e '$SIG{$_} = \"DEFAULT\" for qw(INT HUP TERM); exec @ARGV' "
                   (str/join " " (map quoted argv)))
        ;; the trap keeps the outer shell for the report after Ctrl-C, and a
        ;; command it starts gets the default handling back
        outer (str "trap : INT; stty rows 40 columns 100; sh -c " (quoted inner)
                   "; echo exit=$?; stty -a; echo over")
        command (if (str/includes? (System/getProperty "os.name") "Mac")
                  [driver "-q" "/dev/null" "sh" "-c" outer]
                  [driver "-qec" (str "sh -c " (quoted outer)) "/dev/null"])
        builder (doto (ProcessBuilder. ^java.util.List command) (.redirectErrorStream true))
        _ (doto (.environment builder)
            (.putAll (merge (h/subprocess-env) {"TERM" "xterm" "NO_COLOR" "1"} env)))
        process (.start builder)
        shown (StringBuffer.)
        reader (future (with-open [^InputStream in (.getInputStream process)]
                         (let [buffer (byte-array 8192)]
                           (loop []
                             (let [n (.read in buffer)]
                               (when (pos? n)
                                 (.append shown (String. buffer 0 n "UTF-8"))
                                 (recur)))))))
        from (atom 0)]
    {:press (fn [^String text] (doto (.getOutputStream process) (.write (.getBytes text "UTF-8")) (.flush)))
     :wait (fn [text]
             (let [deadline (+ (System/nanoTime) (.toNanos TimeUnit/SECONDS 60))]
               (loop []
                 (let [at (.indexOf shown ^String text (int @from))]
                   (cond
                     (<= 0 at) (reset! from (+ at (count text)))
                     (< deadline (System/nanoTime))
                     (do (.destroyForcibly process)
                         (throw (ex-info (str "the terminal never showed " (pr-str text))
                                         {:shown (str shown)})))
                     :else (do (Thread/sleep 20) (recur)))))))
     :pid #(str/trim (slurp pid-file))
     :end (fn []
            (when-not (.waitFor process 30 TimeUnit/SECONDS) (.destroyForcibly process))
            (deref reader 5000 nil)
            (str shown))}))

(defn- restored?
  "Whether the settings printed last in `shown` are those of a terminal a
  person types into."
  [shown]
  (let [settings (set (str/split (subs shown (str/last-index-of shown "exit=")) #"[\s;]+"))]
    (every? settings ["icanon" "echo" "isig"])))

;; ----------------------------------------------------------------- store

(def ^:private change
  {:process/id :change :process/version 1 :lint {:runbooks :off}
   :process/roles {:maintainer {:members ["seb"]}}
   :process/facts {[:merge :commit] :string [:review :verdict] [:enum :approved :follow-up]}
   :process/stages [{:stage/id :merged :guards [[:fact [:merge :commit]]]}
                    {:stage/id :reviewed :after [:merged] :stage/sticky? true
                     :guards [[:fact [:review :verdict]] [:signed-by :maintainer [:review :verdict]]
                              [:signed-by :maintainer [:merge :commit]]]}]})

(defn- feature-ticket!
  "A feature ticket titled `title` with a plan, and `more` [actor k=v]; its id."
  [root title & more]
  (let [as (fn [who] (partial h/tik! {:root root :actor who}))
        id (h/new-ticket! (as "claude") "feature" "--title" title)]
    (doseq [[who kv] (concat [["claude" "intent=\"make it so\""] ["vera" "idea.review=\"sound\""]
                              ["ana" (str "plan.text=" (pr-str (str/join "\n" (map #(str "step " %) (range 60)))))]
                              ["ana" "plan.base=\"c0ffee\""]]
                             more)]
      ((as who) "set" id kv))
    id))

(defn- fixture!
  "A store with what a maintainer reviews in one go: {:root :key :plan :end
  :verdict :left}, the last four being ticket ids: a plan, a proposed end
  of a feature whose plan is approved, a merged change, and another plan."
  []
  (let [root (h/temp-dir! "tik-pick-tty")
        key (:file (h/composite-key! "seb"))]
    (.mkdirs (io/file root "tickets"))
    (.mkdirs (io/file root "processes"))
    (spit (io/file root "actors") (str (h/composite-actors-line "seb" "seb" ["tik-event" "tik-process"]) "\n"))
    (h/signs-no-definitions! root)
    (doseq [p [fx/feature change]]
      (spit (io/file root "processes" (str (name (:process/id p)) ".edn")) (pr-str p))
      (h/tik! {:root root :actor "seb" :env {"TIK_KEY" (str key)}} "process" "sign" (name (:process/id p))))
    (let [plan (feature-ticket! root "the plan")
          end (feature-ticket! root "the end")
          left (feature-ticket! root "left out")
          verdict (h/new-ticket! (partial h/tik! {:root root :actor "claude"}) "change" "--title" "the change")
          text (get-in (last (filter #(= [:plan :text] (get-in % [:event/body :fact/path]))
                                     (store/events (fstore/file-store (str root)) (parse-uuid end))))
                       [:event/body :fact/value])]
      (h/tik! {:root root :actor "seb" :env {"TIK_KEY" (str key)}} "set" end (str "plan.text=" (pr-str text)))
      (h/tik! {:root root :actor "ana"} "set" end "abandoned.reason=\"superseded\"")
      (h/tik! {:root root :actor "claude"} "set" verdict "merge.commit=\"46db877\"")
      {:root root :key key :plan plan :end end :verdict verdict :left left})))

(defn- pick!
  "Start `tik review --pick` as seb over the store of `fixture`, `env`
  added to its variables."
  [{:keys [root key]} & [env]]
  (start! (clojure-argv "-m" "tik.main.cli" "review" "--pick" "review.verdict=approved")
          (merge {"TIK_ROOT" (str root) "TIK_ACTOR" "seb" "TIK_KEY" (str key)} env)))

(defn- written-by-seb
  "How many events of each ticket of `fixture` seb wrote, by its key."
  [{:keys [root] :as fixture}]
  (into {} (for [k [:plan :end :verdict :left]]
             [k (count (filter #(= "seb" (:event/actor %))
                               (store/events (fstore/file-store (str root)) (parse-uuid (fixture k)))))])))

(defn- mark!
  "Mark the `wanted` tickets of `fixture` in the session, whose list shows
  the items in the order of their ids."
  [{:keys [press]} fixture & wanted]
  (let [order (sort (map fixture [:plan :end :verdict :left]))
        wanted (set (map fixture wanted))]
    (doseq [id order]
      (when (wanted id) (press " "))
      (press "j"))))

;; ----------------------------------------------------------------- cases

(deftest the_marked_items_of_a_mixed_batch_are_signed_and_no_other
  (when (driven?)
    (let [fixture (fixture!)
          before (written-by-seb fixture)
          {:keys [press wait end] :as session} (pick! fixture)]
      (wait "4 waiting, 0 marked")
      (mark! session fixture :plan :end :verdict)
      (wait "3 marked")
      (press "s")
      (wait "sign these 3 item(s)?")
      (press "ffffffff")
      (wait "y sign")
      (Thread/sleep 300)
      (press "y")
      (wait "exit=0")
      (let [shown (end)
            status #(:out (h/run-tik! {:root (:root fixture)} "status" (fixture %)))]
        (is (restored? shown))
        (doseq [[k stage] {:plan "approved" :end "abandoned" :verdict "reviewed"}]
          (is (re-find (re-pattern (str "approved \\w+ " (subs (fixture k) 0 8) " → " stage)) shown))
          (is (re-find (re-pattern (str "stage: .*" stage)) (status k))))
        (is (= (merge-with + before {:plan 1 :end 1 :verdict 2}) (written-by-seb fixture)))))))

(deftest a_yes_typed_ahead_of_what_it_answers_signs_nothing
  (when (driven?)
    (let [fixture (fixture!)
          before (written-by-seb fixture)
          {:keys [press wait end] :as session} (pick! fixture)]
      (wait "4 waiting, 0 marked")
      (mark! session fixture :plan :verdict)
      (wait "2 marked")
      ;; typed before the confirmation opens
      (press "sffffffffy")
      (wait "sign these 2 item(s)?")
      (Thread/sleep 500)
      ;; typed before its end was shown
      (press "ffffffffy")
      (wait "y sign")
      (Thread/sleep 500)
      ;; Ctrl-Y suspends a reader on macOS
      (press "\u0019")
      (press "q")
      (wait "exit=0")
      (is (restored? (end)))
      (is (= before (written-by-seb fixture))))))

(deftest a_change_while_the_confirmation_is_open_stops_every_signature
  (when (driven?)
    (let [fixture (fixture!)
          before (written-by-seb fixture)
          {:keys [press wait end] :as session} (pick! fixture)]
      (wait "4 waiting, 0 marked")
      (mark! session fixture :plan :verdict)
      (wait "2 marked")
      (press "s")
      (wait "sign these 2 item(s)?")
      (h/tik! {:root (:root fixture) :actor "ana"} "set" (:plan fixture) "note=later")
      (press "ffffffff")
      (wait "y sign")
      (Thread/sleep 300)
      (press "y")
      (wait "exit=1")
      (let [shown (end)]
        (is (str/includes? shown "signed nothing: "))
        (is (str/includes? shown (str (subs (:plan fixture) 0 8) " is not what the list showed")))
        (is (restored? shown)))
      (is (= before (written-by-seb fixture))))))

(deftest every_end_leaves_the_terminal_as_it_was_and_signs_nothing
  (when (driven?)
    (let [fixture (fixture!)
          before (written-by-seb fixture)
          kill (fn [signal] (fn [{:keys [pid]}] (.waitFor (.start (ProcessBuilder. ^java.util.List (vector "kill" signal (pid)))))))]
      (doseq [[what finish code] [["q" #((:press %) "q") 0]
                                  ["Ctrl-C" #((:press %) "\u0003") 130]
                                  ["SIGTERM" (kill "-TERM") 143]
                                  ["SIGHUP" (kill "-HUP") 129]]
              :let [{:keys [press wait end] :as session} (pick! fixture)]]
        (testing what
          (wait "4 waiting, 0 marked")
          (press " ")
          (wait "1 marked")
          (finish session)
          (wait (str "exit=" code))
          (wait "over")
          (let [shown (end)]
            (is (restored? shown))
            (is (str/includes? shown "\u001b[?1049l")))))
      (is (= before (written-by-seb fixture)))))
  (testing "an exception"
    (when driver
      (let [{:keys [wait end]} (start! (clojure-argv "-e" (str "(require 'tik.tty)"
                                                               "(tik.tty/call-with-screen (fn [_] (throw (ex-info \"boom\" {}))))"))
                                       {})]
        (wait "exit=1")
        (wait "over")
        (is (restored? (end)))))))

(deftest without_a_terminal_that_moves_a_cursor_the_list_is_numbered
  (when (driven?)
    (let [fixture (fixture!)
          before (written-by-seb fixture)
          {:keys [press wait end]} (pick! fixture {"TERM" "dumb"})]
      (wait "3 shows item 3, sign 1 3-5 signs those, q quits")
      (press "sign 1\n")
      (wait "[y/N]")
      (press "n\nq\n")
      (wait "signed nothing")
      (wait "exit=0")
      (is (not (str/includes? (end) "\u001b[?1049h")))
      (is (= before (written-by-seb fixture)))))
  (testing "without a controlling terminal it reads standard input"
    (let [fixture (fixture!)
          order (sort (map fixture [:plan :end :verdict :left]))
          n (inc (.indexOf ^java.util.List order (:verdict fixture)))
          ;; setsid(2) has no command on macOS, so perl leaves the session
          argv (into ["perl" "-e" "use POSIX; fork and do { wait; exit($? >> 8) }; POSIX::setsid(); exec @ARGV"]
                     (clojure-argv "-m" "tik.main.cli" "review" "--pick" "review.verdict=approved"))
          r (apply sh/sh
                   (concat argv [:in (str "sign " n "\ny\n")
                                 :env (merge (h/subprocess-env)
                                             {"TIK_ROOT" (str (:root fixture)) "TIK_ACTOR" "seb"
                                              "TIK_KEY" (str (:key fixture)) "TERM" "xterm"})]))]
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:out r) (str "approved change " (subs (:verdict fixture) 0 8) " → reviewed"))))))
