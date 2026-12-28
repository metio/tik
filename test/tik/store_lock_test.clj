;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.store-lock-test
  "The store's lock a committing bridge takes (tik.bridge-commit). The
  in-process file lock is what a host without the `flock` program, such
  as macOS, relies on, so its tests run committers as separate JVMs: the
  lock belongs to the operating system's process, and threads of one
  process cannot show that it excludes another."
  (:require [briko.process :as proc]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.bridge-commit :as bc]
            [tik.harness :as h])
  (:import (java.io File)
           (java.lang ProcessHandle)))

(defn- jvm-argv
  "The argv evaluating `form` in a fresh JVM on this test run's classpath."
  [form]
  [(str (io/file (System/getProperty "java.home") "bin" "java"))
   (str "-Djava.io.tmpdir=" (h/temp-root!))
   "-cp" (System/getProperty "java.class.path")
   "clojure.main" "-e" (pr-str form)])

(defn- committer-form
  "A committer that waits until every committer in `dir` is ready, then
  three times takes the lock `lock-form` makes over `lf` and, inside it,
  logs its start, waits a while and logs its end in `dir`/log. Without a
  lock the waits overlap."
  [lock-form ^File lf ^File dir id]
  `(do (require 'tik.bridge-commit)
       (let [dir# (io/file ~(str dir))
             log# (io/file dir# "log")
             ~'lf (io/file ~(str lf))
             lock# ~lock-form]
         (spit (io/file dir# (str "ready-" ~id)) "")
         (while (< (count (filter #(str/starts-with? (.getName ^File %) "ready-")
                                  (.listFiles dir#)))
                   2)
           (Thread/sleep 20))
         (dotimes [_# 3]
           (lock# (fn []
                    (spit log# (str "start " ~id "\n") :append true)
                    (Thread/sleep 400)
                    (spit log# (str "end " ~id "\n") :append true)))))))

(defn- run-committers
  "The log lines two concurrent committer JVMs wrote with the lock
  `lock-form` (a form over the local `lf`)."
  [lock-form]
  (let [dir (h/temp-dir! "tik-lock-race")
        lf (io/file dir "tik-bridge.lock")
        procs (mapv #(future (apply sh/sh (concat (jvm-argv (committer-form lock-form lf dir %))
                                                  [:dir (System/getProperty "user.dir")])))
                    ["a" "b"])
        results (mapv deref procs)]
    (doseq [r results]
      (is (zero? (long (:exit r))) (:err r)))
    (str/split-lines (slurp (io/file dir "log")))))

(defn- interleaved?
  "Whether a start in `lines` is followed by anything but its own end."
  [lines]
  (boolean (some (fn [[a b]]
                   (let [[k id] (str/split a #" ")]
                     (and (= "start" k) (not= b (str "end " id)))))
                 (partition 2 1 lines))))

(deftest the_file_lock_serialises_two_committing_processes
  (let [lines (run-committers `(bc/file-lock ~'lf 60))]
    (is (= 12 (count lines)))
    (is (not (interleaved? lines)) (str/join " | " lines))))

(deftest without_a_lock_two_committing_processes_overlap
  ;; the control: the same committers with a lock that does nothing
  ;; overlap, so the test above could have failed
  (let [lines (run-committers `(fn [thunk#] (thunk#)))]
    (is (= 12 (count lines)))
    (is (interleaved? lines) (str/join " | " lines))))

(deftest the_file_lock_serialises_threads_of_one_process
  (let [dir (h/temp-dir! "tik-lock-threads")
        lf (io/file dir "tik-bridge.lock")
        lock (bc/file-lock lf 60)
        inside (atom 0)
        most (atom 0)
        runs (doall (for [_ (range 4)]
                      (future
                        (dotimes [_ 3]
                          (lock (fn []
                                  (swap! most max (swap! inside inc))
                                  (Thread/sleep 30)
                                  (swap! inside dec)))))))]
    (run! deref runs)
    (is (= 1 @most) "never two threads inside the lock at once")))

(deftest a_held_file_lock_defers_and_a_dead_holder_leaves_it_free
  (let [dir (h/temp-dir! "tik-lock-dead")
        lf (io/file dir "tik-bridge.lock")
        holder (proc/start (jvm-argv `(do (require 'tik.bridge-commit)
                                          ((bc/file-lock (io/file ~(str lf)) 60)
                                           (fn [] (println "held") (Thread/sleep 600000))))))]
    (try
      (proc/wait-ready holder {:pattern #"held" :timeout-ms 120000 :settle-ms 0})
      (testing "a lock another process holds is not free within the timeout"
        (let [r (try ((bc/file-lock lf 1) (constantly :ran))
                     (catch clojure.lang.ExceptionInfo e (ex-data e)))]
          (is (str/includes? (str (::bc/unavailable r)) "not free within 1 s"))))
      (testing "a holder killed without cleaning up leaves its lock file behind, holding nothing"
        (.destroyForcibly ^ProcessHandle (.get (ProcessHandle/of (long (:pid holder)))))
        (is (.exists lf))
        (is (= :ran ((bc/file-lock lf 30) (constantly :ran)))))
      (finally (proc/close holder)))))

(deftest a_lock_file_left_by_an_earlier_run_does_not_block
  (let [dir (h/temp-dir! "tik-lock-stale")
        lf (io/file dir "tik-bridge.lock")]
    (spit lf "written by a process that is gone\n")
    (is (= :ran ((bc/file-lock lf 1) (constantly :ran))))
    (is (= "written by a process that is gone\n" (slurp lf)) "the lock never touches the contents")
    (is (= :ran ((bc/file-lock lf 1) (constantly :ran))) "and is free again afterwards")))

(deftest a_lock_file_in_a_missing_directory_is_unavailable
  (let [lf (io/file (h/temp-dir! "tik-lock-missing") "no-such-dir" "tik-bridge.lock")
        r (try ((bc/file-lock lf 1) (constantly :ran))
               (catch clojure.lang.ExceptionInfo e (ex-data e)))]
    (is (str/includes? (str (::bc/unavailable r)) "cannot be taken"))))

(deftest flock_program_looks_only_for_an_executable_on_the_path
  (let [with (h/temp-dir! "tik-path-with")
        without (h/temp-dir! "tik-path-without")
        plain (h/temp-dir! "tik-path-plain")
        f (io/file with "flock")]
    (spit f "#!/bin/sh\n")
    (.setExecutable f true)
    (spit (io/file plain "flock") "not executable")
    (is (= (str f) (bc/flock-program (str/join File/pathSeparator [without plain with]))))
    (is (nil? (bc/flock-program (str/join File/pathSeparator [without plain]))))
    (is (nil? (bc/flock-program "")))
    (is (nil? (bc/flock-program nil)))))

(deftest on_linux_only_flock_excludes_a_shell_holding_flock
  ;; Why the store lock prefers flock(1) where it exists: on Linux a JVM
  ;; file lock is an fcntl lock, which flock(2) does not see, so the
  ;; in-process lock runs while a shell script holds the same file.
  (when (and (= "Linux" (System/getProperty "os.name"))
             (zero? (long (:exit (proc/run ["sh" "-c" "command -v flock"] {:timeout-ms 5000})))))
    (let [dir (h/temp-dir! "tik-lock-linux")
          lf (io/file dir "claude-loops.lock")
          holder (proc/start ["flock" (str lf) "sh" "-c" "echo held && exec sleep 30"])]
      (try
        (proc/wait-ready holder {:pattern #"held" :timeout-ms 10000 :settle-ms 0})
        (is (= :ran ((bc/store-lock lf 1 nil nil) (constantly :ran)))
            "the in-process lock does not see the shell's flock(2)")
        (let [r (try ((bc/store-lock lf 1 nil "/usr/bin/flock") (constantly :ran))
                     (catch clojure.lang.ExceptionInfo e (ex-data e)))]
          (is (str/includes? (str (::bc/unavailable r)) "not free within 1 s")
              "flock(1) waits for it"))
        (finally (proc/close holder))))))

(defn- stand-in-flock!
  "An executable in `dir` taking flock-lock's argv, `--exclusive
  --timeout T FILE cmd…`, that excludes for real where util-linux flock
  is missing: it takes the directory FILE.d, waiting up to T seconds,
  writes its pid to FILE.pid, runs cmd as a child and removes FILE.d
  when it exits."
  ^File [^File dir]
  (let [f (io/file dir "flock")]
    (spit f (str "#!/bin/sh\n"
                 "t=$3; lf=$4; shift 4\n"
                 "n=0\n"
                 "until mkdir \"$lf.d\" 2>/dev/null; do\n"
                 "  n=$((n+1)); [ \"$n\" -gt $((t*10)) ] && exit 1\n"
                 "  sleep 0.1\n"
                 "done\n"
                 "trap 'rmdir \"$lf.d\"' EXIT\n"
                 "echo $$ > \"$lf.pid\"\n"
                 "\"$@\"\n"))
    (.setExecutable f true)
    f))

(defn- kill-tree!
  "Kill the process `pid` and its descendants, if alive."
  [pid]
  (when-let [^ProcessHandle ph (.orElse (ProcessHandle/of (long pid)) nil)]
    (run! #(.destroyForcibly ^ProcessHandle %) (iterator-seq (.iterator (.descendants ph))))
    (.destroyForcibly ph)))

(deftest a_flock_holder_ends_with_a_killed_tik
  (let [dir (h/temp-dir! "tik-lock-orphan")
        lf (io/file dir "tik-bridge.lock")
        flock (str (stand-in-flock! dir))
        holder (proc/start (jvm-argv `(do (require 'tik.bridge-commit)
                                          ((bc/flock-lock (io/file ~(str lf)) 5 nil ~flock)
                                           (fn [] (println "held") (Thread/sleep 600000))))))]
    (try
      (proc/wait-ready holder {:pattern #"held" :timeout-ms 120000 :settle-ms 0})
      (testing "the stand-in excludes while the holder lives"
        (let [r (try ((bc/flock-lock lf 1 nil flock) (constantly :ran))
                     (catch clojure.lang.ExceptionInfo e (ex-data e)))]
          (is (str/includes? (str (::bc/unavailable r)) "not free within 1 s"))))
      (testing "a SIGKILL of the holding process frees the lock within seconds"
        (.destroyForcibly ^ProcessHandle (.get (ProcessHandle/of (long (:pid holder)))))
        (is (= :ran (try ((bc/flock-lock lf 10 nil flock) (constantly :ran))
                         (catch clojure.lang.ExceptionInfo e (ex-data e))))))
      (finally
        (proc/close holder)
        (let [pf (io/file (str lf ".pid"))]
          (when (.exists pf)
            (some-> (slurp pf) str/trim not-empty parse-long kill-tree!)))))))
