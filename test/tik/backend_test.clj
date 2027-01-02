;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.backend-test
  "The delegated-agent server: the pipeline supervisor composes the
  porcelain verbs on a cadence, as a delegate, holding the coordination-
  free line — it acts by producing ordinary signed events, idempotently."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.backend :as backend]
            [tik.backend-stores :as stores]
            [tik.cli :as cli]
            [tik.cli-core]
            [tik.harness :as h]
            [tik.notifier]
            [tik.store.protocol :as store])
  (:import (java.time Instant LocalDate)))

(deftest period_label_matches_the_forms_recur_parses
  (let [d (LocalDate/of 2026 7 14)]                        ; a Tuesday in ISO week 29
    (is (= "2026" (backend/period-label d :year)))
    (is (= "2026-Q3" (backend/period-label d :quarter)))
    (is (= "2026-07" (backend/period-label d :month)))
    (is (= "2026-07-14" (backend/period-label d :day)))
    (is (= "2026-W29" (backend/period-label d :iso-week)))))

(deftest tick_argv_attributes_to_the_delegate_and_injects_the_period
  (let [d (Instant/parse "2026-07-14T10:37:12Z")]
    (is (= ["recur" "track" "--actor" "tik-backend" "--period" "2026-W29"]
           (backend/tick-argv d {:id :release :run ["recur" "track"]
                                 :as "tik-backend" :period :iso-week})))
    (is (= ["probe"] (backend/tick-argv d {:id :dash :run ["probe"]}))
        "no :as, :period or :every → the bare verb")
    (is (= ["recur" "track" "--period" "2026-07-14"]
           (backend/tick-argv (Instant/parse "2026-07-14T23:59:59Z")
                              {:id :daily :every "PT1H" :run ["recur" "track"] :period :day}))
        "the label is the UTC day of the fire")))

(deftest tick_argv_gives_a_scheduled_probe_the_start_of_its_slot
  (let [fire (fn [p] (backend/tick-argv (Instant/parse "2026-07-14T10:37:12Z")
                                        (merge {:id :dash :every "PT1H" :run ["probe"]} p)))]
    (is (= ["probe" "--actor" "tik-backend" "--at" "2026-07-14T10:00:00Z"]
           (fire {:as "tik-backend"})))
    (is (= ["probe" "--where" "process=track" "--at" "2026-07-14T10:30:00Z"]
           (fire {:run ["probe" "--where" "process=track"] :every "PT10M"})))
    (is (= ["probe" "--period" "2026-07-14"] (fire {:period :day})))
    (doseq [run [["probe" "--at" "2026-07-01T00:00:00Z"]
                 ["probe" "--at=2026-07-01T00:00:00Z"]
                 ["probe" "--period" "2026-07"]
                 ["effects"]]]
      (is (= run (fire {:run run}))))
    (is (= ["probe"] (fire {:every "PT0S"})) "an interval of nothing has no slots")))

(defn- in-process
  "A backend/*run-verb* that runs each verb in this JVM, where the
  test's store root is pinned, instead of as a child process."
  [argv out err]
  (cli/run-argv-to argv out err))

(defn- run-backend [root]
  (h/with-cli-root root
    (fn [] (binding [backend/*run-verb* in-process]
             (cli/run-argv ["backend" "--config" (str (io/file root "pipelines.edn"))])))))

(deftest scheduler_fires_recur_as_a_delegate_and_dedups
  (let [{:keys [root store]} (h/temp-store!)]
    (System/setProperty "user.name" "tester")
    (spit (io/file root "pipelines.edn")
          (pr-str {:pipelines [{:id :weekly :every "PT0.05S"
                                :run ["recur" "track"] :period :iso-week
                                :as "tik-backend"}]}))
    (binding [backend/*backend-ticks* 2]                   ; two fires, same period
      (run-backend root))
    (testing "the backend minted the period ticket via the recur verb"
      (is (= 1 (count (store/ticket-ids store)))
          "two ticks of the same period → exactly one ticket (idempotent, leaderless)"))
    (testing "and attributed it to the delegate actor"
      (let [id (first (store/ticket-ids store))
            evs (store/events store id)
            create (first (filter #(= :ticket/create (:event/type %)) evs))]
        (is (= "tik-backend" (:event/actor create)))))))

(deftest one_failing_pipeline_never_aborts_the_others
  (let [{:keys [root store]} (h/temp-store!)]
    (System/setProperty "user.name" "tester")
    (spit (io/file root "pipelines.edn")
          (pr-str {:pipelines [{:id :broken :every "PT0.05S" :run ["recur" "no-such-process"] :as "tik-backend"}
                               {:id :good :every "PT0.05S" :run ["recur" "track"] :period :iso-week :as "tik-backend"}]}))
    (binding [backend/*backend-ticks* 2]                   ; each pipeline fires once
      (is (zero? (:exit (run-backend root))) "the backend itself does not crash"))
    (is (= 1 (count (store/ticket-ids store)))
        "the good pipeline minted despite the broken one failing every tick")))

(deftest a_single_store_backend_has_no_on_change_pipeline
  (let [{:keys [root]} (h/temp-store!)]
    (spit (io/file root "pipelines.edn")
          (pr-str {:pipelines [{:id :x :on-change true :run ["probe" "--where" "process=track"]}]}))
    (let [r (run-backend root)]
      (is (= 1 (:exit r)))
      (is (re-find #":on-change, which only a multi-store backend" (str (:out r) (:err r)))))))

(deftest malformed_pipeline_fails_closed
  (let [{:keys [root]} (h/temp-store!)]
    (testing "a pipeline with neither :every nor :watch is refused"
      (spit (io/file root "pipelines.edn")
            (pr-str {:pipelines [{:id :x :run ["probe"]}]}))
      (let [r (run-backend root)]
        (is (= 1 (:exit r)))
        (is (str/includes? (str (:out r) (:err r)) ":every"))))
    (testing "a bad :every duration is refused"
      (spit (io/file root "pipelines.edn")
            (pr-str {:pipelines [{:id :x :every "5 minutes" :run ["probe"]}]}))
      (let [r (run-backend root)]
        (is (= 1 (:exit r)))
        (is (str/includes? (str (:out r) (:err r)) "ISO-8601 duration"))))
    (testing "a scheduled rollout without a :period is refused"
      (spit (io/file root "pipelines.edn")
            (pr-str {:pipelines [{:id :x :every "PT1H" :run ["rollout" "track"]}]}))
      (let [r (run-backend root)]
        (is (= 1 (:exit r)))
        (is (str/includes? (str (:out r) (:err r)) "needs a :period"))))
    (testing "a probe pipeline whose --where does not parse is refused before it runs"
      (spit (io/file root "pipelines.edn")
            (pr-str {:pipelines [{:id :x :every "PT1H" :run ["probe" "--where" "bogus=1"]}]}))
      (let [r (run-backend root)]
        (is (= 1 (:exit r)))
        (is (str/includes? (str (:out r) (:err r)) "unknown selector term: bogus=1"))))
    (testing "no config file at all is a clean error"
      (.delete (io/file root "pipelines.edn"))
      (is (= 1 (:exit (run-backend root)))))))

(deftest a-watcher-that-exits-says-why
  (let [out (java.io.StringWriter.)
        err (java.io.StringWriter.)
        code (binding [backend/*run-verb* in-process]
               (backend/watch-once! {:id :inbox :watch true
                                     :run ["bridge" "imap" "--watch" "--config" "/nonexistent/imap.edn"]}
                                    out err))]
    (is (= 1 code))
    (is (re-find #"no imap config at /nonexistent/imap.edn" (str err))
        "the verb's own message reaches the backend's stream")
    (is (re-find #"\[inbox\].*exited with code 1" (str err))
        "and the backend names the pipeline and its exit")))

(deftest a-probe-pipeline-names-its-selector-or-none
  (let [problems #(stores/pipeline-problems {:id :x :every "PT1H" :run %})]
    (is (= [] (problems ["probe" "--where" "process=tls-chain"])))
    (is (= [] (problems ["probe" "--where=fact:tls.subject"])))
    (is (= [] (problems ["probe"])) "a pipeline without --where sweeps the store")
    (is (= [] (problems ["ls" "--where" "bogus=1"]))
        "only a probe pipeline's selector is checked")
    (is (= ["runs probe --where bogus=1: unknown selector term: bogus=1"]
           (problems ["probe" "--where" "bogus=1"])))
    (is (= ["runs probe --where with a blank selector, which would probe every open ticket"]
           (problems ["probe" "--where" ""])))
    (is (= ["runs probe --where with a blank selector, which would probe every open ticket"]
           (problems ["probe" "--where"]))
        "a --where without a value is refused as well")))

(defn- eventually
  "Poll `f` every 50 ms for up to ten seconds; its first truthy value, else nil."
  [f]
  (loop [n 200]
    (or (f) (when (pos? n) (Thread/sleep 50) (recur (dec n))))))

(defn- short-dir!
  "A private directory with a path short enough for a socket."
  ^java.io.File []
  (.toFile (java.nio.file.Files/createTempDirectory (.toPath (io/file "/tmp")) "tb"
                                                    (make-array java.nio.file.attribute.FileAttribute 0))))

(defn- socket-exists? [path]
  (java.nio.file.Files/exists (.toPath (io/file path)) (make-array java.nio.file.LinkOption 0)))

(defn- stop-thread!
  "Interrupt `t`, wait up to five seconds, and say whether it ended."
  [^Thread t]
  (.interrupt t)
  (.join t 5000)
  (not (.isAlive t)))

(deftest the_backend_notifier_restarts_after_a_failed_round_without_exiting
  (let [{:keys [root]} (h/temp-store!)
        dir (short-dir!)
        state (str (h/temp-dir!))
        path (str (io/file dir "n.sock"))
        exits (atom [])
        first? (atom true)
        real-tick! tik.notifier/tick!
        out (java.io.StringWriter.)
        err (java.io.StringWriter.)]
    (with-redefs [tik.cli-core/*exit-fn* (fn [code] (swap! exits conj code) (throw (ex-info "exit" {})))
                  tik.notifier/tick! (fn [& args]
                                       (if (compare-and-set! first? true false)
                                         (throw (ex-info "boom" {}))
                                         (apply real-tick! args)))]
      (let [t (binding [*out* out *err* err]
                (#'backend/start-notifier! {:socket path :state-dir state :poll "PT0.05S"}
                                           {"s" {:ctx {:root (str root)}}}))]
        (try
          (is (eventually #(and (= 2 (count (re-seq #"tik notifies on" (str out))))
                                (str/includes? (str err) "[notify] stopped: boom")))
              (str out err))
          (is (empty? @exits) "the process was never asked to exit")
          (is (socket-exists? path) "the restarted run holds the socket")
          (finally
            (is (stop-thread! t) "an interrupt ends the supervised thread")
            (is (eventually #(not (socket-exists? path))) "and frees the socket")
            (h/delete-tree! dir)))))))

(deftest a_socket_directory_the_notifier_refuses_ends_only_the_notifier
  (let [{:keys [root]} (h/temp-store!)
        dir (short-dir!)
        state (str (h/temp-dir!))
        path (str (io/file dir "n.sock"))
        exits (atom [])
        out (java.io.StringWriter.)
        err (java.io.StringWriter.)
        opened {"s" {:ctx {:root (str root)}}}]
    (try
      (java.nio.file.Files/setPosixFilePermissions
       (.toPath dir) (java.nio.file.attribute.PosixFilePermissions/fromString "rwxr-xr-x"))
      (with-redefs [tik.cli-core/*exit-fn* (fn [code] (swap! exits conj code) (throw (ex-info "exit" {})))]
        (let [t (binding [*out* out *err* err]
                  (#'backend/start-notifier! {:socket path :state-dir state} opened))]
          (try
            (is (eventually #(and (str/includes? (str err) "refusing socket directory")
                                  (str/includes? (str err) "[notify] stopped: tik exit 1")))
                (str err))
            (is (empty? @exits) "the process was never asked to exit")
            (finally (is (stop-thread! t))))))
      (testing "a sink the notifier would refuse stops the backend at startup"
        (let [threads (count (filter #(= "tik-backend-notify" (.getName ^Thread %))
                                     (keys (Thread/getAllStackTraces))))
              code (binding [tik.cli-core/*exit-fn* (fn [code] (throw (ex-info "exit" {:code code})))
                             *err* (java.io.StringWriter.)]
                     (try (#'backend/start-notifier! {:socket path :state-dir state
                                                      :sinks [{:store "s" :command "notify-send"}]}
                                                     opened)
                          nil
                          (catch clojure.lang.ExceptionInfo e (:code (ex-data e)))))]
          (is (= 1 code))
          (is (= threads (count (filter #(= "tik-backend-notify" (.getName ^Thread %))
                                        (keys (Thread/getAllStackTraces)))))
              "no notifier thread was started")))
      (finally (h/delete-tree! dir)))))
