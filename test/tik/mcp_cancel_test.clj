;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.mcp-cancel-test
  "Cancellation of tik's MCP server over stdio: a cancelled request is
  answered nothing, a call waiting for the CLI lock stops when it is
  cancelled, a run that has begun completes whole, and closing stdin
  loses no answer. The CLI is a fake behind a lock of the test's own
  (`tik.mcp/run-locked`), except where the store itself is checked."
  (:require [briko.mcp.inflight :as inflight]
            [briko.mcp.stdio.fake :as stdio-fake]
            [briko.skill-manifest :as sm]
            [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.harness :as h]
            [tik.mcp :as mcp]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.util.concurrent.locks ReentrantLock)))

(defn- msg
  "The JSON text of the message map `m`."
  [m]
  (json/generate-string m))

(defn- call
  "A tools/call request `id` of the tool `tool` with `args`, as a map."
  [id tool args]
  {"jsonrpc" "2.0" "id" id "method" "tools/call" "params" {"name" tool "arguments" args}})

(def ^:private initialize
  {"jsonrpc" "2.0" "id" 1 "method" "initialize" "params" {"protocolVersion" "2025-11-25"}})

(defn- cancel
  "The notifications/cancelled naming request `id`."
  [id]
  {"jsonrpc" "2.0" "method" "notifications/cancelled" "params" {"requestId" id "reason" "test"}})

(defn- ids
  "The ids of the responses among the written `lines`."
  [lines]
  (set (keep #(get (json/parse-string %) "id") lines)))

(defn- await-until
  "Polls `pred` every 5 ms for up to `ms` milliseconds; returns whether
  it held."
  [pred ms]
  (let [until (+ (System/currentTimeMillis) (long ms))]
    (loop []
      (cond
        (pred) true
        (< until (System/currentTimeMillis)) false
        :else (do (Thread/sleep 5) (recur))))))

(defn- locked-runner
  "A runner over `lock` whose CLI is `cli` (argv -> {:exit :out :err}),
  checking for cancellation as the real one does."
  [lock cli]
  (fn [argv cancelled?] (mcp/run-locked lock cli argv cancelled?)))

(defn- counting-cli
  "A fake CLI answering an empty board and counting its runs in `calls`."
  [calls]
  (fn [_] (swap! calls inc) {:exit 0 :out "[]" :err ""}))

(defn- start-server
  "Serves `opts` over a fresh pipe port with a fresh in-flight registry
  `reg` on a future. Returns {:port :reg :done}."
  [opts]
  (let [port (stdio-fake/pipe)
        reg (inflight/registry)
        done (future (mcp/serve-stdio (merge (mcp/options nil)
                                             {:sign (constantly (sm/unsigned "test")) :run h/in-process-cli :inflight reg :port port}
                                             opts)))]
    {:port port :reg reg :done done}))

(defn- send-and-await!
  "Feeds request `m` to `port` and waits until its answer is written."
  [port m]
  (stdio-fake/feed! port (msg m))
  (stdio-fake/await-written port #(contains? (ids %) (get m "id")) 5000))

(defn- finish!
  "Ends the input of the server `srv` and waits for serve to return."
  [{:keys [port done]}]
  (stdio-fake/end! port)
  (is (not= ::timeout (deref done 10000 ::timeout)) "serve returned"))

;; ------------------------------------------------------------ run-locked

(deftest run-locked-stops-waiting-once-cancelled
  (let [lock (ReentrantLock. true)
        calls (atom 0)
        cancelled (atom false)
        release (promise)
        holder (future (.lock lock) (deref release) (.unlock lock))]
    (try
      (is (await-until #(.isLocked lock) 10000))
      (let [run (future (mcp/run-locked lock (counting-cli calls) ["ls"] #(deref cancelled)))]
        (is (await-until #(.hasQueuedThreads lock) 10000)
            "the positive control: it waits while the lock is held")
        (is (not (realized? run)))
        (reset! cancelled true)
        (is (= :cancelled (deref run 10000 ::timeout)) "it stops before the lock is free")
        (is (.isLocked lock) "while the other run still holds the lock"))
      (finally (deliver release true)))
    @holder
    (is (zero? @calls) "and runs nothing")))

(deftest run-locked-checks-again-once-it-holds-the-lock
  (let [lock (ReentrantLock. true)
        calls (atom 0)
        checks (atom 0)]
    (is (= :cancelled (mcp/run-locked lock (counting-cli calls) ["ls"] #(< 1 (swap! checks inc))))
        "a cancellation arriving while the lock is taken stops the run")
    (is (= 2 @checks))
    (is (zero? @calls))
    (is (not (.isLocked lock)) "the lock is released")
    (is (= {:exit 0 :out "[]" :err ""} (mcp/run-locked lock (counting-cli calls) ["ls"] (constantly false)))
        "the positive control: an uncancelled run runs")
    (is (= 1 @calls))))

(deftest run-locked-never-interrupts-a-run-that-began
  (let [lock (ReentrantLock. true)
        cancelled (atom false)
        cli (fn [_] (reset! cancelled true) (Thread/sleep 50) {:exit 0 :out "done" :err ""})]
    (is (= {:exit 0 :out "done" :err ""} (mcp/run-locked lock cli ["ls"] #(deref cancelled)))
        "a cancellation during the run lets it finish")))

;; ------------------------------------------------------------ over stdio

(deftest a-cancelled-request-sends-no-result
  (let [lock (ReentrantLock. true)
        calls (atom 0)
        srv (start-server {:run (locked-runner lock (counting-cli calls))})
        port (:port srv)]
    (send-and-await! port initialize)
    (.lock lock)
    (try
      (stdio-fake/feed! port (msg (call 2 "tik_board" {})))
      (is (await-until #(seq (inflight/running (:reg srv))) 2000) "request 2 is running")
      (stdio-fake/feed! port (msg (cancel 2)))
      (is (await-until #(empty? (inflight/running (:reg srv))) 2000) "request 2 ended")
      (finally (.unlock lock)))
    (send-and-await! port (call 3 "tik_board" {}))
    (finish! srv)
    (let [written (stdio-fake/written port)]
      (is (= #{1 3} (ids written)) "request 2 is answered nothing; request 3, the positive control, is")
      (is (= 1 @calls) "only request 3 ran the CLI"))))

(deftest a-cancelled-call-stops-while-it-waits-for-the-cli
  (let [lock (ReentrantLock. true)
        calls (atom 0)
        srv (start-server {:run (locked-runner lock (counting-cli calls))})
        port (:port srv)
        reg (:reg srv)]
    (send-and-await! port initialize)
    (.lock lock)
    (try
      (stdio-fake/feed! port (msg (call 2 "tik_board" {})))
      (stdio-fake/feed! port (msg (call 3 "tik_board" {})))
      (is (await-until #(= 2 (count (inflight/running reg))) 2000) "both requests wait for the lock")
      (stdio-fake/feed! port (msg (cancel 2)))
      (is (await-until #(= 1 (count (inflight/running reg))) 2000)
          "request 2 stopped while the lock was still held")
      (Thread/sleep 150)
      (is (= 1 (count (inflight/running reg))) "the positive control: request 3 still waits")
      (is (zero? @calls) "nothing ran while the lock was held")
      (finally (.unlock lock)))
    (stdio-fake/await-written port #(contains? (ids %) 3) 5000)
    (finish! srv)
    (is (= #{1 3} (ids (stdio-fake/written port))))
    (is (= 1 @calls) "request 3 ran once the lock was free; request 2 never ran")))

(defn- piped-answers
  "The ids answered when a client pipes initialize and `n` board calls,
  each taking `ms` milliseconds, and closes stdin at once; serve-stdio
  gets `extra` options."
  [n ms extra]
  (let [lock (ReentrantLock. true)
        cli (fn [_] (Thread/sleep (long ms)) {:exit 0 :out "[]" :err ""})
        input (str/join (map #(str (msg %) "\n") (cons initialize (map #(call % "tik_board" {}) (range 2 (+ 2 n))))))
        port (stdio-fake/port input)]
    (mcp/serve-stdio (merge (mcp/options nil)
                            {:sign (constantly (sm/unsigned "test")) :port port :run (locked-runner lock cli)}
                            extra))
    (ids (stdio-fake/written port))))

(deftest no-answer-is-lost-when-stdin-closes
  (let [expected (set (range 1 32))]
    (is (= expected (piped-answers 30 60 nil))
        "30 calls of 60 ms behind one lock outlast briko's default second of grace, and every one is answered")
    (testing "the positive control: with briko's one second the same pipe loses answers"
      (is (not= expected (piped-answers 30 60 {:shutdown-ms 1000}))))))

;; ------------------------------------------------------------ the store

(def ^:private process-text
  "A process whose only fact anyone may set."
  (str "{:process/id :sr :process/version 1 :process/guard-vocab 1"
       " :process/facts {[:commit] :string}"
       " :process/stages [{:stage/id :open :guards []}"
       " {:stage/id :done :after [:open] :guards [[:fact [:commit]]]}]}"))

(defn- commit-events
  "The events of ticket `id` in the file store at `root` that assert the
  commit fact."
  [root id]
  (filter #(= [:commit] (get-in % [:event/body :fact/path]))
          (store/events (fstore/file-store (str root)) (parse-uuid id))))

(defn- with-ticket
  "Calls (f root id) with the CLI rooted in a fresh store holding one
  ticket of the sr process."
  [f]
  (let [root (h/temp-dir! "tik-mcp-cancel")]
    (.mkdirs (io/file root "processes"))
    (spit (io/file root "processes" "sr.edn") process-text)
    (h/with-cli-root root
      (fn []
        (cli/run-argv ["new" "sr" "--title" "t"])
        (f root (re-find #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                         (:out (cli/run-argv ["ls" "--edn"]))))))))

(deftest a-cancellation-after-the-write-began-leaves-the-store-whole
  (with-ticket
    (fn [root id]
      (let [lock (ReentrantLock. true)
            began (promise)
            cancel-sent (promise)
            cli (fn [argv] (deliver began true) @cancel-sent (cli/run-argv (mapv str argv)))
            srv (start-server {:run (locked-runner lock cli)})
            port (:port srv)]
        (send-and-await! port initialize)
        (stdio-fake/feed! port (msg (call 2 "tik_assert" {"ticket" id "key" "commit" "value" "a051932"})))
        (is (true? (deref began 5000 false)) "the CLI run began")
        (stdio-fake/feed! port (msg (cancel 2)))
        (Thread/sleep 50)
        (deliver cancel-sent true)
        (is (await-until #(empty? (inflight/running (:reg srv))) 5000))
        (finish! srv)
        (is (= #{1} (ids (stdio-fake/written port))) "the cancelled write is answered nothing")
        (is (= ["a051932"] (map #(get-in % [:event/body :fact/value]) (commit-events root id)))
            "and landed whole, once")
        (let [r (cli/run-argv ["verify" id])]
          (is (zero? (:exit r)) (str (:out r) (:err r))))))))

(deftest a-cancellation-before-the-write-began-writes-nothing
  (with-ticket
    (fn [root id]
      (let [lock (ReentrantLock. true)
            srv (start-server {:run (locked-runner lock #(cli/run-argv (mapv str %)))})
            port (:port srv)
            reg (:reg srv)]
        (send-and-await! port initialize)
        (.lock lock)
        (try
          (stdio-fake/feed! port (msg (call 2 "tik_assert" {"ticket" id "key" "commit" "value" "a051932"})))
          (is (await-until #(seq (inflight/running reg)) 2000))
          (stdio-fake/feed! port (msg (cancel 2)))
          (is (await-until #(empty? (inflight/running reg)) 2000))
          (finally (.unlock lock)))
        (is (empty? (commit-events root id)) "the cancelled write never started")
        (send-and-await! port (call 3 "tik_assert" {"ticket" id "key" "commit" "value" "b1"}))
        (finish! srv)
        (is (= #{1 3} (ids (stdio-fake/written port))))
        (is (= ["b1"] (map #(get-in % [:event/body :fact/value]) (commit-events root id)))
            "the positive control: the same write, uncancelled, lands")
        (let [r (cli/run-argv ["verify" id])]
          (is (zero? (:exit r)) (str (:out r) (:err r))))))))
