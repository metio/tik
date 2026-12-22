;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pack-fingerprint-test
  "The board fingerprints a packed ticket from its events listing: a
  current pack by its content-addressed name, so a warm listing opens no
  pack index, while a re-pack, a rewritten index or a legacy events.pack
  still change the fingerprint. The tests count calls rather than trace
  system calls, so they hold on any host."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is use-fixtures]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.harness :as h]
            [tik.store.file :as fstore]
            [tik.store.lock :as lock])
  (:import (java.io File)))

(use-fixtures :each (fn [f] (reset! core/cache-state {}) (f) (reset! core/cache-state {})))

(def ^:private task-process
  "A ticket settles once it records a result."
  {:process/id :task
   :process/version 1
   :process/guard-vocab 1
   :process/facts {[:result] [:string {:min 1}]}
   :process/stages [{:stage/id :open :guards []}
                    {:stage/id :done :after [:open] :stage/sticky? true
                     :guards [[:fact [:result]]]}]})

(defn- run [root & args]
  (h/with-cli-root root #(cli/run-argv (mapv str args))))

(defn- tik! [root & args]
  (let [r (apply run root args)]
    (when-not (zero? (:exit r))
      (throw (ex-info (str "tik " (first args) " failed: " (:err r)) r)))
    (:out r)))

(defn- index-reads
  "[result n]: f's result and how often a pack index was read meanwhile."
  [f]
  (let [n (atom 0)
        real fstore/read-pack-index]
    (with-redefs [fstore/read-pack-index (fn [dir] (swap! n inc) (real dir))]
      [(f) @n])))

(defn- ls
  "A fresh process's `tik ls --all` of the store at `root`: the cache is
  read from its file, as a new command reads it."
  [root]
  (reset! core/cache-state {})
  (let [r (run root "ls" "--all")]
    (is (zero? (:exit r)) (:err r))
    (:out r)))

(defn- shows?
  "Does listing `out` show ticket `id` at `stage`?"
  [out id stage]
  (boolean (re-find (re-pattern (str "(?m)^" (subs id 0 8) " +" stage " ")) out)))

(defn- fingerprint [root id]
  (h/with-cli-root root #(core/event-ids-fingerprint id)))

(defn- events-dir ^File [root id]
  (io/file root "tickets" id "events"))

(defn- pack-names [root id]
  (sort (filter #(re-matches #"events\.[0-9a-f]{64}\.pack" %)
                (map #(.getName ^File %) (.listFiles (events-dir root id))))))

(defn- packed-store!
  "A store of two `task-process` tickets, :done settled and :open not,
  both packed. Returns their ids by key plus :root."
  []
  (let [root (h/temp-dir! "tik-pack-fp")]
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "task.edn") (pr-str task-process))
    (.mkdirs (io/file root "tickets"))
    (let [new! #(str/trim (first (str/split-lines
                                  (tik! root "new" "task" "--title" % "--actor" "seb"))))
          ids (into {} (for [k [:open :done]] [k (new! (name k))]))]
      (tik! root "set" (:done ids) "result=shipped" "--actor" "seb")
      (doseq [id (vals ids)] (tik! root "pack" id))
      (assoc ids :root root))))

(deftest a-warm-listing-opens-no-pack-index
  (let [{:keys [root open done]} (packed-store!)]
    (is (= 1 (count (pack-names root open))) "the ticket is packed under its content address")
    (is (empty? (filter #(str/ends-with? (.getName ^File %) ".edn")
                        (.listFiles (events-dir root done))))
        "no loose event is left to fingerprint")
    (io/delete-file (io/file root ".derived-cache.json") true)
    (let [[cold cold-reads] (index-reads #(ls root))
          [warm warm-reads] (index-reads #(ls root))]
      (is (pos? cold-reads) "deriving a packed ticket reads its index, so the count can see one")
      (is (zero? warm-reads) "a warm listing takes every pack's hash from its name")
      (is (= cold warm) "the cached rows list the same board")
      (is (shows? warm done "done"))
      (is (shows? warm open "open") "the unsettled ticket keeps its own stage"))))

(deftest a-re-pack-changes-the-fingerprint-and-an-unchanged-pack-keeps-it
  (let [{:keys [root open]} (packed-store!)
        fp (fingerprint root open)]
    (ls root)
    (is (= fp (fingerprint root open)) "an unchanged pack keeps its fingerprint")
    (tik! root "set" open "result=late" "--actor" "seb")
    (let [loose (fingerprint root open)
          before (pack-names root open)]
      (is (not= fp loose) "a loose event after packing is a new name")
      (is (shows? (ls root) open "done") "the listing shows the new stage")
      (tik! root "pack" open)
      (is (not= before (pack-names root open)) "the re-pack lands under a new name")
      (is (not= loose (fingerprint root open)) "the new name is a new fingerprint")
      (let [[warm reads] (index-reads #(ls root))]
        (is (pos? reads) "the re-packed ticket is derived again")
        (is (shows? warm open "done") "and still shows its stage")
        (is (= [warm 0] (index-reads #(ls root))) "after which it is warm again")))))

(deftest an-index-rewritten-in-place-changes-the-fingerprint
  (let [{:keys [root done]} (packed-store!)
        idx (io/file (events-dir root done) "events.pack.idx")
        fp (fingerprint root done)
        bytes (slurp idx)]
    (spit idx (str bytes " "))
    (is (not= fp (fingerprint root done)) "a different size is a different fingerprint")
    (spit idx bytes)
    (.setLastModified idx (- (.lastModified idx) 10000))
    (is (not= fp (fingerprint root done)) "the same size at another time is too")))

(deftest a-legacy-pack-is-fingerprinted-by-its-index
  (let [{:keys [root done]} (packed-store!)
        d (events-dir root done)
        named (io/file d (first (pack-names root done)))]
    (ls root)
    (is (.renameTo named (io/file d "events.pack")) "the pack takes the name it had before content addressing")
    (let [[fp reads] (index-reads #(fingerprint root done))]
      (is (= 1 reads) "a legacy pack name carries no hash, so the index names it")
      (is (string? fp))
      (is (shows? (ls root) done "done") "the legacy pack still derives"))))

(deftest pack-skips-a-ticket-whose-lock-is-held
  (let [{:keys [root done]} (packed-store!)
        held (promise)
        release (promise)
        holder (future (lock/locked (fstore/ticket-lock-file root done) 0
                                    #(throw (ex-info "the test could not take the lock" {}))
                                    (fn [] (deliver held true) @release)))]
    (is (deref held 10000 false))
    (try
      (let [r (run root "pack" done)]
        (is (= 1 (:exit r)) "a ticket named on the command line fails")
        (is (str/includes? (:err r) "skipped: another pack or quarantine holds its lock")))
      (let [r (run root "pack")]
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) "skipped: another pack or quarantine holds its lock"))
        (is (str/includes? (:out r) "1 ticket(s) skipped")))
      (finally (deliver release true) @holder))))
