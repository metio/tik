;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.derivation-count-test
  "Each lens derives a ticket once per call: it reads the ticket's log
  once, folds it once and runs the stage evolution once, and hands what
  it derived to every later step instead of deriving it again. These
  tests count calls rather than time, so they hold on any host."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.explain :as explain]
            [tik.harness :as h]
            [tik.inspect :as inspect]
            [tik.query :as query]
            [tik.reduce :as red]
            [tik.stage :as stage]
            [tik.store.file :as file]
            [tik.store.protocol :as store])
  (:import (java.time Instant)))

(use-fixtures :each (fn [f] (dc/clear!) (f) (dc/clear!)))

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

(defn- new-ticket! [root title]
  (str/trim (first (str/split-lines
                    (tik! root "new" "task" "--title" title "--actor" "seb")))))

(defn- dependency-store!
  "A store of `task-process` tickets: :up unsettled, :done settled,
  :down and :ready depending on them, and :dangling depending on a
  ticket no store holds. Returns the ids by key plus :root."
  []
  (let [root (h/temp-dir! "tik-count")]
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "task.edn") (pr-str task-process))
    (.mkdirs (io/file root "tickets"))
    (let [ids (into {} (for [k [:up :done :down :ready :dangling]]
                         [k (new-ticket! root (name k))]))]
      (tik! root "set" (:done ids) "result=shipped" "--actor" "seb")
      (doseq [[k target] {:down (:up ids)
                          :ready (:done ids)
                          :dangling "deadbeef-0000-0000-0000-000000000000"}]
        (tik! root "set" (get ids k) (str "link.depends-on=" target) "--actor" "seb"))
      (assoc ids :root root))))

(defn- tally
  "[result counts]: f's result and how often each of `vars` was entered
  meanwhile, by var name. A call a var makes to itself, such as one arity
  delegating to another, is part of the call that entered it and is not
  counted again."
  [vars f]
  (let [counts (atom (zipmap (map symbol vars) (repeat 0)))
        args-seen (atom {})]
    (with-redefs-fn
      (into {} (for [v vars
                     :let [real @v
                           inside (ThreadLocal.)]]
                 [v (fn [& args]
                      (if (.get inside)
                        (apply real args)
                        (do (swap! counts update (symbol v) inc)
                            (swap! args-seen update (symbol v) (fnil conj []) args)
                            (.set inside true)
                            (try (apply real args)
                                 (finally (.set inside nil))))))]))
      (fn [] [(f) (with-meta @counts {:args @args-seen})]))))

(def ^:private derivation-vars
  [#'core/ticket-ctx #'red/ticket-state #'stage/effective-reached #'file/parse-event])

(defn- reads-of
  "How many times `counts` saw ticket-ctx read ticket `id`."
  [counts id]
  (count (filter #(= (str id) (str (second %)))
                 (get (:args (meta counts)) 'tik.cli-core/ticket-ctx))))

(defn- event-count [root id]
  (binding [core/*root* (str root)]
    (count (store/events (core/the-store) id))))

(deftest a-record-folds-and-evolves-its-ticket-once
  (let [{:keys [root]} (dependency-store!)]
    (binding [core/*root* (str root)]
      (let [s (core/the-store)
            [{:keys [rows]} counts] (tally (conj derivation-vars #'dc/derive-record #'stage/evolve)
                                           #(dc/records s (Instant/now)))
            n (get counts 'tik.derivation-cache/derive-record)]
        (is (= 5 (count rows) n) "every ticket is derived, none from the cache")
        (is (= n (get counts 'tik.reduce/ticket-state)) "one fold per ticket")
        (is (= n (get counts 'tik.stage/evolve)) "one stage evolution per ticket")
        (is (zero? (get counts 'tik.stage/effective-reached)) "the reached set is read off that evolution")
        (is (= n (get counts 'tik.cli-core/ticket-ctx)) "one log read per ticket")))))

(deftest a-warm-listing-derives-nothing
  (let [{:keys [root]} (dependency-store!)]
    (binding [core/*root* (str root)]
      (let [list! #(binding [dc/*warm* (dc/request-scope)]
                     (with-out-str (query/cmd-ls {:opts {:edn true :all true}})))
            first-text (list!)
            [text counts] (tally (conj derivation-vars #'dc/derive-record #'explain/explain) list!)]
        (is (= first-text text))
        (is (every? zero? (vals counts)) (str counts))))))

(deftest explain-folds-the-log-it-read-once
  (let [{:keys [root down]} (dependency-store!)]
    (doseq [fmt [[] ["--format=json"]]]
      (testing (pr-str fmt)
        (let [[r counts] (tally derivation-vars #(apply run root "explain" (concat fmt ["--" down])))]
          (is (zero? (:exit r)) (:err r))
          (is (= 1 (get counts 'tik.cli-core/ticket-ctx)) "the ticket's log is read once")
          (is (= 1 (get counts 'tik.reduce/ticket-state)) "and folded once")
          (is (= 1 (get counts 'tik.stage/effective-reached)))
          (is (= (event-count root down) (get counts 'tik.store.file/parse-event))
              "each of its events is parsed once"))))))

(deftest status-reads-its-own-ticket-once
  (let [{:keys [root down up]} (dependency-store!)]
    (doseq [fmt [[] ["--format=json"]]]
      (testing (pr-str fmt)
        (let [[r counts] (tally derivation-vars #(apply run root "status" (concat fmt ["--" down])))]
          (is (zero? (:exit r)) (:err r))
          (is (str/includes? (:out r) "up") "the unsettled upstream is named")
          (is (= 1 (reads-of counts down)) "its own log is read once")
          (is (= (get counts 'tik.cli-core/ticket-ctx) (get counts 'tik.reduce/ticket-state))
              "every fold is the fold of a log read, never a second fold of one")
          (is (= (+ (event-count root down) (* (reads-of counts up) (event-count root up)))
                 (get counts 'tik.store.file/parse-event))
              "no event of its own log is parsed twice"))))))

(deftest the-cold-inbox-derives-each-live-ticket-once
  (let [{:keys [root] :as ids} (dependency-store!)]
    (binding [core/*root* (str root)]
      (let [s (core/the-store)
            t (Instant/now)
            _ (inspect/inbox-tickets s t false)
            [{:keys [per-ticket]} counts] (tally derivation-vars #(inspect/inbox-tickets s t false))
            live (map :ticket per-ticket)]
        (is (= #{(:up ids) (:down ids) (:ready ids) (:dangling ids)} (set (map str live)))
            "the settled ticket is skipped")
        (doseq [id [(:up ids) (:down ids) (:ready ids) (:dangling ids)]]
          (is (= 1 (reads-of counts id))
              (str "a live ticket is read once, never again as an upstream: " id)))
        (is (zero? (reads-of counts (:done ids)))
            "a settled upstream is read from its row, never from its log")
        (is (= (get counts 'tik.cli-core/ticket-ctx) (get counts 'tik.reduce/ticket-state))
            "every fold is the fold of a log read")
        (is (= (get counts 'tik.cli-core/ticket-ctx) (get counts 'tik.stage/effective-reached))
            "and one stage evolution per read, for a live ticket's contributions")))))
