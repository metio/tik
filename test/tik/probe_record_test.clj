;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.probe-record-test
  "When a probe leaves a record of what it read, and whose it is."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.harness :as h]
            [tik.probe-record :as record]
            [tik.store.protocol :as store]
            [tik.storeops :as storeops]))

(defn- in [root & argv]
  (h/with-cli-root root #(cli/run-argv (mapv str argv))))

(defn- digest-now [root id]
  (h/with-cli-root root
    #(record/events-digest (map :event/id (store/events (core/the-store) (parse-uuid id))))))

(defn- probed-store!
  "A store whose one ticket is probed by `script`: {:root :id}."
  [script]
  (let [root (h/temp-dir! "tik-record")]
    (.mkdirs (io/file root "processes"))
    (.mkdirs (io/file root "widget"))
    (spit (io/file root "processes" "light.edn")
          (pr-str {:process/id :light :process/version 1 :process/guard-vocab 1
                   :lint {:runbooks :off} :probe script
                   :process/stages [{:stage/id :opened :guards []}]}))
    (let [out (:out (in root "new" "light" "--title" "probed"))
          id (re-find #"[0-9a-f]{8}-[0-9a-f-]{27}" out)]
      (in root "set" id "repo=widget")
      {:root root :id id})))

(deftest a-probe-that-ran-records-the-log-it-read-and-what-it-added
  (let [{:keys [root id]} (probed-store! "echo seen=yes")]
    (is (nil? (record/probed-digest root "ann" nil id)))
    (is (zero? (:exit (in root "probe" id "--actor" "ann"))))
    (is (= (digest-now root id) (record/probed-digest root "ann" nil id)))
    (testing "another actor or role has a record of its own"
      (is (nil? (record/probed-digest root "ben" nil id)))
      (is (nil? (record/probed-digest root "ann" :bridge id))))
    (testing "another store has too"
      (is (nil? (record/probed-digest (h/temp-dir! "tik-record-other") "ann" nil id))))
    (testing "a later event makes the two differ"
      (in root "set" id "note=x")
      (is (not= (digest-now root id) (record/probed-digest root "ann" nil id))))
    (testing "a sweep records as well"
      (in root "probe" "--actor" "ann")
      (is (= (digest-now root id) (record/probed-digest root "ann" nil id))))
    (testing "a damaged record counts as none"
      (let [f (io/file (record/directory root "ann" nil) (str id ".edn"))]
        (doseq [text ["" "{" "[]" "{:tik/probed 2 :events \"x\"}" "{:tik/probed 1 :events 3}"]]
          (spit f text)
          (is (nil? (record/probed-digest root "ann" nil id)) text))))))

(deftest a-probe-that-did-not-run-leaves-the-ticket-due
  (let [{:keys [root id]} (probed-store! "exit 3")]
    (is (= 1 (:exit (in root "probe" id "--actor" "ann"))))
    (is (nil? (record/probed-digest root "ann" nil id)) "a failed one")
    (.delete (io/file root "widget"))
    (is (= 1 (:exit (in root "probe" id "--actor" "ann"))))
    (is (nil? (record/probed-digest root "ann" nil id)) "a blocked one")))

(deftest neither-a-command-nor-direct-mode-leaves-a-record
  (let [{:keys [root id]} (probed-store! "echo seen=yes")]
    (is (zero? (:exit (in root "probe" id "--actor" "ann" "--command" "echo seen=no"))))
    (is (nil? (record/probed-digest root "ann" nil id)))
    (binding [storeops/*acting-entry* {:name "t" :actor "ann" :key "k"}]
      (is (zero? (:exit (in root "probe" id "--actor" "ann")))))
    (is (nil? (record/probed-digest root "ann" nil id)))))

(deftest pruning-removes-the-records-of-other-tickets-and-keeps-the-baseline
  (let [root (h/temp-dir! "tik-record-prune")
        [a b] (repeatedly (comp str random-uuid))]
    (is (not (record/baseline? root "ann" nil)))
    (record/baseline! root "ann" nil)
    (doseq [t [a b]] (record/record! root "ann" nil t "d"))
    (record/prune! root "ann" nil #{a})
    (is (= ["d" nil] (mapv #(record/probed-digest root "ann" nil %) [a b])))
    (is (record/baseline? root "ann" nil))))
