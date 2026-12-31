;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.registry-memory-test
  "The server's memory of plain tickets answers what the full scan
  answers, whatever changed in the store since the call before, and reads
  no event of a ticket it knows to be plain. The counts are parses rather
  than time, so they hold on any host."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.canonical :as canonical]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.registry-fixture :as f]
            [tik.registry-memory :as registry-memory]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.store.sqlite :as sqlite]
            [tik.verify :as verify]))

(defn- seed!
  "A ticket of `process` in store `s`, unsigned; returns its id."
  [s process]
  (:event/ticket (h/seed-ticket! s {:at (f/now) :process process :sign? false})))

(defn- parsed
  "[result ids]: f's result and the ticket of every event file it parsed."
  [f]
  (let [ids (atom [])
        real fstore/parse-event]
    (with-redefs [fstore/parse-event (fn [text id err-data]
                                       (swap! ids conj (parse-uuid (second (re-find #"tickets/([^/]+)/" (str (:file err-data))))))
                                       (real text id err-data))]
      (let [r (f)] [r (set @ids)]))))

(def ^:private torn-name (str "sha256-" (str/join (repeat 64 "0")) ".edn"))

;; ------------------------------------------------------------ the same answer

(defn- change!
  "Make the change `op` in store `s`, on the ticket the number `n` picks
  where it takes one."
  [s root op n]
  (let [ids (vec (sort (store/ticket-ids s)))
        id (when (seq ids) (nth ids (mod n (count ids))))
        dir (when id (h/events-dir root id))]
    (case op
      :plain (seed! s :track)
      :registry (seed! s :identity-registry)
      :empty (.mkdirs (h/events-dir root (random-uuid)))
      (when id
        (case op
          :event (store/append! s (f/fact s id "seb" [:note] (str n)))
          ;; past the gate: a second root that names the registry
          :second-create (let [e (event/create-ticket {:ticket id :actor "seb" :at (f/now) :title "second"
                                                       :process :identity-registry})]
                           (spit (io/file dir (str (:event/id e) ".edn")) (canonical/emit (dissoc e :event/id))))
          :quarantine (when-let [e (last (sort-by (juxt :event/at :event/id)
                                                  (try (store/events s id) (catch Exception _ nil))))]
                        (store/quarantine! s id [(:event/id e)]))
          :remove (h/delete-tree! (io/file (str root) "tickets" (str id)))
          :tear (spit (io/file dir torn-name) "{:event/type :ticket/create")
          :repair (io/delete-file (io/file dir torn-name) true)
          :pack (try (fstore/pack! (str root) id) (catch Exception _ nil)))))))

(def ^:private changes
  (gen/vector (gen/tuple (gen/frequency [[3 (gen/return :plain)] [2 (gen/return :registry)]
                                         [1 (gen/return :empty)] [3 (gen/return :event)]
                                         [3 (gen/return :second-create)] [2 (gen/return :quarantine)]
                                         [1 (gen/return :remove)] [1 (gen/return :tear)]
                                         [1 (gen/return :repair)] [1 (gen/return :pack)]])
                         gen/nat gen/boolean)
              1 12))

(def ^:private equals-the-full-scan
  (prop/for-all [steps changes]
    (let [{:keys [root store]} (h/temp-store!)
          memory (registry-memory/memory)
          same? #(= (verify/registry-tickets store) (registry-memory/registry-tickets memory store))]
      (every? (fn [[op n age?]]
                (change! store root op n)
                (when age? (f/age! root))
                (and (same?) (same?)))
              steps))))

(deftest the-memory-answers-what-the-full-scan-answers
  (let [r (tc/quick-check 60 equals-the-full-scan)]
    (is (:pass? r) (pr-str (get-in r [:shrunk :smallest])))))

(deftest a-plain-ticket-that-gains-a-second-create-is-found
  (let [{:keys [root store]} (h/temp-store!)
        id (seed! store :track)
        memory (registry-memory/memory)]
    (f/age! root)
    (is (= [] (registry-memory/registry-tickets memory store)))
    (change! store root :second-create 0)
    (is (= [id] (mapv first (registry-memory/registry-tickets memory store))))))

;; ------------------------------------------------------------ what is read

(deftest a-known-plain-ticket-is-not-read-again
  (doseq [aged? [true false]]
    (testing (if aged? "its directory quiet" "its directory just changed, so its names are listed")
      (let [{:keys [root store]} (h/temp-store!)
            plain (vec (repeatedly 4 #(seed! store :track)))
            registry (seed! store :identity-registry)
            memory (registry-memory/memory)
            read! (fn [] (second (parsed #(registry-memory/registry-tickets memory store))))]
        (when aged? (f/age! root))
        (is (= (conj (set plain) registry) (read!)) "the first call reads every ticket")
        (is (= #{registry} (read!)) "the next reads the registry alone")
        (store/append! store (f/fact store (first plain) "seb" [:note] "changed"))
        (is (= #{registry (first plain)} (read!)) "a changed ticket is read again")
        (is (= #{registry} (read!)))))))

(deftest an-unreadable-registry-is-left-out-and-read-again
  (let [{:keys [root store]} (h/temp-store!)
        [torn whole] (repeatedly 2 #(seed! store :identity-registry))
        memory (registry-memory/memory)
        found (fn [] (set (map first (registry-memory/registry-tickets memory store))))
        file (io/file (h/events-dir root torn) torn-name)]
    (spit file "{:event/type :ticket/create")
    (is (= #{whole} (found)))
    (is (= #{whole} (found)))
    (io/delete-file file)
    (is (= #{torn whole} (found)))))

(deftest concurrent-calls-beside-a-writer-answer-a-state-of-the-store
  (let [{:keys [store]} (h/temp-store!)
        _ (dotimes [_ 5] (seed! store :track))
        first-registry (seed! store :identity-registry)
        memory (registry-memory/memory)
        writer (future (vec (for [i (range 12)] (seed! store (if (even? i) :identity-registry :track)))))
        readers (doall (for [_ (range 4)]
                         (future (vec (repeatedly 8 #(set (map first (registry-memory/registry-tickets memory store))))))))
        answers (mapv deref readers)
        written @writer
        all (into #{first-registry} (keep-indexed (fn [i id] (when (even? i) id))) written)]
    (doseq [answer answers]
      (is (every? #(and (contains? % first-registry) (every? all %)) answer))
      (is (apply <= (map count answer)) "a registry once found stays found"))
    (is (= (verify/registry-tickets store) (registry-memory/registry-tickets memory store)))))

(deftest two-memories-share-nothing-and-a-sqlite-store-is-scanned
  (let [a (h/temp-store!)
        b (h/temp-store!)
        id (seed! (:store a) :track)
        [ma mb] (repeatedly 2 registry-memory/memory)]
    ;; the same ticket id is plain in one store and a registry in the other
    (h/seed-ticket! (:store b) {:ticket id :at (f/now) :process :identity-registry :sign? false})
    (is (= [] (registry-memory/registry-tickets ma (:store a))))
    (is (= [id] (mapv first (registry-memory/registry-tickets mb (:store b))))))
  (let [s (sqlite/sqlite-store (str (io/file (h/temp-dir! "tik-registry-memory") "tik.db")))
        memory (registry-memory/memory)]
    (seed! s :track)
    (let [id (seed! s :identity-registry)]
      (is (= [id] (mapv first (registry-memory/registry-tickets memory s))))
      (is (= (verify/registry-tickets s) (registry-memory/registry-tickets memory s))))))
