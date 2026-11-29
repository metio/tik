;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store-contract-test
  "ADR 0020 as a test both backends must pass: append-only and
  idempotent by id, unordered reads, exact canonical bytes preserved
  (hash(stored bytes) = id, checked against RAW storage, not this
  code's parsing), and identical derivation from either backend."
  (:require [briko.fs.fake :as fsfake]
            [tik.harness :as h]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.properties :as prop]
            [tik.canonical :as canonical]
            [tik.gen-events :as ge]
            [tik.reduce :as red]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.store.sqlite :as sqlite]))

(defn- tmp
  "A fresh temporary directory named after `name`."
  [name]
  (str (h/temp-dir! name)))

(defn- backends
  "Each backend under test: its name, a fresh store and how to read its raw records."
  []
  [{:name "file"
    :store (fstore/file-store (tmp "tik-file"))
    :raw (fn [s tid]
           (for [^java.io.File f (.listFiles
                                  (io/file (:root s) "tickets" (str tid)
                                           "events"))
                 :when (str/ends-with? (.getName f) ".edn")]
             [(subs (.getName f) 0 (- (count (.getName f)) 4))
              (slurp f)]))}
   {:name "sqlite"
    :store (sqlite/sqlite-store (str (tmp "tik-sqlite") "/tik.db"))
    :raw (fn [s tid]
           (for [[id hex] (sqlite/raw-rows (:db s) tid)]
             [id (String. ^bytes (sqlite/hex->bytes hex) "UTF-8")]))}])

(deftest both-backends-honor-the-contract
  (let [events (ge/ops->events [[:assert "seb" [:category] :technical 60]
                                [:assert "seb" [:severity] :high 120]
                                [:retract "seb" [:severity] nil 180]
                                [:attach "seb" [:category] nil 240]])
        tid (:event/ticket (first events))]
    (doseq [{:keys [name store raw]} (backends)]
      (testing name
        (testing "append is idempotent by id (union semantics)"
          (doseq [e (concat (shuffle events) events)]
            (store/append! store e))
          (is (= (count events) (count (store/events store tid)))))
        (testing "reads return the full set (order is the reducer's job)"
          (is (= (set (map :event/id events))
                 (set (map :event/id (store/events store tid))))))
        (testing "ticket-ids and has-event?"
          (is (= [tid] (store/ticket-ids store)))
          (is (every? #(store/has-event? store (:event/id %)) events))
          (is (not (store/has-event? store "sha256-0000"))))
        (testing "RAW stored bytes are the exact hashed region"
          (doseq [[id raw-bytes] (raw store tid)]
            (is (= id (str "sha256-" (canonical/sha256-hex raw-bytes)))
                (str name ": hash(stored bytes) = id"))))
        (testing "event-bytes returns those exact stored bytes"
          (doseq [[id raw-bytes] (raw store tid)]
            (is (= raw-bytes (String. ^bytes (store/event-bytes store tid id)
                                      "UTF-8"))
                (str name ": event-bytes = stored bytes"))))
        (testing "sidecars round-trip, and put is idempotent by name"
          (store/put-sidecar! store tid "x.sig.aa" (.getBytes "sig-a" "UTF-8"))
          (store/put-sidecar! store tid "x.witness.bb" (.getBytes "wit-b" "UTF-8"))
          (is (= #{"x.sig.aa" "x.witness.bb"}
                 (set (store/sidecar-names store tid))))
          (is (= "sig-a" (String. ^bytes (store/read-sidecar store tid "x.sig.aa")
                                  "UTF-8")))
          (is (nil? (store/read-sidecar store tid "missing")))
          (store/put-sidecar! store tid "x.sig.aa" (.getBytes "sig-a2" "UTF-8"))
          (is (= "sig-a2"
                 (String. ^bytes (store/read-sidecar store tid "x.sig.aa")
                          "UTF-8"))
              (str name ": put overwrites by name")))))))

(deftest file-store-event-bytes-survives-packing
  ;; pack! deletes the loose <id>.edn after folding it into events.pack;
  ;; event-bytes must return the pack slice, or verify/sign/witness see nil
  ;; for a still-present event (signatures endorse those exact bytes).
  (let [root (tmp "tik-pack")
        store (fstore/file-store root)
        events (ge/ops->events [[:assert "seb" [:category] :technical 60]
                                [:assert "seb" [:severity] :high 120]])
        tid (:event/ticket (first events))]
    (doseq [e events] (store/append! store e))
    (let [before (into {} (for [e events]
                            [(:event/id e)
                             (String. ^bytes (store/event-bytes store tid
                                                                (:event/id e))
                                      "UTF-8")]))]
      (fstore/pack! root tid)
      (doseq [e events]
        (is (= (before (:event/id e))
               (String. ^bytes (store/event-bytes store tid (:event/id e)) "UTF-8"))
            (str "event-bytes after pack for " (:event/id e)))
        (is (= (:event/id e)
               (str "sha256-" (canonical/sha256-hex (before (:event/id e)))))
            "the bytes still hash to the id")))))

(deftest file-store-skips-stray-non-ticket-entries
  ;; tickets/ may hold entries that are not tickets — a stray directory,
  ;; a .gitkeep. A ticket directory's name IS its uuid identity, so only a
  ;; uuid names a ticket; a non-uuid entry is skipped rather than throwing
  ;; from UUID/fromString and taking down every whole-store lens at once.
  (let [root (tmp "tik-stray")
        store (fstore/file-store root)
        e (first (ge/ops->events [[:assert "seb" [:category] :technical 60]]))
        tid (:event/ticket e)]
    (store/append! store e)
    (.mkdirs (io/file root "tickets" "not-a-uuid"))
    (.mkdirs (io/file root "tickets" ".git"))
    (spit (io/file root "tickets" ".gitkeep") "x")
    (is (= [tid] (store/ticket-ids store))
        "only the uuid-named directory names a ticket; strays are skipped")))

(deftest sqlite-db-errors-fail-well-not-as-a-bug
  ;; the embedded driver surfaces db problems as SQLException; the store
  ;; turns every one — opening the connection or running a statement —
  ;; into a data-carrying ex-info, never a raw throw reported as an
  ;; internal bug. A garbage (non-database) file is one such case.
  (let [f (str (tmp "tik-badsqlite") "/x.db")]
    (spit (io/file f) "this is not a sqlite database")
    (is (thrown-with-msg?
         clojure.lang.ExceptionInfo #"SQLite error"
         (sqlite/sqlite-store f)))))

(defspec backends-derive-identically 30
  (prop/for-all [events ge/gen-events]
    (let [[a b] (backends)
          tid (:event/ticket (first events))]
      (doseq [e events]
        (store/append! (:store a) e)
        (store/append! (:store b) e))
      (= (red/ticket-state (store/events (:store a) tid))
         (red/ticket-state (store/events (:store b) tid))))))

(deftest packing-is-all-or-nothing
  ;; pack! deletes the loose events on the strength of the pack being
  ;; installed. An install that does not happen must leave them alone —
  ;; the failure mode being guarded is an index describing a pack that is
  ;; not there, with no originals left to rebuild from.
  (let [{:keys [root store]} (h/temp-store!)
        events (ge/ops->events [[:assert "seb" [:category] :technical 60]
                                [:assert "seb" [:severity] :high 90]])
        tid (:event/ticket (first events))]
    (doseq [e events] (store/append! store e))
    (let [dir (io/file root "tickets" (str tid) "events")
          loose #(count (filter (fn [^java.io.File f]
                                  (str/ends-with? (.getName f) ".edn"))
                                (.listFiles dir)))
          before (loose)]
      (is (pos? before))
      (testing "a failing install leaves every loose event in place"
        (is (= :briko.fs/failed
               (try (fstore/pack! root tid {:ops (fsfake/failing :move 1)})
                    (catch clojure.lang.ExceptionInfo e (:type (ex-data e))))))
        (is (= before (loose)) "loose events survive a failed pack")
        (is (= (count events) (count (store/events store tid)))
            "and the ticket still reads back in full"))
      (testing "a successful install consolidates and still reads back"
        (fstore/pack! root tid)
        (is (zero? (loose)))
        (is (= (count events) (count (store/events store tid))))))))

(deftest a-torn-event-file-heals-on-the-next-append
  (let [root (tmp "tik-torn")
        store (fstore/file-store root)
        events (ge/ops->events [[:assert "seb" [:category] :technical 60]])
        tid (:event/ticket (first events))
        e (last events)
        f (io/file root "tickets" (str tid) "events" (str (:event/id e) ".edn"))]
    (doseq [x events] (store/append! store x))
    (let [good (slurp f)]
      (spit f (subs good 0 (quot (count good) 2)))
      (testing "re-appending the same event replaces the torn bytes"
        (store/append! store e)
        (is (= good (slurp f))))
      (testing "and the ticket reads back"
        (is (= (count events) (count (store/events store tid))))))))

(deftest an-append-leaves-no-partial-file-under-the-event-name
  (let [root (tmp "tik-atomic")
        store (fstore/file-store root)
        events (ge/ops->events [[:assert "seb" [:category] :technical 60]])
        tid (:event/ticket (first events))
        e (last events)
        dir (io/file root "tickets" (str tid) "events")]
    (store/append! store (first events))
    (is (= :briko.fs/failed
           (try (store/append! (fstore/file-store root {:ops (fsfake/failing :move 1)}) e)
                (catch clojure.lang.ExceptionInfo x (:type (ex-data x))))))
    (is (not (.exists (io/file dir (str (:event/id e) ".edn"))))
        "a failed write never leaves a file under the event's name")
    (is (= 1 (count (store/events store tid))) "the ticket still reads back")))

(deftest a-repack-interrupted-before-the-index-loses-nothing
  (let [root (tmp "tik-repack")
        store (fstore/file-store root)
        events (vec (sort-by :event/id
                             (ge/ops->events [[:assert "seb" [:a] 1 10] [:assert "seb" [:b] 2 20]
                                              [:assert "seb" [:c] 3 30] [:assert "seb" [:d] 4 40]])))
        tid (:event/ticket (first events))
        [small large] (split-at 3 events)
        original (into {} (for [e events] [(:event/id e) (canonical/emit (dissoc e :event/id))]))
        read-back #(into {} (for [e (store/events store tid)]
                              [(:event/id e) (String. ^bytes (store/event-bytes store tid (:event/id e)) "UTF-8")]))]
    (doseq [e large] (store/append! store e))
    (fstore/pack! root tid)
    (doseq [e small] (store/append! store e))
    (testing "a re-pack that dies before its index is installed"
      (let [ops (fsfake/failing :move 2)]
        (is (= :briko.fs/failed
               (try (fstore/pack! root tid {:ops ops})
                    (catch clojure.lang.ExceptionInfo e (:type (ex-data e))))))
        (is (= [:move :move] (mapv first (filter #(= :move (first %)) (fsfake/steps ops))))
            "the pack was installed and the index was not"))
      (is (= original (read-back)) "every event reads back with its own bytes"))
    (testing "and the next pack completes from that state"
      (is (= (count events) (:packed (fstore/pack! root tid))))
      (is (= original (read-back))))))

(deftest a-slice-that-does-not-hash-to-its-id-fails-well
  (let [root (tmp "tik-slice")
        store (fstore/file-store root)
        events (ge/ops->events [[:assert "seb" [:a] 1 10] [:assert "seb" [:b] 2 20]])
        tid (:event/ticket (first events))
        dir (io/file root "tickets" (str tid) "events")]
    (doseq [e events] (store/append! store e))
    (fstore/pack! root tid)
    (let [idx (io/file dir "events.pack.idx")
          {:keys [entries] :as index} (fstore/read-pack-index dir)
          [a b] entries]
      ;; swap two ids: offsets still slice valid EDN, under the wrong names
      (spit idx (pr-str (assoc index :entries [(assoc a :id (:id b)) (assoc b :id (:id a))])))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not hash to"
                            (doall (store/events store tid)))))))

(deftest a-file-a-killed-write-staged-is-no-sidecar
  (let [root (tmp "tik-staged")
        store (fstore/file-store root)
        e (first (ge/ops->events [[:assert "seb" [:category] :technical 60]]))
        tid (:event/ticket e)
        sidecar (str (:event/id e) ".sig.0123456789abcdef")]
    (store/append! store e)
    (store/put-sidecar! store tid sidecar (.getBytes "sig" "UTF-8"))
    (spit (io/file root "tickets" (str tid) "events"
                   (str "." sidecar ".briko-" (str/join (repeat 32 "a")) ".tmp"))
          "torn")
    (is (= [sidecar] (store/sidecar-names store tid)))))
