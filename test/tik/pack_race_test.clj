;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pack-race-test
  "Packing and quarantining a ticket of the file store against each other
  and against readers. The writers serialize under the ticket's lock in
  <root>/.locks; readers never take it and follow the writers' order:
  loose files first, the index after."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.gen-events :as ge]
            [tik.harness :as h]
            [tik.store.file :as fstore]
            [tik.store.lock :as lock]
            [tik.store.protocol :as store])
  (:import (java.io File)))

(defn- tmp [name] (str (h/temp-dir! name)))

(defn- events-of
  "A create and `n` asserts of the one ticket the generator writes to."
  [n]
  (ge/ops->events (mapv (fn [i] [:assert "seb" [(keyword (str "k" i))] i (* 10 (inc i))])
                        (range n))))

(defn- events-dir ^File [root tid] (io/file root "tickets" (str tid) "events"))

(defn- dir-names [root tid]
  (sort (map #(.getName ^File %) (or (.listFiles (events-dir root tid)) []))))

(defn- thrown
  "The exception (thunk) throws, or nil."
  [thunk]
  (try (thunk) nil (catch Throwable t t)))

(defn- hold-lock
  "Holds the lock of ticket `tid` below `root` in a future until `release`
  is delivered; answers once the lock is held."
  [root tid release]
  (let [held (promise)
        f (future (lock/locked (fstore/ticket-lock-file root tid) 0
                               #(throw (ex-info "the test could not take the lock" {}))
                               (fn [] (deliver held true) @release)))]
    (deref held 10000 nil)
    f))

(deftest two-pack-runs-released-together-keep-every-event
  (dotimes [_ 50]
    (let [root (tmp "tik-pack-pair")
          s (fstore/file-store root)
          evs (events-of 2)
          tid (:event/ticket (first evs))
          go (promise)]
      (doseq [e evs] (store/append! s e))
      (let [runs (mapv (fn [_] (future @go (thrown #(fstore/pack! root tid {:wait-ms 10000}))))
                       [1 2])]
        (deliver go true)
        (is (every? nil? (map deref runs)) (pr-str (keep deref runs))))
      (is (= 3 (count (store/events s tid))))
      (is (= 2 (count (dir-names root tid))) (pr-str (dir-names root tid)))
      (is (= (set (map :event/id evs))
             (set (map :id (:entries (fstore/read-pack-index (events-dir root tid))))))))))

(deftest reads-never-throw-while-pack-repeats
  (let [root (tmp "tik-pack-read")
        s (fstore/file-store root)
        evs (events-of 199)
        tid (:event/ticket (first evs))
        done (atom 0)
        writer (future
                 (doseq [e evs]
                   (store/append! s e)
                   (fstore/pack! root tid {:wait-ms 10000})
                   (swap! done inc)))
        failures (atom [])]
    (while (not (realized? writer))
      (let [known @done
            ids (map :event/id (take known evs))]
        (when-let [t (thrown
                      (fn [] (let [n (count (store/events s tid))]
                               (when (< n known)
                                 (swap! failures conj [:events n known]))
                               (doseq [id ids]
                                 (when-not (store/event-bytes s tid id)
                                   (swap! failures conj [:event-bytes id]))
                                 (when-not (store/has-event? s tid id)
                                   (swap! failures conj [:has-event? id])))
                               (when (and (pos? known)
                                          (not-any? #(= :ticket/create (:event/type %))
                                                    (fstore/create-candidates s tid)))
                                 (swap! failures conj [:create-candidates])))))]
          (swap! failures conj t))))
    (is (nil? (thrown #(deref writer))))
    (is (empty? @failures) (pr-str (take 3 @failures)))
    (is (= 200 (count (store/events s tid))))))

(deftest pack-waits-for-or-skips-a-held-lock
  (let [root (tmp "tik-pack-busy")
        s (fstore/file-store root)
        evs (events-of 2)
        tid (:event/ticket (first evs))
        release (promise)]
    (doseq [e evs] (store/append! s e))
    (let [holder (hold-lock root tid release)
          before (dir-names root tid)
          e (thrown #(fstore/pack! root tid))]
      (is (= :store/busy (:reason (ex-data e))))
      (is (= (str tid) (:ticket (ex-data e))))
      (is (= before (dir-names root tid)) "a busy pack touches nothing")
      (let [waiting (future (fstore/pack! root tid {:wait-ms 5000}))]
        (Thread/sleep 200)
        (deliver release true)
        @holder
        (is (= 3 (:packed @waiting)))))))

(deftest an-append-between-two-listings-is-never-lost
  (testing "an append while a pack waits for the lock"
    (let [root (tmp "tik-pack-append")
          s (fstore/file-store root)
          [c b e] (events-of 2)
          tid (:event/ticket c)
          release (promise)]
      (store/append! s c)
      (store/append! s b)
      (let [holder (hold-lock root tid release)
            _ (store/append! s e)
            first-run (future (fstore/pack! root tid {:wait-ms 10000}))]
        (is (some #{(:event/id e)} (map :event/id (store/events s tid))))
        (deliver release true)
        @holder
        @first-run
        (is (some #{(:event/id e)} (map :event/id (store/events s tid))))
        (fstore/pack! root tid)
        (is (= #{(:event/id c) (:event/id b) (:event/id e)}
               (set (map :id (:entries (fstore/read-pack-index (events-dir root tid))))))))))
  (testing "appends racing two packers"
    (let [root (tmp "tik-pack-append-race")
          s (fstore/file-store root)
          evs (events-of 149)
          tid (:event/ticket (first evs))
          stop (atom false)
          packer #(future (while (not @stop)
                            (thrown (fn [] (fstore/pack! root tid {:wait-ms 10000})))))
          packers [(packer) (packer)]]
      (doseq [e evs] (store/append! s e))
      (reset! stop true)
      (run! deref packers)
      (fstore/pack! root tid)
      (is (= (set (map :event/id evs)) (set (map :event/id (store/events s tid))))))))

(deftest quarantine-and-pack-exclude-each-other
  (testing "a quarantine waits for a held lock"
    (let [root (tmp "tik-quarantine-wait")
          s (fstore/file-store root)
          evs (events-of 2)
          tid (:event/ticket (first evs))
          x (:event/id (last evs))
          release (promise)]
      (doseq [e evs] (store/append! s e))
      (fstore/pack! root tid)
      (let [holder (hold-lock root tid release)
            q (future (store/quarantine! s tid [x]))]
        (Thread/sleep 200)
        (is (not (realized? q)) "the quarantine waits")
        (deliver release true)
        @holder
        (is (= [x] @q))
        (is (not-any? #{x} (map :event/id (store/events s tid))))
        (is (contains? (store/quarantined-ids s tid) x)))))
  (testing "a pack during a held lock is busy"
    (let [root (tmp "tik-quarantine-busy")
          s (fstore/file-store root)
          evs (events-of 1)
          tid (:event/ticket (first evs))
          release (promise)]
      (doseq [e evs] (store/append! s e))
      (let [holder (hold-lock root tid release)]
        (is (= :store/busy (:reason (ex-data (thrown #(fstore/pack! root tid))))))
        (deliver release true)
        @holder)))
  (testing "a quarantined loose event never comes back through a racing pack"
    (dotimes [_ 50]
      (let [root (tmp "tik-quarantine-race")
            s (fstore/file-store root)
            evs (events-of 3)
            tid (:event/ticket (first evs))
            x (:event/id (last evs))
            stop (atom false)]
        (doseq [e evs] (store/append! s e))
        (let [packer (future (while (not @stop)
                               (thrown #(fstore/pack! root tid {:wait-ms 10000}))
                               ;; a pause, as between two runs of tik pack,
                               ;; so the waiting quarantine gets its turn
                               (Thread/sleep 1)))]
          (Thread/sleep 2)
          (store/quarantine! s tid [x])
          (reset! stop true)
          @packer)
        (is (not-any? #{x} (map :event/id (store/events s tid))))))))

(deftest create-candidates-hold-the-create-under-pack
  (let [root (tmp "tik-pack-candidates")
        s (fstore/file-store root)
        evs (events-of 2)
        tid (:event/ticket (first evs))
        stop (atom false)
        missed (atom 0)]
    (doseq [e evs] (store/append! s e))
    (let [packer (future (dotimes [i 200]
                           ;; appending the packed create again lands it loose,
                           ;; so it moves between loose and packed
                           (when (even? i) (store/append! s (first evs)))
                           (fstore/pack! root tid {:wait-ms 10000}))
                         (reset! stop true))]
      (while (not @stop)
        (when (not-any? #(= :ticket/create (:event/type %))
                        (try (fstore/create-candidates s tid)
                             (catch Throwable _ nil)))
          (swap! missed inc)))
      @packer)
    (is (zero? @missed))))

(defn- jvm-argv
  "The argv evaluating `form` in a fresh JVM on this test run's classpath."
  [form]
  [(str (io/file (System/getProperty "java.home") "bin" "java"))
   (str "-Djava.io.tmpdir=" (h/temp-root!))
   "-cp" (System/getProperty "java.class.path")
   "clojure.main" "-e" (pr-str form)])

(deftest two-jvms-pack-one-ticket
  (let [root (tmp "tik-pack-jvms")
        s (fstore/file-store root)
        evs (events-of 60)
        tid (:event/ticket (first evs))
        form `(do (require 'tik.store.file)
                  (dotimes [_# 20]
                    (tik.store.file/pack! ~root ~(str tid) {:wait-ms 10000})))
        _ (store/append! s (first evs))
        children (mapv (fn [_] (future (apply sh/sh (concat (jvm-argv form)
                                                            [:dir (System/getProperty "user.dir")]))))
                       [1 2])]
    (doseq [e (rest evs)]
      (store/append! s e)
      (Thread/sleep 20))
    (doseq [c children]
      (is (zero? (long (:exit @c))) (:err @c)))
    (is (= (set (map :event/id evs)) (set (map :event/id (store/events s tid))))))
  (testing "a lock another JVM holds makes pack busy"
    (let [root (tmp "tik-pack-jvm-holder")
          s (fstore/file-store root)
          evs (events-of 1)
          tid (:event/ticket (first evs))
          lf (str (fstore/ticket-lock-file root tid))
          ready (io/file root "held")
          form `(do (require 'tik.store.lock)
                    (tik.store.lock/locked (java.io.File. ~lf) 0 (fn [] (System/exit 3))
                                           (fn [] (spit ~(str ready) "") (Thread/sleep 3000))))
          child (future (apply sh/sh (jvm-argv form)))]
      (doseq [e evs] (store/append! s e))
      (loop [n 0] (when (and (not (.exists ready)) (< n 600)) (Thread/sleep 50) (recur (inc n))))
      (is (.exists ready))
      (is (= :store/busy (:reason (ex-data (thrown #(fstore/pack! root tid))))))
      (is (zero? (long (:exit @child))) (:err @child)))))

(deftest the-empty-branch-leaves-nothing
  (let [root (tmp "tik-pack-empty")
        s (fstore/file-store root)
        evs (events-of 2)
        tid (:event/ticket (first evs))]
    (doseq [e evs] (store/append! s e))
    (fstore/pack! root tid)
    (store/quarantine! s tid (map :event/id evs))
    (is (empty? (remove #(str/includes? % ".sig") (dir-names root tid))) (pr-str (dir-names root tid)))
    (is (= [] (store/events s tid)))))
