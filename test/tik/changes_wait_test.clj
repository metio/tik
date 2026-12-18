;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.changes-wait-test
  "GET v1/changes?since=<c>&wait=<s>: a request that finds no change waits
  until a ticket changes or the wait ends, an unknown cursor is refused at
  once, and each actor holds at most :actor/waits waiting requests."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.harness :as h]
            [tik.mcp-auth :as auth]
            [tik.serve :as serve]
            [tik.sync-server :as sync-server]
            [tik.sync-wire :as wire])
  (:import (java.io InputStream)
           (java.time Duration Instant)))

(def ^:private url "http://127.0.0.1:7777/s/t")

(defn- server
  "A file store served as store t with the store limits `store-limits`."
  [& [store-limits]]
  (let [{:keys [root store]} (h/temp-store!)
        k (:file (h/composite-key! "wait-alice"))]
    (spit (io/file root "actors") (str (h/composite-actors-line "alice" "wait-alice") "\n"))
    (h/signs-no-definitions! root)
    (h/seed-ticket! store {:ticket (random-uuid) :at (Instant/parse "2026-12-01T00:00:00Z") :title "first"})
    {:root (str root) :store store :key k
     :router (serve/store-router {:host "127.0.0.1" :port 7777
                                  :stores {"t" {:ctx {:name "t" :root (str root) :actor "alice"}
                                                :origin url :board? false
                                                :limits store-limits}}})}))

(defn- ask [srv path]
  ((:router srv) {:request-method :get :uri (str "/s/t" (first (str/split path #"\?" 2))) :remote-addr "192.0.2.1"
                  :query-string (second (str/split path #"\?" 2))
                  :headers {"host" "127.0.0.1:7777"
                            "authorization" (auth/mint {:key (:key srv) :actor "alice" :origin url
                                                        :now (Instant/now) :ttl (Duration/ofMinutes 5)})}}))

(defn- message [r]
  (wire/decode (.readAllBytes ^InputStream (:body r))))

(defn- cursor [srv]
  (get (message (ask srv "/v1/heads")) "cursor"))

(defn- timed
  "[answer milliseconds] of calling `f`."
  [f]
  (let [t0 (System/nanoTime) r (f)]
    [r (quot (- (System/nanoTime) t0) 1000000)]))

(defn- write!
  "Seed a new ticket in the served store and fire its signal, as a submit
  that stored something does."
  [srv]
  (h/seed-ticket! (:store srv) {:ticket (random-uuid) :at (Instant/parse "2026-12-02T00:00:00Z") :title "second"})
  (sync-server/changed! (:root srv)))

(deftest a-write-during-the-wait-answers-at-once
  (let [srv (server)
        c (cursor srv)
        f (future (timed #(ask srv (str "/v1/changes?since=" c "&wait=30"))))]
    (Thread/sleep 300)
    (is (not (realized? f)) "nothing changed, so the request waits")
    (write! srv)
    (let [[r ms] (deref f 5000 [nil 5000])]
      (is (= 200 (:status r)))
      (is (< ms 1300) "the write woke it well before the wait ended")
      (let [m (message r)]
        (is (= 1 (count (get m "tickets"))))
        (is (not= c (get m "cursor")))))))

(deftest a-change-already-there-answers-without-waiting
  (let [srv (server)
        c (cursor srv)]
    (write! srv)
    (let [[r ms] (timed #(ask srv (str "/v1/changes?since=" c "&wait=30")))]
      (is (= 200 (:status r)))
      (is (< ms 1000))
      (is (= 1 (count (get (message r) "tickets")))))))

(deftest a-wait-that-ends-answers-empty-with-the-cursor
  (let [srv (server)
        c (cursor srv)
        [r ms] (timed #(ask srv (str "/v1/changes?since=" c "&wait=1")))]
    (is (= 200 (:status r)))
    (is (<= 950 ms 3000))
    (is (= {"cursor" c "tickets" []} (select-keys (message r) ["cursor" "tickets"])))))

(deftest the-wait-is-cut-to-the-stores-cap
  (let [srv (server {:changes/wait-seconds 1})
        c (cursor srv)
        [r ms] (timed #(ask srv (str "/v1/changes?since=" c "&wait=3600")))]
    (is (= 200 (:status r)))
    (is (< ms 3000))))

(deftest an-unknown-cursor-is-refused-at-once
  (let [srv (server)
        [r ms] (timed #(ask srv "/v1/changes?since=0000beef.0&wait=30"))]
    (is (= 410 (:status r)))
    (is (< ms 1000))))

(deftest a-wait-that-is-no-number-is-malformed
  (let [srv (server)]
    (is (= 400 (:status (ask srv (str "/v1/changes?since=" (cursor srv) "&wait=soon")))))))

(deftest an-actor-beyond-its-waits-is-refused
  (let [srv (server {:actor/waits 2})
        c (cursor srv)
        path (str "/v1/changes?since=" c "&wait=30")
        waiting [(future (ask srv path)) (future (ask srv path))]]
    (Thread/sleep 300)
    (testing "a third waiting request"
      (let [r (ask srv path)]
        (is (= 429 (:status r)))
        (is (= "1" (get-in r [:headers "Retry-After"])))
        (is (= "limit/actor-waits" (get (message r) "error")))))
    (testing "a request that does not wait still answers"
      (is (= 200 (:status (ask srv (str "/v1/changes?since=" c))))))
    (write! srv)
    (is (= [200 200] (mapv #(:status (deref % 5000 nil)) waiting)))
    (testing "the answered requests gave their places back"
      (let [f (future (ask srv (str "/v1/changes?since=" (cursor srv) "&wait=1")))]
        (is (= 200 (:status (deref f 5000 nil))))))))
