;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.hold-test
  "GET v1/waiting on Jetty: a request is held while a role's list keeps
  its digest and answered when anything changes it (ADR 0064)."
  (:require [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.derivation-cache :as dc]
            [tik.hold :as hold]
            [tik.http-front :as front]
            [tik.waiting-fixture :as wf])
  (:import (java.net.http HttpTimeoutException)
           (java.time Duration Instant)))

(use-fixtures :each (fn [f] (dc/clear!) (f) (dc/clear!)))

(defn- held
  "Ask for `role` holding its current digest, run `change` once the
  request waits: [ms-after-the-change answer]."
  [srv role secs change]
  (Thread/sleep 800) ; so no look from before the last write is reused
  (let [digest (:digest (:data (wf/waiting srv role)))
        answer (future (wf/waiting srv role (str "known=" digest) (str "wait=" secs)))]
    (Thread/sleep 400)
    (is (not (realized? answer)) "held while nothing changed")
    (change)
    (wf/timed #(deref answer))))

(defn- titles [r] (mapv :title (:tickets (:data r))))

(deftest a-list-is-answered-at-once-unless-its-digest-is-known
  (wf/with-server
    (fn [srv]
      (let [id (wf/mint! (:root srv) "one")
            {:keys [status body data]} (wf/waiting srv "verifier")]
        (is (= 200 status))
        (is (= ["one"] (mapv :title (:tickets data))))
        (is (= [(str id)] (map #(get % "ticket") (get body "receipts"))))
        (testing "another digest and no wait answer at once"
          (is (= data (:data (wf/waiting srv "verifier" (str "known=" (:digest (:data (wf/waiting srv "maintainer")))) "wait=20"))))
          (is (= {:role :verifier :digest (:digest data) :unchanged true}
                 (:data (wf/waiting srv "verifier" (str "known=" (:digest data)))))))
        (testing "an unchanged list is held to the end of the wait"
          (let [[ms r] (wf/timed #(wf/waiting srv "verifier" (str "known=" (:digest data)) "wait=1"))]
            (is (<= 1000 ms 4000))
            (is (true? (:unchanged (:data r))))))
        (testing "without Jetty no thread waits"
          (with-redefs [front/jetty? (constantly false)]
            (is (> 1000 (first (wf/timed #(wf/waiting srv "verifier" (str "known=" (:digest data)) "wait=5")))))))
        (testing "what the request cannot mean is refused"
          (doseq [[q error] {"role=nobody" "read/unknown-role" "" "read/malformed" "role=a%20b" "read/malformed"
                             "role=verifier&wait=-1" "read/malformed" "role=verifier&known=x" "read/malformed"}
                  :let [r (wf/ask srv "vera" (str "waiting?" q))]]
            (is (= [400 error] [(:status r) (get (:body r) "error")]) q)))
        (is (= [] (titles (wf/waiting srv "idle"))) "a role a definition names may have no work")))))

(deftest every-kind-of-change-answers-a-held-request
  (with-redefs [hold/interval-ms 700 hold/early-ms 100]
    (wf/with-server
      (fn [{:keys [root] :as srv}]
        (let [t (wf/mint! root "one")]
          (testing "a submit through the server, before the next look is due"
            (with-redefs [hold/interval-ms 20000]
              (let [[ms r] (held srv "maintainer" 20 #(is (= 200 (:status (wf/submit! srv t "vera" [:asked] true)))))]
                (is (= ["one"] (titles r)))
                (is (> 3000 ms)))))
          (testing "a write past the server"
            (is (= ["one"] (titles (second (held srv "verifier" 20 #(wf/put! root t "mona" [:asked] false)))))))
          (testing "a new ticket"
            (is (some #{"two"} (titles (second (held srv "verifier" 20 #(wf/mint! root "two")))))))
          (testing "a time guard that passes"
            (let [at (.plusMillis (.minus (Instant/now) (Duration/ofHours 1)) 5000)]
              (wf/mint! root "aging" {:at at})
              (is (some #{"aging"} (titles (second (held srv "maintainer" 20 (constantly nil))))))))
          (testing "an upstream that settles"
            (let [up (wf/mint! root "up")]
              (wf/put! root t "vera" [:link :depends-on] (str up))
              (Thread/sleep 800)
              (let [row (fn [r] (:blocked-by (first (filter #(= t (:id %)) (:tickets (:data r))))))]
                (is (= [(str up)] (row (wf/waiting srv "verifier"))))
                (is (= [] (row (second (held srv "verifier" 20 #(wf/put! root up "vera" [:done] true))))))))))))))

(deftest a-write-that-changes-no-row-answers-nobody
  (with-redefs [hold/interval-ms 300 hold/early-ms 50]
    (wf/with-server
      (fn [{:keys [root] :as srv}]
        (let [t (wf/mint! root "one")
              [ms r] (held srv "verifier" 3 #(wf/submit! srv t "mona" [:unread] 1))]
          (is (true? (:unchanged (:data r))))
          (is (<= 1000 ms)))))))

(deftest the-role-register-decides-who-may-act
  (with-redefs [hold/interval-ms 300]
    (wf/with-server
      (fn [{:keys [root] :as srv}]
        (let [t (wf/mint! root "one")]
          (wf/put! root t "mona" [:done] true)
          (is (= ["one"] (titles (wf/waiting srv "verifier"))))
          (is (= [] (titles (second (held srv "verifier" 20
                                          #(wf/put-roles! root {:verifier ["vera" "mona"] :maintainer []})))))
              "mona's signature counts once she is a verifier, and the ticket settles"))))))

(deftest held-requests-share-one-look
  (with-redefs [hold/interval-ms 500]
    (wf/with-server
      (fn [{:keys [root other] :as srv}]
        (wf/mint! root "one")
        (wf/mint! other "elsewhere")
        (let [passes (atom 0) real dc/records
              digest (:digest (:data (wf/waiting srv "verifier")))
              known (str "known=" digest)]
          (with-redefs [dc/records (fn [& args] (swap! passes inc) (apply real args))]
            (let [rs (doall (repeatedly 10 #(future (wf/waiting srv "verifier" known "wait=2"))))]
              (is (every? #(:unchanged (:data (deref %))) rs))
              (is (<= 2 @passes 6) "one pass per interval, not one per request"))
            (Thread/sleep 600)
            (reset! passes 0)
            (Thread/sleep 1200)
            (is (zero? @passes) "nobody waits, nothing looks"))
          (is (= ["elsewhere"] (titles (wf/ask srv "vera" "waiting?role=verifier" {:store "u"})))
              "another store of the server has looks of its own")
          (testing "a look that fails answers 500 and the next one works"
            (Thread/sleep 600)
            (with-redefs [dc/records (fn [& _] (throw (ex-info "boom" {})))]
              (is (= 500 (:status (wf/waiting srv "verifier")))))
            (is (= ["one"] (titles (wf/waiting srv "verifier"))))))))))

(deftest a-list-asked-for-after-a-submit-contains-it
  (wf/with-server
    (fn [{:keys [root] :as srv}]
      (let [t (wf/mint! root "one")]
        (is (= [] (titles (wf/waiting srv "maintainer"))))
        (wf/submit! srv t "vera" [:asked] true)
        (is (= ["one"] (titles (wf/waiting srv "maintainer"))))))))

(deftest a-server-without-records-says-so-and-goes-on-deriving
  (wf/with-server
    (fn [{:keys [root] :as srv}]
      (wf/mint! root "one")
      (let [gate (promise) real dc/records]
        (with-redefs [hold/hold-ms-max 500
                      dc/records (fn [& args] (deref gate) (apply real args))]
          (let [r (wf/waiting srv "verifier")]
            (is (= [503 "read/warming" "5"] [(:status r) (get (:body r) "error") (:retry r)])))
          (deliver gate true)
          (is (= ["one"] (titles (wf/waiting srv "verifier")))))))))

(deftest an-actor-holds-only-so-many-requests
  (with-redefs [hold/interval-ms 300]
    (wf/with-server {:actor/held 2}
      (fn [{:keys [root] :as srv}]
        (wf/mint! root "one")
        (let [q (str "waiting?role=verifier&wait=2&known=" (:digest (:data (wf/waiting srv "verifier"))))
              two (doall (repeatedly 2 #(future (wf/ask srv "vera" q))))]
          (Thread/sleep 500)
          (let [r (wf/ask srv "vera" q)]
            (is (= [429 "limit/actor-held" "5"] [(:status r) (get (:body r) "error") (:retry r)])))
          (is (= 200 (:status (wf/ask srv "mona" q))) "another actor has places of its own")
          (run! deref two)
          (is (= 200 (:status (wf/ask srv "vera" q))) "a wait that ended gave its place back")
          (testing "so does one whose client left"
            (run! deref (doall (repeatedly 2 #(future (is (thrown? HttpTimeoutException (wf/ask srv "vera" q {:secs 1})))))))
            (Thread/sleep 2000)
            (is (= 200 (:status (wf/ask srv "vera" q)))))
          (testing "so does one that failed"
            (let [real dc/records n (atom 0)]
              (with-redefs [dc/records (fn [& args] (if (< 1 (swap! n inc)) (throw (ex-info "boom" {})) (apply real args)))]
                (Thread/sleep 400)
                (is (= 500 (:status (wf/ask srv "vera" q))))))
            (is (= [200 200] (map (comp :status deref) (doall (repeatedly 2 #(future (wf/ask srv "vera" q)))))))))))))

(deftest a-held-request-does-not-keep-a-server-from-stopping
  (wf/with-server
    (fn [{:keys [root stop] :as srv}]
      (wf/mint! root "one")
      (let [known (str "known=" (:digest (:data (wf/waiting srv "verifier"))))
            r (future (try (wf/waiting srv "verifier" known "wait=3") (catch Exception _ :cut)))]
        (Thread/sleep 400)
        (is (> 4000 (first (wf/timed stop))) "at most the wait longer than without it")
        (is (some? (deref r 5000 nil)))
        ;; the handler outlives its connection and looks until its wait
        ;; ends, which another test must not count
        (Thread/sleep 3000)))))
