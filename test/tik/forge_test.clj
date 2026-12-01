;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.forge-test
  "The forge JSON getter and JSON-RPC caller through briko.http.fake and
  against loopback sockets: transient server errors are repeated,
  anything else fails at once, and an RPC error member becomes an
  ex-info."
  (:require [briko.http.fake :as fake]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.forge :as forge]
            [tik.loopback-http :as lh])
  (:import (java.nio.charset StandardCharsets)))

(def ^:private base "https://forge.example.org")

(defn- in-turn
  "A fake transport answering successive requests with `statuses` (the
  last one repeats), each with `body`."
  [statuses body]
  (fake/transport [] {:unmatched (apply fake/in-turn (mapv (fn [s] {:status s :body body}) statuses))}))

(defn- outcome
  "The value of (f) or the ex-info it throws."
  [f]
  (try (f) (catch clojure.lang.ExceptionInfo e e)))

(defn- get-with
  "[result-or-exception requests clock] of a GET of /runs through a fake
  answering `statuses`."
  [statuses]
  (let [t (in-turn statuses "{\"ok\":true}")
        clock (fake/clock)
        get-json (forge/json-getter "Test API" base {} {:transport t :clock clock})]
    [(outcome #(get-json "/runs" {})) (fake/calls t) clock]))

(deftest a-transient-server-error-is-repeated-until-it-answers
  (let [[result calls clock] (get-with [502 500 200])]
    (is (= {:ok true} result))
    (is (= 3 (count calls)))
    (is (= [2000 10000] (fake/sleeps clock)) "after the pauses, waited on the clock")))

(deftest a-server-error-that-persists-fails-after-the-repeats
  (let [[result calls] (get-with [503])]
    (is (= {:reason :forge/http :status 503 :path "/runs"} (ex-data result)))
    (is (= 3 (count calls)))))

(deftest a-rate-limit-is-repeated-after-the-wait-the-server-asks-for
  (let [t (fake/transport [] {:unmatched (fake/in-turn {:status 429 :headers {"Retry-After" "30"}} {:body "{}"})})
        clock (fake/clock)]
    (is (= {} ((forge/json-getter "Test API" base {} {:transport t :clock clock}) "/runs" {})))
    (is (= [30000] (fake/sleeps clock)))))

(deftest a-client-error-is-not-repeated
  (let [[result calls] (get-with [404])]
    (is (= 404 (:status (ex-data result))))
    (is (= :forge/http (:reason (ex-data result))))
    (is (= 1 (count calls)))))

(defn- rpc-with
  "[result-or-exception request-bodies] of (f call) for a JSON-RPC call
  through a fake answering every request with `status` and `reply`."
  [status reply f]
  (let [t (fake/transport [] {:unmatched {:status status :body reply}})
        call (forge/json-rpc-caller "Test RPC" (str base "/jsonrpc") {:transport t :clock (fake/clock)})]
    [(outcome #(f call)) (mapv #(String. ^bytes (:body %) StandardCharsets/UTF_8) (fake/calls t))]))

(deftest a-json-rpc-call-sends-service-method-and-args
  (let [[result [body]] (rpc-with 200 "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":45}"
                                  #(% "common" "login" "db" "u" "p"))]
    (is (= 45 result))
    (is (re-find #"\"service\":\"common\"" body))
    (is (re-find #"\"args\":\[\"db\",\"u\",\"p\"\]" body))))

(deftest a-json-rpc-call-without-arguments-sends-an-empty-args-list
  (let [[result [body]] (rpc-with 200 "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"
                                  #(% "common" "version"))]
    (is (= {} result))
    (is (re-find #"\"args\":\[\]" body) "Odoo spreads args into the method, so null would fail")))

(deftest a-json-rpc-error-is-an-ex-info-with-its-message
  (let [[result] (rpc-with 200 (str "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":"
                                    "{\"message\":\"Odoo Server Error\","
                                    "\"data\":{\"message\":\"Access denied\"}}}")
                           #(% "object" "execute_kw"))]
    (is (= :forge/rpc (:reason (ex-data result))))
    (is (re-find #"Access denied" (ex-message result)))))

(deftest a-json-rpc-server-error-that-persists-fails-after-the-repeats
  (let [[result seen] (rpc-with 502 "bad gateway" #(% "object" "execute_kw"))]
    (is (= 502 (:status (ex-data result))))
    (is (= :forge/http (:reason (ex-data result))))
    (is (= 3 (count seen)) "a read-only call is repeated")))

(deftest a-json-rpc-answer-that-is-no-object-is-not-json-rpc
  (let [[result] (rpc-with 200 "[1]" #(% "common" "version"))]
    (is (= {:reason :forge/json :method "version"} (ex-data result)))))

(defn- closed-port
  "A loopback port nothing listens on."
  []
  (with-open [s (java.net.ServerSocket. 0 1 (java.net.InetAddress/getLoopbackAddress))]
    (.getLocalPort s)))

(defn- with-non-tls-server
  "Calls `f` with the port of a loopback server that answers every
  connection with plain text, so a TLS client fails its handshake."
  [f]
  (let [ss (java.net.ServerSocket. 0 50 (java.net.InetAddress/getLoopbackAddress))
        worker (future
                 (try
                   (loop []
                     (with-open [c (.accept ss)]
                       (doto (.getOutputStream c)
                         (.write (.getBytes "this is not TLS\r\n" StandardCharsets/US_ASCII))
                         (.flush)))
                     (recur))
                   (catch java.io.IOException _ nil)))]
    (try (f (.getLocalPort ss))
         (finally (.close ss) (future-cancel worker)))))

(defn- attempt
  "The ex-info (f) throws, or nil."
  [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e e)))

(deftest a-refused-connection-is-an-ex-info-naming-the-api-and-address
  (let [port (closed-port)
        e (attempt #((forge/json-getter "Test API" (str "http://127.0.0.1:" port) {}) "/runs" {}))]
    (is (= :forge/unreachable (:reason (ex-data e))))
    (is (= (str "Test API unreachable at http://127.0.0.1:" port ": ConnectException")
           (ex-message e))
        "the class names the cause even when the exception carries no message")
    (is (instance? java.net.ConnectException (ex-cause e)))))

(deftest a-refused-json-rpc-connection-is-an-ex-info-naming-the-api
  (let [port (closed-port)
        e (attempt #((forge/json-rpc-caller "Test RPC" (str "http://127.0.0.1:" port "/jsonrpc"))
                     "common" "version"))]
    (is (= :forge/unreachable (:reason (ex-data e))))
    (is (re-find #"^Test RPC unreachable at http://127\.0\.0\.1:\d+: ConnectException" (ex-message e)))))

(deftest a-failed-tls-handshake-is-an-ex-info-naming-the-api
  (with-non-tls-server
    (fn [port]
      (let [e (attempt #((forge/json-getter "Test API" (str "https://127.0.0.1:" port) {}) "/runs" {}))]
        (is (= :forge/unreachable (:reason (ex-data e))))
        (is (= (str "https://127.0.0.1:" port "/runs") (:url (ex-data e))))
        (is (instance? javax.net.ssl.SSLException (ex-cause e)))
        (is (re-find #"^Test API unreachable at https://127\.0\.0\.1:\d+: SSL" (ex-message e)))))))

;; ------------------------------------------------------------ bounds

(defn- runs-page
  "A page of `n` workflow runs of about 15 KB each, the size the GitHub
  API answered on 2026-11-28."
  [n]
  (str "{\"total_count\":" n ",\"workflow_runs\":["
       (str/join "," (for [i (range n)]
                       (str "{\"id\":" i ",\"head_commit\":{\"message\":\""
                            (str/join (repeat 15000 "m")) "\"}}")))
       "]}"))

(deftest a-page-of-the-measured-size-is-read
  (let [page (runs-page 140)]
    (is (< (* 2 1024 1024) (count page)) "larger than any page measured")
    (lh/with-server
      (constantly {:status 200 :body page})
      (fn [base _]
        (let [r ((forge/json-getter "Test API" base {}) "/runs" {})]
          (is (= 140 (count (:workflow_runs r))))
          (is (= 139 (:id (last (:workflow_runs r))))))))))

(deftest every-request-carries-the-user-agent-and-no-empty-header
  (lh/with-server
    (constantly {:status 200 :body "{}"})
    (fn [base seen]
      ((forge/json-getter "Test API" base {"Authorization" nil "X-Empty" "" "X-Key" "k"}) "/runs" {:page 2})
      (let [{:keys [headers query]} (first @seen)]
        (is (= "tik-bridge" (get headers "user-agent")))
        (is (= "k" (get headers "x-key")))
        (is (not (contains? headers "authorization")))
        (is (not (contains? headers "x-empty")))
        (is (= "page=2" query))))))

(deftest an-empty-success-body-reads-as-nil
  (lh/with-server
    (constantly {:status 200 :body ""})
    (fn [base _]
      (is (nil? ((forge/json-getter "Test API" base {}) "/runs" {}))))))

(deftest an-answer-larger-than-the-limit-is-refused
  (let [huge (byte-array (inc (* 16 1024 1024)) (byte 32))]
    (doseq [chunked? [false true]]
      (testing (if chunked? "of unannounced length" "with a Content-Length")
        (lh/with-server
          (constantly {:status 200 :chunked? chunked? :body huge})
          (fn [base _]
            (let [e (attempt #((forge/json-getter "Test API" base {}) "/runs" {}))]
              (is (= :forge/too-large (:reason (ex-data e))))
              (is (= (* 16 1024 1024) (:limit (ex-data e)))))))))))

(deftest a-document-that-names-a-key-twice-is-not-json
  (doseq [body ["{\"a\":1,\"a\":2}" "{\"a\":1} {\"b\":2}" "{\"a\":1e400}"]]
    (testing body
      (lh/with-server
        (constantly {:status 200 :body body})
        (fn [base _]
          (let [e (attempt #((forge/json-getter "Test API" base {}) "/runs" {}))]
            (is (= {:reason :forge/json :path "/runs"} (ex-data e)))))))))

(deftest a-json-rpc-request-escapes-hidden-characters-and-keeps-readable-text
  (let [[_ [body]] (rpc-with 200 "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1}"
                             #(% "object" "execute_kw" "Größe" "a\u202Eb"))]
    (is (str/includes? body "\"Größe\""))
    (is (str/includes? body "\"a\\u202Eb\""))))

;; ---------------------------------------------------------------- conditional

(def ^:private recorded
  (edn/read-string (slurp "test/tik/github_actions_recorded.edn")))

(defn- conditional-with
  "[answer-or-exception requests] of one conditional GET of /runs sending
  `etag`, through a fake answering `responses` in turn."
  [etag & responses]
  (let [t (fake/transport [] {:unmatched (apply fake/in-turn responses)})
        get-json? (forge/conditional-getter "Test API" base {} {:transport t :clock (fake/clock)})]
    [(outcome #(get-json? "/runs" {:per_page 100} etag)) (fake/calls t)]))

(deftest a-conditional-get-without-an-etag-sends-none-and-keeps-the-answers-etag
  (let [[answer [req]] (conditional-with nil (:runs-200 recorded))]
    (is (true? (:modified? answer)))
    (is (= "\"5a97138b8edd3a98203781dcd4088a4a0923fd7a75b8d7810447b1d06e2dddcb\"" (:etag answer)))
    (is (= {:remaining 3740 :reset 1796163794} (:rate answer)))
    (is (= 481 (get-in answer [:body :total_count])))
    (is (not-any? #(= "if-none-match" (str/lower-case (key %))) (:headers req)))))

(deftest a-304-to-the-etag-sent-is-unchanged-and-reads-no-body
  (let [etag (get-in recorded [:runs-304 :headers "etag"])
        [answer [req]] (conditional-with etag (:runs-304 recorded))]
    (is (= {:modified? false :etag etag :rate {:remaining 3736}} answer))
    (is (= etag (some #(when (= "if-none-match" (str/lower-case (key %))) (val %)) (:headers req))))))

(deftest a-304-to-a-request-without-an-etag-is-an-error
  (let [[answer calls] (conditional-with nil (:runs-304 recorded))]
    (is (= {:reason :forge/http :status 304 :path "/runs"} (ex-data answer)))
    (is (= 1 (count calls)))))

(deftest a-403-naming-a-wait-beyond-the-bound-is-a-rate-limit-refused-at-once
  (let [[answer calls] (conditional-with "\"e\"" {:status 403 :headers {"retry-after" "3600"}
                                                  :body "{\"message\":\"secondary rate limit\"}"})]
    (is (= 403 (:status (ex-data answer))))
    (is (true? (:rate-limited? (ex-data answer))))
    (is (= 3600000 (:wait-ms (ex-data answer))))
    (is (= 1 (count calls)) "a wait over briko's bound is not waited for")))

(deftest a-403-without-a-rate-limit-is-no-rate-limit
  (let [[answer] (conditional-with nil {:status 403 :body "{\"message\":\"Resource not accessible\"}"})]
    (is (= 403 (:status (ex-data answer))))
    (is (nil? (:rate-limited? (ex-data answer))))))

(deftest the-rate-reads-only-numeric-headers
  (is (= {} (forge/rate {})))
  (is (= {:remaining 0 :reset 5} (forge/rate {"x-ratelimit-remaining" ["0"] "x-ratelimit-reset" ["5"]})))
  (is (= {:reset 5} (forge/rate {"x-ratelimit-remaining" ["-1"] "x-ratelimit-reset" [" 5 "]}))))
