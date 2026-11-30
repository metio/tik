;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.mcp-http-test
  "tik's MCP server on /mcp: the guard, the legacy sessions, and the
  notifications of a request answered as one event stream."
  (:require [briko.skill-manifest :as sm]
            [cheshire.core :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [tik.mcp :as mcp]))

(def ^:private config {:token "0123456789abcdef0123456789abcdef" :port 7777})

(defn- endpoint
  "/mcp of a store whose CLI runs answer `answer`."
  [answer]
  (mcp/http-endpoint config {:sign (constantly (sm/unsigned "test")) :run (constantly answer)}))

(def ^:private board (delay (endpoint {:exit 0 :out "[]" :err ""})))

(defn- post
  "The response of handler, the board's /mcp by default, to a POST of body with the bearer token and headers."
  ([body] (post @board body nil))
  ([body headers] (post @board body headers))
  ([handler body headers]
   (handler {:request-method :post
             :headers (merge {"authorization" (str "Bearer " (:token config))} headers)
             :body body})))

(defn- initialize!
  "The session id `handler` mints for a legacy initialize."
  [handler]
  (get-in (post handler "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}" nil)
          [:headers "Mcp-Session-Id"]))

(deftest initialize-answers-in-the-clients-revision-and-opens-a-session
  (let [{:keys [status body headers]} (post "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}")]
    (is (= 200 status))
    (is (str/includes? body "\"protocolVersion\":\"2025-06-18\""))
    (is (string? (get headers "Mcp-Session-Id")))))

(deftest a-notification-is-accepted-without-a-body
  (let [sid (initialize! @board)
        {:keys [status body]} (post "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}" {"mcp-session-id" sid})]
    (is (= 202 status))
    (is (= "" body))))

(deftest tools-are-listed-in-a-session
  (let [sid (initialize! @board)]
    (is (str/includes? (:body (post "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}" {"mcp-session-id" sid}))
                       "tik_explain"))))

(deftest the-bearer-token-is-required
  (let [body "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}"]
    (is (= 401 (:status (post body {"authorization" nil}))))
    (is (= 401 (:status (post body {"authorization" "Bearer wrong"}))))))

(deftest a-foreign-origin-is-refused
  (let [sid (initialize! @board)
        body "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}"]
    (is (= 403 (:status (post body {"origin" "http://evil.example" "mcp-session-id" sid}))))
    (is (= 200 (:status (post body {"origin" "http://127.0.0.1:7777" "mcp-session-id" sid}))))))

(deftest get-and-delete-follow-the-session
  (let [sid (initialize! @board)
        send (fn [method headers] (:status (@board {:request-method method
                                                    :headers (merge {"authorization" (str "Bearer " (:token config))} headers)})))]
    (is (= 405 (send :get {"mcp-session-id" sid})) "no stream of server notifications is offered")
    (is (= 204 (send :delete {"mcp-session-id" sid})) "DELETE ends the session")
    (is (= 404 (:status (post "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}" {"mcp-session-id" sid})))
        "and it answers 404 afterwards")))

(deftest unreadable-input-answers-a-parse-error
  (is (str/includes? (:body (post "not json")) "-32700")))

(deftest a-request-that-logs-is-answered-as-one-event-stream
  (let [handler (endpoint {:exit 1 :out "" :err "refused"})
        sid (initialize! handler)
        session {"mcp-session-id" sid "accept" "application/json, text/event-stream"}
        _ (post handler "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"logging/setLevel\",\"params\":{\"level\":\"info\"}}" session)
        {:keys [status headers body]} (post handler "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"tik_actions\",\"arguments\":{\"ticket\":\"t\"}}}" session)
        events (mapv #(json/parse-string (subs % (count "data: "))) (remove str/blank? (str/split body #"\n\n")))]
    (is (= 200 status))
    (is (= "text/event-stream" (get headers "Content-Type")))
    (is (= ["notifications/message" nil] (mapv #(get % "method") events)) "the log message, then the response")
    (is (true? (get-in (last events) ["result" "isError"])))))

(defn- gated-run
  "A :run that waits until `gate` is delivered or the request is
  cancelled, counting the runs that began in `started`."
  [gate started]
  (fn [_argv cancelled?]
    (swap! started inc)
    (loop []
      (cond (realized? gate) {:exit 0 :out "released" :err ""}
            (cancelled?) :cancelled
            :else (do (Thread/sleep 2) (recur))))))

(defn- await-count
  "Waits up to two seconds until @a is n; @a."
  [a n]
  (loop [i 0] (if (or (= n @a) (< 400 i)) @a (do (Thread/sleep 5) (recur (inc i))))))

(def ^:private modern-call
  (str "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"tik_actions\","
       "\"arguments\":{\"ticket\":\"t\"},\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
       "\"io.modelcontextprotocol/clientCapabilities\":{}}}}"))

(def ^:private modern-headers
  {"mcp-protocol-version" "2026-07-28" "mcp-method" "tools/call" "mcp-name" "tik_actions"})

(deftest two-clients-may-send-the-same-id-at-once
  (let [gate (promise)
        started (atom 0)
        handler (mcp/http-endpoint config {:sign (constantly (sm/unsigned "test")) :run (gated-run gate started)})
        a (future (post handler modern-call modern-headers))
        b (future (post handler modern-call modern-headers))]
    (is (= 2 (await-count started 2)) "both run at once, neither refused as a duplicate")
    (deliver gate true)
    (doseq [f [a b]]
      (let [{:keys [status body]} (deref f 5000 {:status ::timeout})]
        (is (= 200 status))
        (is (= "released" (get-in (json/parse-string body) ["result" "content" 0 "text"])))))))

(deftest a-legacy-session-cancels-its-own-request
  (let [gate (promise)
        started (atom 0)
        handler (mcp/http-endpoint config {:sign (constantly (sm/unsigned "test")) :run (gated-run gate started)})
        sid (initialize! handler)
        session {"mcp-session-id" sid "mcp-protocol-version" "2025-11-25"}
        call (future (post handler "{\"jsonrpc\":\"2.0\",\"id\":\"w\",\"method\":\"tools/call\",\"params\":{\"name\":\"tik_actions\",\"arguments\":{\"ticket\":\"t\"}}}" session))]
    (is (= 1 (await-count started 1)))
    (is (= 202 (:status (post handler "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":\"w\"}}" session))))
    (let [{:keys [status body]} (deref call 5000 {:status ::timeout})]
      (is (not= ::timeout status) "the cancelled request is answered without the gate")
      (is (not (str/includes? (str body) "released"))))
    (deliver gate true)))

(deftest a-token-outside-rfc-6750-is-refused-when-the-endpoint-is-built
  (is (thrown? clojure.lang.ExceptionInfo (mcp/http-endpoint {:token "short" :port 7777})))
  (is (thrown? clojure.lang.ExceptionInfo (mcp/http-endpoint {:token (str/join (repeat 32 "ü")) :port 7777}))))
