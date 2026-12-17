;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.http-jetty-test
  "The Jetty front end of tik-server (ADR 0056), started in process on a
  loopback port and spoken to over raw sockets, because most of what it
  must refuse is something a client library will not send."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.http-front :as front]
            [tik.http-jetty :as jetty])
  (:import (java.io ByteArrayOutputStream IOException InputStream)
           (java.net InetAddress ServerSocket Socket SocketTimeoutException)))

(defn- free-port
  "A loopback port nothing listens on."
  []
  (with-open [s (ServerSocket. 0 1 (InetAddress/getLoopbackAddress))]
    (.getLocalPort s)))

(defn- with-front
  "Serve the Ring `handler` through the Jetty front end with `opts` and
  call (f port), stopping the server afterwards."
  ([handler f] (with-front handler {} f))
  ([handler opts f]
   (let [port (free-port)
         stop (jetty/run-server handler (merge {:host "127.0.0.1" :port port} opts))]
     (try (f port) (finally (stop))))))

(defn- connect
  "A socket to `port` whose reads give up after `timeout-ms`."
  ^Socket [port timeout-ms]
  (doto (Socket. "127.0.0.1" (int port)) (.setSoTimeout (int timeout-ms))))

(defn- send!
  "Write `raw` to `s`; false once the server closed it."
  [^Socket s ^String raw]
  (try (doto (.getOutputStream s) (.write (.getBytes raw "ISO-8859-1")) (.flush)) true
       (catch IOException _ false)))

(defn- read-answer
  "What `s` answers until the server closes it or a read times out:
  {:text :closed?}."
  [^Socket s]
  (let [in (.getInputStream s) out (ByteArrayOutputStream.) buf (byte-array 8192)]
    (loop []
      (let [r (try (.read in buf) (catch SocketTimeoutException _ :timeout) (catch IOException _ -1))]
        (cond (= r :timeout) {:text (.toString out "ISO-8859-1") :closed? false}
              (neg? (long r)) {:text (.toString out "ISO-8859-1") :closed? true}
              :else (do (.write out buf 0 (int r)) (recur)))))))

(defn- exchange
  "Send `raw` on a fresh connection to `port`; the answers' statuses and
  the whole text."
  [port raw]
  (with-open [s (connect port 10000)]
    (send! s raw)
    (let [{:keys [text]} (read-answer s)]
      {:statuses (mapv #(parse-long (second %)) (re-seq #"HTTP/1\.1 (\d{3})" text)) :text text})))

(defn- head
  "A request head for `method` `path` with the fields `headers`."
  [method path headers]
  (str method " " path " HTTP/1.1\r\nHost: localhost\r\n"
       (str/join (for [[k v] headers] (str k ": " v "\r\n")))
       "\r\n"))

(defn- counting
  "A handler that reads the whole body, allowing `allow` bytes first when
  given, and answers how many it read; a failed read answers 500, as
  tik's handlers do."
  [allow]
  (fn [request]
    (when allow (front/allow-body! request allow))
    (try {:status 200 :body (str "read " (count (.readAllBytes ^InputStream (:body request))))}
         (catch Exception e {:status 500 :body (str "failed " (ex-message e))}))))

(deftest a-request-becomes-a-ring-request
  (let [seen (atom nil)]
    (with-front (fn [r] (reset! seen (dissoc r :body ::front/allow-body!))
                  {:status 201 :headers {"X-One" "1" "Set-Cookie" ["a=1" "b=2"]} :body (.getBytes "made")})
      (fn [port]
        (let [{:keys [statuses text]} (exchange port (head "POST" "/s/t/v1/blob/a%2Bb?x=1&y=2"
                                                           [["X-Twice" "a"] ["X-Twice" "b"]
                                                            ["Content-Length" "0"] ["Connection" "close"]]))]
          (is (= [201] statuses))
          (is (str/includes? text "made"))
          (is (re-find #"(?i)set-cookie: a=1" text))
          (is (re-find #"(?i)set-cookie: b=2" text)))
        (is (= :post (:request-method @seen)))
        (is (= "/s/t/v1/blob/a%2Bb" (:uri @seen)) "the path stays as it was sent")
        (is (= "x=1&y=2" (:query-string @seen)))
        (is (= "a,b" (get-in @seen [:headers "x-twice"])))
        (is (= "localhost" (get-in @seen [:headers "host"])))))))

(deftest response-bodies-of-every-ring-type-are-written
  (doseq [[what body] [["a string" "hello"] ["bytes" (.getBytes "hello")]
                       ["a stream" (java.io.ByteArrayInputStream. (.getBytes "hello"))]
                       ["a seq" ["he" "llo"]]]]
    (testing what
      (with-front (constantly {:status 200 :body body})
        (fn [port]
          (let [{:keys [statuses text]} (exchange port (head "GET" "/" [["Connection" "close"]]))]
            (is (= [200] statuses))
            (is (str/ends-with? text "hello"))))))))

(deftest a-body-starts-at-the-small-limit
  (with-front (counting nil)
    (fn [port]
      (testing "a body within the limit is read"
        (let [body (str/join (repeat front/unauthenticated-body-bytes "a"))]
          (is (= [200] (:statuses (exchange port (str (head "POST" "/" [["Content-Length" (str (count body))]
                                                                        ["Connection" "close"]])
                                                      body)))))))
      (testing "one byte more is 413, though the handler caught the failed read"
        (let [body (str/join (repeat (inc front/unauthenticated-body-bytes) "a"))]
          (is (= [413] (:statuses (exchange port (str (head "POST" "/" [["Content-Length" (str (count body))]
                                                                        ["Connection" "close"]])
                                                      body)))))))
      (testing "a chunked body past the limit is 413 and the rest is never read"
        (with-open [s (connect port 10000)]
          (send! s (head "POST" "/" [["Transfer-Encoding" "chunked"]]))
          (let [chunk (str "10000\r\n" (str/join (repeat 65536 "a")) "\r\n")
                sent (loop [n 0] (if (and (< n 512) (send! s chunk)) (recur (inc n)) n))
                {:keys [text]} (read-answer s)]
            (is (str/starts-with? text "HTTP/1.1 413"))
            (is (< sent 512) "the server closed the connection instead of reading on")))))))

(deftest a-handler-raises-the-limit-once-the-credentials-hold
  (with-front (counting (* 2 1024 1024))
    (fn [port]
      (let [body (str/join (repeat (* 1024 1024) "a"))
            {:keys [statuses text]} (exchange port (str (head "POST" "/" [["Content-Length" (str (count body))]
                                                                          ["Connection" "close"]])
                                                        body))]
        (is (= [200] statuses))
        (is (str/includes? text (str "read " (* 1024 1024)))))
      (testing "a declared length past the raised limit is 413 before any of the body is sent"
        (with-open [s (connect port 10000)]
          (send! s (head "POST" "/" [["Content-Length" (str (inc (* 2 1024 1024)))]]))
          (is (str/starts-with? (:text (read-answer s)) "HTTP/1.1 413")))))))

(deftest a-handler-that-refuses-reads-nothing
  (let [called (atom 0)]
    (with-front (fn [_] (swap! called inc) {:status 401 :body "no\n"})
      (fn [port]
        (testing "a declared length past the small limit gets the handler's answer, unread"
          (with-open [s (connect port 10000)]
            (send! s (head "POST" "/" [["Content-Length" (str (* 9 1024 1024))]]))
            (is (str/starts-with? (:text (read-answer s)) "HTTP/1.1 401"))))
        (testing "a declared length past any limit never reaches the handler"
          (reset! called 0)
          (with-open [s (connect port 10000)]
            (send! s (head "POST" "/" [["Content-Length" (str (inc front/max-body-bytes))]]))
            (is (str/starts-with? (:text (read-answer s)) "HTTP/1.1 413")))
          (is (zero? @called)))))))

(deftest the-parser-refuses-what-it-must
  (with-front (constantly {:status 200 :body "ok"})
    (fn [port]
      (testing "a head past the header limit is 431"
        (let [fields (for [i (range 400)] [(str "X-F" i) (str/join (repeat 60 "a"))])]
          (is (= [431] (:statuses (exchange port (head "GET" "/" (conj (vec fields) ["Connection" "close"]))))))))
      (testing "a request line in a trailer section is not a second request"
        (let [{:keys [statuses]} (exchange port (str (head "POST" "/" [["Transfer-Encoding" "chunked"]
                                                                       ["Connection" "close"]])
                                                     "2\r\nab\r\n0\r\nGET /smuggled HTTP/1.1\r\nHost: localhost\r\n\r\n"))]
          (is (<= (count statuses) 1) (pr-str statuses))
          (is (not= [200 200] statuses))))
      (testing "pipelined requests are answered in order, the last closing"
        (is (= [200 200] (:statuses (exchange port (str (head "POST" "/" [["Transfer-Encoding" "chunked"]])
                                                        "2\r\nab\r\n0\r\n\r\n"
                                                        (head "GET" "/" [["Connection" "close"]]))))))))))

(deftest silent-and-slow-clients-are-dropped
  (with-front (counting 100000) {:idle-ms 1500 :rate-grace 1000}
    (fn [port]
      (testing "a connection that sends nothing more is closed after the idle timeout"
        (with-open [s (connect port 10000)]
          (send! s "GET / HTTP/1.1\r\n")
          (let [t0 (System/nanoTime)
                {:keys [closed?]} (read-answer s)]
            (is closed?)
            (is (< (- (System/nanoTime) t0) 8e9)))))
      (testing "a fast body is read whole"
        (let [body (str/join (repeat 90000 "a"))]
          (is (= [200] (:statuses (exchange port (str (head "POST" "/" [["Content-Length" (str (count body))]
                                                                        ["Connection" "close"]])
                                                      body)))))))
      (testing "a body below the minimum data rate is 408, though a fast one was read before it"
        (with-open [s (connect port 10000)]
          (send! s (head "POST" "/" [["Content-Length" "100000"]]))
          (let [refused? (loop [i 0]
                           (cond (> i 10) false
                                 ;; an answer waiting, or the connection reset
                                 (or (try (pos? (.available (.getInputStream s)))
                                          (catch IOException _ true))
                                     (not (send! s "a"))) true
                                 :else (do (Thread/sleep 500) (recur (inc i)))))]
            (is refused? "the server answered before the body was complete")
            (is (str/starts-with? (:text (read-answer s)) "HTTP/1.1 408")))))
      (testing "other clients are answered meanwhile"
        (let [socks (vec (keep (fn [_] (try (doto (connect port 10000) (send! "GET / HTTP/1.1\r\n"))
                                            (catch IOException _ nil)))
                               (range 200)))]
          (is (< 100 (count socks)) "most connections were accepted")
          (try
            (is (= [200] (:statuses (exchange port (head "POST" "/" [["Content-Length" "0"] ["Connection" "close"]])))))
            (finally (run! #(.close ^Socket %) socks))))))))

(deftest a-body-framed-wrongly-is-400-whatever-the-handler-made-of-it
  (with-front (counting nil)
    (fn [port]
      (testing "a request line in the trailer section of a body the handler reads"
        (is (= [400] (:statuses (exchange port (str (head "POST" "/" [["Transfer-Encoding" "chunked"]
                                                                      ["Connection" "close"]])
                                                    "2\r\nab\r\n0\r\nGET /smuggled HTTP/1.1\r\nHost: localhost\r\n\r\n"))))))
      (testing "a chunk size that is not hexadecimal"
        (is (= [400] (:statuses (exchange port (str (head "POST" "/" [["Transfer-Encoding" "chunked"]
                                                                      ["Connection" "close"]])
                                                    "zz\r\nab\r\n0\r\n\r\n")))))))))
