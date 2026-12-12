;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.body-gate-test
  "The gate in front of tik-server's HTTP server: a request body over the
  small limit is read only once the request's credentials hold, and a
  body over its limit is refused with 413 while it streams in. A backend
  on a Unix domain socket stands in for httpkit and answers how many
  body bytes reached it."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.body-gate :as gate]
            [tik.harness :as h])
  (:import (java.io ByteArrayOutputStream InputStream OutputStream)
           (java.net InetAddress Socket StandardProtocolFamily UnixDomainSocketAddress)
           (java.nio.channels Channels ServerSocketChannel SocketChannel)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)))

(def ^:private small 1024)

(def ^:private large (* 64 1024 1024))

(def ^:private mib (* 1024 1024))

(defn- read-line-crlf
  "The next CRLF-terminated line of `in`, without its end."
  ^String [^InputStream in]
  (let [out (ByteArrayOutputStream.)]
    (loop []
      (let [b (.read in)]
        (cond
          (neg? b) (when (pos? (.size out)) (.toString out "ISO-8859-1"))
          (= b 10) (str/replace (.toString out "ISO-8859-1") #"\r$" "")
          :else (do (.write out b) (recur)))))))

(defn- skip-fully
  "Read and drop `n` bytes of `in`."
  [^InputStream in ^long n]
  (loop [left n]
    (when (pos? left)
      (let [k (.skip in left)]
        (if (pos? k)
          (recur (- left k))
          (when-not (neg? (.read in)) (recur (dec left))))))))

(defn- backend-body-count
  "Read one request from `in` and count its body bytes, Content-Length or
  chunked."
  [^InputStream in]
  (let [head (loop [lines []]
               (let [l (read-line-crlf in)]
                 (if (str/blank? l) lines (recur (conj lines l)))))
        header (fn [n] (some #(when (str/starts-with? (str/lower-case %) (str n ":"))
                                (str/trim (subs % (inc (count n)))))
                             (rest head)))]
    {:head head
     :count (if (= "chunked" (some-> (header "transfer-encoding") str/lower-case))
              (loop [total 0]
                (let [size (Long/parseLong (first (str/split (read-line-crlf in) #";")) 16)]
                  (if (zero? size)
                    (do (read-line-crlf in) total)
                    (do (skip-fully in size) (read-line-crlf in) (recur (+ total size))))))
              (let [n (parse-long (or (header "content-length") "0"))]
                (skip-fully in n)
                n))}))

(defn- start-backend!
  "A backend on a Unix domain socket answering each request with the
  number of body bytes it read; {:address :requests :stop}."
  []
  (let [dir (Files/createTempDirectory (.toPath (h/temp-root!)) "gb" (make-array FileAttribute 0))
        address (UnixDomainSocketAddress/of (.resolve dir "s"))
        server (doto (ServerSocketChannel/open StandardProtocolFamily/UNIX) (.bind address))
        requests (atom [])]
    (future
      (try
        (loop []
          (let [ch (.accept server)]
            (future
              (with-open [^SocketChannel ch ch]
                (let [in (Channels/newInputStream ch)
                      out (Channels/newOutputStream ch)
                      {:keys [head] :as r} (backend-body-count in)
                      body (.getBytes (str (:count r)) StandardCharsets/UTF_8)]
                  (swap! requests conj r)
                  (.write out (.getBytes (str "HTTP/1.1 200 OK\r\nContent-Length: " (alength body)
                                              "\r\nConnection: close\r\nX-Head: " (count head) "\r\n\r\n")
                                         StandardCharsets/ISO_8859_1))
                  (.write out body)
                  (.flush out))))
            (recur)))
        (catch java.io.IOException _ nil)))
    {:address address :requests requests :stop #(.close server)}))

(defn- with-gate
  "Call `f` with the port of a gate in front of a fresh backend, and the
  backend; the gate takes a request as authenticated when its
  Authorization is `let-me-in`, and counts how often it asked."
  [f]
  (let [backend (start-backend!)
        asked (atom 0)
        stop (gate/start! {:host "127.0.0.1" :port 0 :backend (:address backend)
                           :small-limit small :large-limit large
                           :authenticated? (fn [request]
                                             (swap! asked inc)
                                             (= "let-me-in" (get-in request [:headers "authorization"])))})]
    (try (f (:port (meta stop)) backend asked)
         (finally (stop) ((:stop backend))))))

(defn- head-bytes
  "The bytes of a request head of `lines`."
  ^bytes [lines]
  (.getBytes (str (str/join "\r\n" lines) "\r\n\r\n") StandardCharsets/ISO_8859_1))

(defn- response
  "Status and body of the answer read from `in` to its end."
  [^InputStream in]
  (let [text (String. (.readAllBytes in) StandardCharsets/ISO_8859_1)
        [_ status] (re-find #"^HTTP/1\.1 (\d{3})" text)]
    {:status (some-> status parse-long)
     :body (second (str/split text #"\r\n\r\n" 2))
     :text text}))

(defn- exchange
  "Send the request `lines` and, unless nil, `body` to the gate on `port`;
  the answer. A body the gate stops reading is cut short quietly, as a
  client that reads the answer as soon as it comes would."
  [port lines body]
  (with-open [s (Socket. (InetAddress/getLoopbackAddress) (int port))]
    (.setSoTimeout s 30000)
    (let [^OutputStream out (.getOutputStream s)]
      (.write out (head-bytes lines))
      (.flush out)
      (when body
        (try
          (if (fn? body) (body out) (.write out ^bytes body))
          (.flush out)
          (catch java.io.IOException _ nil)))
      (response (.getInputStream s)))))

(defn- put-lines
  "The head lines of a PUT of `length` bytes, then `extra`."
  [length & extra]
  (into ["PUT /v1/blob/x HTTP/1.1" "Host: 127.0.0.1" (str "Content-Length: " length)] extra))

(deftest an-unauthenticated-body-over-the-small-limit-is-refused
  (with-gate
    (fn [port backend _]
      (testing "a 1 MiB body without credentials"
        (let [r (exchange port (put-lines mib) (byte-array mib))]
          (is (= 413 (:status r)) (:text r))
          (is (empty? @(:requests backend)) "nothing reached the backend")))
      (testing "credentials that do not hold count as none"
        (let [r (exchange port (put-lines mib "Authorization: wrong") (byte-array mib))]
          (is (= 413 (:status r)) (:text r))))
      (testing "a chunked body without credentials, refused once it passes the small limit"
        (let [r (exchange port ["PUT /v1/blob/x HTTP/1.1" "Host: 127.0.0.1" "Transfer-Encoding: chunked"]
                          (fn [^OutputStream out]
                            (dotimes [_ 4]
                              (.write out (.getBytes "200\r\n" StandardCharsets/ISO_8859_1))
                              (.write out (byte-array 512))
                              (.write out (.getBytes "\r\n" StandardCharsets/ISO_8859_1)))))]
          (is (= 413 (:status r)) (:text r)))))))

(deftest an-authenticated-body-up-to-the-large-limit-is-read
  (with-gate
    (fn [port backend _]
      (testing "64 MiB with credentials that hold"
        (let [r (exchange port (put-lines large "Authorization: let-me-in") (byte-array large))]
          (is (= 200 (:status r)) (:text r))
          (is (= (str large) (:body r)))
          (is (= [large] (map :count @(:requests backend))))))
      (testing "a chunked body with credentials"
        (let [r (exchange port ["PUT /v1/blob/x HTTP/1.1" "Host: 127.0.0.1" "Authorization: let-me-in"
                                "Transfer-Encoding: chunked"]
                          (fn [^OutputStream out]
                            (dotimes [_ 3]
                              (.write out (.getBytes "100000\r\n" StandardCharsets/ISO_8859_1))
                              (.write out (byte-array mib))
                              (.write out (.getBytes "\r\n" StandardCharsets/ISO_8859_1)))
                            (.write out (.getBytes "0\r\n\r\n" StandardCharsets/ISO_8859_1))))]
          (is (= 200 (:status r)) (:text r))
          (is (= (str (* 3 mib)) (:body r))))))))

(deftest an-authenticated-body-over-the-large-limit-is-refused-unread
  (with-gate
    (fn [port backend _]
      (testing "a declared length over the limit is answered before any body byte is sent"
        (let [r (exchange port (put-lines (inc large) "Authorization: let-me-in") nil)]
          (is (= 413 (:status r)) (:text r))))
      (testing "a chunk that would pass the limit is answered before its data is sent"
        (let [r (exchange port ["PUT /v1/blob/x HTTP/1.1" "Host: 127.0.0.1" "Authorization: let-me-in"
                                "Transfer-Encoding: chunked"]
                          (.getBytes (str (Long/toHexString (inc large)) "\r\n") StandardCharsets/ISO_8859_1))]
          (is (= 413 (:status r)) (:text r))))
      (testing "Expect: 100-continue is refused instead of continued"
        (let [r (exchange port (put-lines (inc large) "Authorization: let-me-in" "Expect: 100-continue") nil)]
          (is (= 413 (:status r)) (:text r))))
      (is (empty? @(:requests backend)) "nothing reached the backend"))))

(deftest bodies-within-their-limits-pass-unchanged
  (with-gate
    (fn [port backend asked]
      (testing "an unauthenticated body within the small limit never asks for credentials"
        (let [r (exchange port (put-lines small) (byte-array small))]
          (is (= 200 (:status r)) (:text r))
          (is (= (str small) (:body r)))
          (is (zero? @asked))))
      (testing "a GET without a body"
        (let [r (exchange port ["GET /tickets.edn HTTP/1.1" "Host: 127.0.0.1"] nil)]
          (is (= 200 (:status r)) (:text r))
          (is (= "0" (:body r)))))
      (testing "an authenticated body within the small limit"
        (let [r (exchange port (put-lines 10 "Authorization: let-me-in") (byte-array 10))]
          (is (= 200 (:status r)) (:text r))))
      (testing "Expect: 100-continue within the limit is continued by the gate"
        (with-open [s (Socket. (InetAddress/getLoopbackAddress) (int port))]
          (.setSoTimeout s 30000)
          (let [out (.getOutputStream s)
                in (.getInputStream s)]
            (.write out (head-bytes (put-lines 5 "Expect: 100-continue")))
            (.flush out)
            (is (= "HTTP/1.1 100 Continue" (read-line-crlf in)))
            (is (= "" (read-line-crlf in)))
            (.write out (.getBytes "hello" StandardCharsets/ISO_8859_1))
            (.flush out)
            (is (= 200 (:status (response in)))))))
      (testing "the backend is told to close the connection, and never sees Expect"
        (let [heads (map :head @(:requests backend))]
          (is (every? (fn [head] (some #{"Connection: close"} head)) heads))
          (is (not-any? (fn [head] (some #(str/starts-with? (str/lower-case %) "expect:") head)) heads)))))))

(deftest a-request-that-frames-its-body-twice-is-refused
  (with-gate
    (fn [port backend _]
      (testing "Content-Length together with Transfer-Encoding"
        (is (= 400 (:status (exchange port (put-lines 5 "Transfer-Encoding: chunked") nil)))))
      (testing "two different Content-Lengths"
        (is (= 400 (:status (exchange port (put-lines 5 "Content-Length: 6") nil)))))
      (testing "a transfer coding other than chunked"
        (is (= 400 (:status (exchange port ["POST / HTTP/1.1" "Host: x" "Transfer-Encoding: gzip, chunked"] nil)))))
      (testing "a head line that is not a header"
        (is (= 400 (:status (exchange port ["GET / HTTP/1.1" "no colon here"] nil)))))
      (is (empty? @(:requests backend))))))
