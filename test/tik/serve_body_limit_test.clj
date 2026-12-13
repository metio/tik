;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.serve-body-limit-test
  "The HTTP front end in front of the sync API reads a body past the
  small unauthenticated limit only once the request's connection
  assertion holds, and then every body the sync API accepts (ADR 0056).
  The tests start the store router and the single-store handler on the
  Jetty front end in process, the way tik-server serve and backend run
  them, and speak HTTP to them over loopback."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.context :as context]
            [tik.harness :as h]
            [tik.http-front :as front]
            [tik.mcp-auth :as auth]
            [tik.serve :as serve]
            [tik.sign :as sign]
            [tik.store.protocol :as store]
            [tik.sync-server :as sync-server])
  (:import (java.net HttpURLConnection InetAddress ServerSocket URI)
           (java.security MessageDigest)
           (java.time Duration Instant)
           (java.util HexFormat)))

(def ^:private nine-mib (* 9 1024 1024))

(defn- free-port
  "A loopback port nothing listens on."
  []
  (with-open [s (ServerSocket. 0 1 (InetAddress/getLoopbackAddress))]
    (.getLocalPort s)))

(defn- address
  "The content address of the blob `b`."
  [^bytes b]
  (str "sha256-" (.formatHex (HexFormat/of) (.digest (MessageDigest/getInstance "SHA-256") b))))

(defn- served-store
  "A file store whose actors grant alice's key, holding one ticket."
  []
  (let [{:keys [root store]} (h/temp-store!)
        key-file (io/file root "alice_ed25519")
        ticket (random-uuid)]
    (h/keygen! key-file)
    (spit (io/file root "actors")
          (str (sign/allowed-signers-line "alice" (sign/pubkey (str key-file))) "\n"))
    (h/signs-no-definitions! root)
    (h/seed-ticket! store {:ticket ticket :at (Instant/parse "2026-12-01T00:00:00Z") :title "blob holder"})
    {:root (str root) :store store :key (str key-file) :ticket ticket}))

(defn- assertion
  "A connection assertion of alice for `origin`."
  [origin {:keys [key]}]
  (auth/mint {:key key :actor "alice" :origin origin :now (Instant/now) :ttl (Duration/ofMinutes 5)}))

(defn- put-blob
  "PUT `body` as the blob of `ticket` at `origin`'s sync API, with an
  assertion of alice for `origin` unless `anonymous?`; the status and
  body of the answer, or :reset when the server stopped reading."
  ([origin srv body] (put-blob origin srv body false))
  ([origin {:keys [ticket] :as srv} ^bytes body anonymous?]
   (let [c ^HttpURLConnection (.openConnection
                               (.toURL (URI. (str origin "/v1/blob/" ticket "/" (address body)))))]
     (doto c
       (.setRequestMethod "PUT")
       (.setDoOutput true)
       (.setFixedLengthStreamingMode (alength body))
       (.setConnectTimeout 5000)
       (.setReadTimeout 120000)
       (.setRequestProperty "Content-Type" "application/octet-stream"))
     (when-not anonymous?
       (.setRequestProperty c "Authorization" (assertion origin srv)))
     (try
       (with-open [out (.getOutputStream c)] (.write out body))
       (let [status (.getResponseCode c)
             ^java.io.InputStream in (or (if (< status 400) (.getInputStream c) (.getErrorStream c))
                                         (java.io.ByteArrayInputStream. (byte-array 0)))]
         {:status status :body (with-open [in in] (slurp in))})
       (catch java.io.IOException e
         (let [status (try (.getResponseCode c) (catch java.io.IOException _ nil))]
           {:status (or status :reset) :body (ex-message e)}))
       (finally (.disconnect c))))))

(defn- declare-only
  "Send only the head of a PUT of `length` bytes to `origin`'s sync API,
  with alice's assertion, and read the answer without sending any of the
  body: the server can only answer by refusing it unread."
  [origin srv length]
  (let [u (URI. origin)]
    (with-open [s (java.net.Socket. (.getHost u) (.getPort u))]
      (.setSoTimeout s 30000)
      (let [out (.getOutputStream s)]
        (.write out (.getBytes (str "PUT " (.getPath u) "/v1/blob/" (:ticket srv) "/" (address (byte-array 0)) " HTTP/1.1\r\n"
                                    "Host: " (.getHost u) ":" (.getPort u) "\r\n"
                                    "Authorization: " (assertion origin srv) "\r\n"
                                    "Content-Length: " length "\r\n\r\n")
                               "ISO-8859-1"))
        (.flush out)
        (let [text (String. (.readAllBytes (.getInputStream s)) "ISO-8859-1")]
          {:status (some-> (re-find #"^HTTP/1\.1 (\d{3})" text) second parse-long) :body text})))))

(defn- blob-of
  "`size` bytes that are the same in every run."
  [size]
  (let [b (byte-array size)]
    (.nextBytes (java.util.Random. 42) b)
    b))

(defn- stored?
  "Whether the served store holds `body` as a blob of its ticket."
  [srv ^bytes body]
  (java.util.Arrays/equals body ^bytes (store/blob-bytes (:store srv) (:ticket srv) (address body))))

(defn- with-stop
  "Call `f`, then the server-stopping function `stop`."
  [stop f]
  (try (f) (finally (stop))))

(defn- refused-unread?
  "Whether `r` is the answer to a body the server did not read: the
  sync API's 401, the front end's 413, or a reset connection."
  [r]
  (contains? #{401 413 :reset} (:status r)))

(deftest the-store-router-reads-a-body-past-the-small-limit-only-once-authenticated
  (let [srv (served-store)
        port (free-port)
        origin (str "http://127.0.0.1:" port "/s/t")]
    (with-stop (serve/start-store-router! {:host "127.0.0.1" :port port
                                           :stores {"t" {:ctx {:name "t" :root (:root srv) :actor "alice"}
                                                         :origin origin :board? false}}})
      (fn []
        (testing "an unauthenticated 1 MiB body is refused unread"
          (let [r (put-blob origin srv (blob-of (* 1024 1024)) true)]
            (is (refused-unread? r) (pr-str r))))
        (testing "an unauthenticated body within the small limit reaches the sync API, which answers 401"
          (let [r (put-blob origin srv (blob-of 1024) true)]
            (is (= 401 (:status r)) (:body r))))
        (testing "an authenticated 9 MiB blob is stored"
          (let [body (blob-of nine-mib)
                r (put-blob origin srv body)]
            (is (= 200 (:status r)) (:body r))
            (is (stored? srv body) "the store holds the uploaded bytes")))
        (testing "an authenticated blob of the sync API's whole limit is stored"
          (let [body (blob-of sync-server/max-request-bytes)
                r (put-blob origin srv body)]
            (is (= 200 (:status r)) (:body r))
            (is (stored? srv body) "the store holds the uploaded bytes")))
        (testing "an authenticated body over the limit is refused before it is sent"
          (let [r (declare-only origin srv (inc sync-server/max-request-bytes))]
            (is (= 413 (:status r)) (:body r))))))))

(deftest tik-serve-reads-a-body-past-the-small-limit-only-once-authenticated
  (let [srv (served-store)
        port (free-port)
        origin (str "http://127.0.0.1:" port)
        body (blob-of nine-mib)
        handler (serve/request-handler {:host "127.0.0.1" :port port :board? false
                                        :sync-api (sync-server/handler origin)})]
    (with-stop (front/run-server (fn [request]
                                   (context/with-store {:name "t" :root (:root srv) :actor "alice"}
                                     (handler request)))
                                 {:host "127.0.0.1" :port port})
      (fn []
        (testing "an unauthenticated 1 MiB body is refused unread"
          (let [r (put-blob origin srv (blob-of (* 1024 1024)) true)]
            (is (refused-unread? r) (pr-str r))))
        (testing "an authenticated 9 MiB blob is stored"
          (let [r (put-blob origin srv body)]
            (is (= 200 (:status r)) (:body r))
            (is (str/includes? (:body r) "verdict"))))
        (testing "an authenticated body over the limit is refused before it is sent"
          (let [r (declare-only origin srv (inc sync-server/max-request-bytes))]
            (is (= 413 (:status r)) (:body r))))))))
