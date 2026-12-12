;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.serve-body-limit-test
  "The HTTP server in front of the sync API reads a body past the small
  unauthenticated limit only once the request's connection assertion
  holds, and then every body the sync API accepts. The limits are
  enforced before any handler runs, so these tests start the real server
  in a babashka process, the way tik serve and tik-server backend run it."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.harness :as h]
            [tik.mcp-auth :as auth]
            [tik.sign :as sign]
            [tik.store.protocol :as store]
            [tik.sync-server :as sync-server])
  (:import (java.io File)
           (java.net HttpURLConnection InetAddress ServerSocket URI)
           (java.security MessageDigest)
           (java.time Duration Instant)
           (java.util HexFormat)
           (java.util.concurrent TimeUnit)))

(def ^:private nine-mib (* 9 1024 1024))

(defn- free-port []
  (with-open [s (ServerSocket. 0 1 (InetAddress/getLoopbackAddress))]
    (.getLocalPort s)))

(defn- address [^bytes b]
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

(defn- answering?
  "Whether something accepts connections on `port`."
  [port]
  (try (with-open [_ (java.net.Socket. (InetAddress/getLoopbackAddress) (int port))] true)
       (catch java.io.IOException _ false)))

(defn- with-server
  "Run babashka with `args` and the environment `env` from the
  repository, wait until it listens on `port`, call `f` and stop the
  process."
  [port env args f]
  (let [log (File/createTempFile "tik-serve" ".log" (h/temp-root!))
        proc (.start (doto (ProcessBuilder. ^java.util.List (apply h/bb-command args))
                       (.directory (io/file (System/getProperty "user.dir")))
                       (.redirectErrorStream true)
                       (.redirectOutput log)
                       (.. environment (putAll (assoc env "TMPDIR" (str (h/temp-root!)))))))]
    (try
      (loop [tries 120]
        (when (and (pos? tries) (.isAlive proc) (not (answering? port)))
          (Thread/sleep 250)
          (recur (dec tries))))
      (is (answering? port) (str "the server never listened:\n" (slurp log)))
      (f)
      (finally (.destroy proc)
               (.waitFor proc 5 TimeUnit/SECONDS)))))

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

(deftest the-store-router-reads-a-body-past-the-small-limit-only-once-authenticated
  (let [srv (served-store)
        port (free-port)
        origin (str "http://127.0.0.1:" port "/s/t")
        stores (pr-str {"t" {:ctx {:name "t" :root (:root srv) :actor "alice"}
                             :origin origin :board? false}})]
    (with-server port {} ["-e" (str "(require 'tik.serve)"
                                    "(tik.serve/start-store-router! {:host \"127.0.0.1\" :port " port
                                    " :stores (quote " stores ")})"
                                    "@(promise)")]
      (fn []
        (testing "an unauthenticated 1 MiB body is refused with 413"
          (let [r (put-blob origin srv (blob-of (* 1024 1024)) true)]
            (is (contains? #{413 :reset} (:status r)) (pr-str r))))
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
        body (blob-of nine-mib)]
    (with-server port {"TIK_ROOT" (:root srv) "TIK_ACTOR" "alice"}
      ["-e" (str "(require 'tik.serve)"
                 "(tik.serve/cmd-serve {:opts {:port " port
                 " :mcp-origin " (pr-str origin) " :surfaces \"sync\"}})")]
      (fn []
        (testing "an unauthenticated 1 MiB body is refused with 413"
          (let [r (put-blob origin srv (blob-of (* 1024 1024)) true)]
            (is (contains? #{413 :reset} (:status r)) (pr-str r))))
        (testing "an authenticated 9 MiB blob is stored"
          (let [r (put-blob origin srv body)]
            (is (= 200 (:status r)) (:body r))
            (is (str/includes? (:body r) "verdict"))))
        (testing "an authenticated body over the limit is refused before it is sent"
          (let [r (declare-only origin srv (inc sync-server/max-request-bytes))]
            (is (= 413 (:status r)) (:body r))))))))
