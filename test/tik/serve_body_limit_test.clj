;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.serve-body-limit-test
  "The HTTP server in front of the sync API reads every body the sync API
  accepts. httpkit refuses a body over its :max-body with 413 before any
  handler runs, so these tests start the real server in a babashka
  process, the way tik serve and tik-server backend run it, and upload a
  blob above httpkit's 8 MiB default."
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

(defn- put-blob
  "PUT `body` as the blob of `ticket` at `origin`'s sync API, with an
  assertion of alice for `origin`; the status and body of the answer."
  [origin {:keys [key ticket]} ^bytes body]
  (let [c ^HttpURLConnection (.openConnection
                              (.toURL (URI. (str origin "/v1/blob/" ticket "/" (address body)))))]
    (doto c
      (.setRequestMethod "PUT")
      (.setDoOutput true)
      (.setFixedLengthStreamingMode (alength body))
      (.setConnectTimeout 5000)
      (.setReadTimeout 60000)
      (.setRequestProperty "Content-Type" "application/octet-stream")
      (.setRequestProperty "Authorization"
                           (auth/mint {:key key :actor "alice" :origin origin :now (Instant/now)
                                       :ttl (Duration/ofMinutes 5)})))
    (try
      (with-open [out (.getOutputStream c)] (.write out body))
      (let [status (.getResponseCode c)
            ^java.io.InputStream in (or (if (< status 400) (.getInputStream c) (.getErrorStream c))
                                        (java.io.ByteArrayInputStream. (byte-array 0)))]
        {:status status :body (with-open [in in] (slurp in))})
      (finally (.disconnect c)))))

(defn- blob-of [size]
  (let [b (byte-array size)]
    (.nextBytes (java.util.Random. 42) b)
    b))

(deftest the-store-router-reads-a-blob-the-sync-api-accepts
  (let [srv (served-store)
        port (free-port)
        origin (str "http://127.0.0.1:" port "/s/t")
        body (blob-of nine-mib)
        stores (pr-str {"t" {:ctx {:name "t" :root (:root srv) :actor "alice"}
                             :origin origin :board? false}})]
    (with-server port {} ["-e" (str "(require 'tik.serve)"
                                    "(tik.serve/start-store-router! {:host \"127.0.0.1\" :port " port
                                    " :stores (quote " stores ")})"
                                    "@(promise)")]
      (fn []
        (testing "a 9 MiB blob reaches the sync API and is stored"
          (let [r (put-blob origin srv body)]
            (is (= 200 (:status r)) (:body r))
            (is (java.util.Arrays/equals ^bytes body ^bytes (store/blob-bytes (:store srv) (:ticket srv) (address body)))
                "the store holds the uploaded bytes")))
        (testing "a body over the sync API's limit is still refused"
          (let [r (try (put-blob origin srv (byte-array (inc sync-server/max-request-bytes)))
                       (catch java.io.IOException e {:status :reset :body (ex-message e)}))]
            (is (contains? #{413 :reset} (:status r)) (pr-str r))))))))

(deftest tik-serve-reads-a-blob-the-sync-api-accepts
  (let [srv (served-store)
        port (free-port)
        origin (str "http://127.0.0.1:" port)
        body (blob-of nine-mib)]
    (with-server port {"TIK_ROOT" (:root srv) "TIK_ACTOR" "alice"}
      ["-e" (str "(require 'tik.serve)"
                 "(tik.serve/cmd-serve {:opts {:port " port
                 " :mcp-origin " (pr-str origin) " :surfaces \"sync\"}})")]
      (fn []
        (let [r (put-blob origin srv body)]
          (is (= 200 (:status r)) (:body r))
          (is (str/includes? (:body r) "verdict")))))))
