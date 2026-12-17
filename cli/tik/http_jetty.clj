;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.http-jetty
  "tik-server's HTTP front end on the JVM and in the native image (ADR
  0056): Jetty 12's core API, no servlet layer, with a Ring adapter of
  its own. Only tik.http-front loads it, and only where Jetty is on the
  classpath.

  The hardening is Jetty's, set here once for every listener:

  - a request head of at most `request-header-bytes`, 431 above it,
    parsed by Jetty's state machine, which refuses a request line in a
    trailer section and answers pipelined requests in order;
  - `idle-timeout-ms` on the connector, so a connection that stops
    sending, or whose client stops reading, is closed;
  - a request body slower than `min-data-rate` bytes per second, once
    `rate-grace-ms` have passed since its first read, is answered 408.
    The body stream measures this per request itself: Jetty 12.1 does
    not enforce HttpConfiguration's minimum data rates, and its
    MinimumDataRateHandler divides the bytes every request read since
    the server started by the time this one has taken, so a single large
    upload lets every slow body through for minutes afterwards;
  - handlers run on virtual threads, so a blocked body read or write
    holds no platform thread, and the selector reads heads without one;
  - no connection cap: an unfinished head costs a few kilobytes and no
    thread, and a cap would let a client close the server to everybody
    for the price of that many sockets.

  The body a handler sees is a stream counted against a limit that
  starts at the listener's :body-limit and that tik.http-front/allow-body!
  raises once the request's credentials hold. A declared length past
  the limit fails the first read without reading a byte; a stream past
  it fails the read that passes it. Either way the answer is 413,
  whatever the handler made of the failed read, and the connection is
  closed with the rest of the body unread."
  (:require [clojure.string :as str]
            [tik.http-front :as front])
  (:import (java.io File FileInputStream InputStream IOException OutputStream)
           (java.nio.charset StandardCharsets)
           (java.util.concurrent Executors)
           (java.util.concurrent.atomic AtomicLong AtomicReference)
           (org.eclipse.jetty.http HttpField HttpFields HttpFields$Mutable HttpURI)
           (org.eclipse.jetty.io Content$Sink)
           (org.eclipse.jetty.server ConnectionFactory Handler Handler$Abstract
                                     HttpConfiguration HttpConnectionFactory Request Response
                                     Server ServerConnector)
           (org.eclipse.jetty.util Callback)
           (org.eclipse.jetty.util.thread QueuedThreadPool)))

(set! *warn-on-reflection* true)

(def request-header-bytes
  "The largest request head: request line and fields together."
  (* 16 1024))

(def idle-timeout-ms
  "How long a connection may send or take nothing before it is closed."
  30000)

(def accept-queue
  "How many connections the operating system may hold for the acceptor."
  1024)

(def min-data-rate
  "The slowest a request body may arrive, in bytes per second, measured
  from its first read."
  1024)

(def rate-grace-ms
  "How long a request body may take before its rate is judged, so a small
  body split over a slow network is never refused for its first packet."
  10000)

(defn- refusal
  "The failure of a read the front end refuses, for `fault`."
  ^IOException [fault]
  (IOException. (str "tik: the request body is refused: " (name fault))))

(defn- counted-body
  "`in`, the body of a request that declared `declared` bytes (-1 when
  chunked), counted against the limit in `limit` and timed against
  min-data-rate once `grace-ms` have passed since its first read. A read
  that would pass the limit sets `fault` to :too-large and fails
  instead of reading, one that finds the body too slow sets it to
  :too-slow and fails; a read Jetty fails, a body the client framed
  wrongly, sets it to :malformed and fails as Jetty's did."
  ^InputStream [^InputStream in declared ^AtomicLong limit ^AtomicReference fault grace-ms]
  (let [seen (AtomicLong. 0)
        started (AtomicLong. 0)
        grace-ns (* 1000000 (long grace-ms))
        refuse! (fn [f]
                  (.compareAndSet fault nil f)
                  (throw (refusal f)))
        check! (fn [n]
                 (when (or (> (long declared) (.get limit))
                           (> (+ (.get seen) (long n)) (.get limit)))
                   (refuse! :too-large)))
        timed! (fn []
                 (let [now (System/nanoTime)]
                   (.compareAndSet started 0 now)
                   (let [elapsed (- now (.get started))]
                     (when (and (> elapsed grace-ns)
                                (< (* (.get seen) 1000000000) (* (long min-data-rate) elapsed)))
                       (refuse! :too-slow)))))
        framed (fn [f]
                 (timed!)
                 (try (f)
                      (catch Throwable e
                        (.compareAndSet fault nil :malformed)
                        (throw e))))]
    (proxy [InputStream] []
      (read
        ([]
         (check! 0)
         (let [b (framed #(.read in))]
           (when-not (neg? (long b)) (check! 1) (.incrementAndGet seen) (timed!))
           b))
        ([^bytes buf]
         (.read ^InputStream this buf 0 (alength buf)))
        ([^bytes buf off len]
         (check! 0)
         (if (zero? (long len))
           0
           ;; read at most one byte past the limit, so a body that
           ;; passes it is caught without reading further
           (let [room (max 1 (min (long len) (inc (- (.get limit) (.get seen)))))
                 n (framed #(.read in buf (int off) (int room)))]
             (when (pos? (long n))
               (check! n)
               (.addAndGet seen n)
               (timed!))
             n))))
      (available [] (.available in))
      (close [] (.close in)))))

(defn- header-map
  "The request's fields as Ring headers: lower-cased names, the values
  of a repeated field joined with commas."
  [^HttpFields fields]
  (reduce (fn [m ^HttpField f]
            (let [k (str/lower-case (.getName f))
                  v (.getValue f)]
              (assoc m k (if-let [prior (get m k)] (str prior "," v) v))))
          {} fields))

(defn ring-request
  "The Ring request of the Jetty `req`, its body counted against `limit`
  and timed after `grace-ms` (see `counted-body`)."
  [^Request req ^AtomicLong limit ^AtomicReference fault grace-ms]
  (let [^HttpURI uri (.getHttpURI req)
        fields (.getHeaders req)
        declared (.getLongField fields "content-length")]
    {:server-port (Request/getLocalPort req)
     :server-name (Request/getServerName req)
     :remote-addr (Request/getRemoteAddr req)
     :uri (or (.getPath uri) "/")
     :query-string (.getQuery uri)
     :scheme (keyword (.getScheme uri))
     :request-method (keyword (str/lower-case (.getMethod req)))
     :protocol (.getProtocol (.getConnectionMetaData req))
     :headers (header-map fields)
     :body (counted-body (Request/asInputStream req) declared limit fault grace-ms)
     ::front/allow-body! (fn [n] (.set limit (long n)))}))

(defn- add-headers!
  "Put the Ring response `headers` on `fields`; a sequential value is one
  field per element."
  [^HttpFields$Mutable fields headers]
  (doseq [[k v] headers]
    (if (sequential? v)
      (doseq [x v] (.add fields (str k) (str x)))
      (.put fields (str k) (str v)))))

(defn- write-body!
  "Write the Ring response `body` to `out`."
  [^OutputStream out body]
  (cond
    (nil? body) nil
    (string? body) (.write out (.getBytes ^String body StandardCharsets/UTF_8))
    (bytes? body) (.write out ^bytes body)
    (instance? InputStream body) (with-open [^InputStream in body] (.transferTo in out))
    (instance? File body) (with-open [in (FileInputStream. ^File body)] (.transferTo in out))
    (seqable? body) (doseq [part body] (write-body! out part))
    :else (throw (IllegalArgumentException. (str "tik: no way to write a response body of "
                                                 (.getName (class body)))))))

(defn- send!
  "Answer `resp` with the Ring response `r` and complete `callback`."
  [^Response resp {:keys [status headers body]} ^Callback callback]
  (.setStatus resp (int (or status 200)))
  (add-headers! (.getHeaders resp) headers)
  (with-open [out (Content$Sink/asOutputStream resp)]
    (write-body! out body))
  (.succeeded callback))

(def ^:private refusals
  "The answer to a request whose body failed a read, by the fault that
  failed it, whatever the handler made of the failed read."
  {:too-large {:status 413
               :headers {"Content-Type" "text/plain; charset=utf-8" "Connection" "close"}
               :body "tik: the request body is larger than this request may send\n"}
   :malformed {:status 400
               :headers {"Content-Type" "text/plain; charset=utf-8" "Connection" "close"}
               :body "tik: the request body is not framed as HTTP/1.1 frames a body\n"}
   :too-slow {:status 408
              :headers {"Content-Type" "text/plain; charset=utf-8" "Connection" "close"}
              :body "tik: the request body arrives slower than this server reads one\n"}})

(defn- declared-past-max?
  "Whether `req` declares a body longer than any handler may allow."
  [^Request req]
  (> (.getLongField (.getHeaders req) "content-length") (long front/max-body-bytes)))

(defn handler
  "The Jetty handler running the Ring `ring-handler`, bodies starting at
  `body-limit` bytes and judged for their rate after `grace-ms`."
  ^Handler [ring-handler body-limit grace-ms]
  (proxy [Handler$Abstract] []
    (handle [^Request req ^Response resp ^Callback callback]
      (try
        (if (declared-past-max? req)
          (send! resp (:too-large refusals) callback)
          (let [limit (AtomicLong. (long body-limit))
                fault (AtomicReference.)
                r (ring-handler (ring-request req limit fault grace-ms))]
            (send! resp (get refusals (.get fault) r) callback)))
        (catch Throwable e
          (.failed callback e)))
      true)))

(defn run-server
  "Serve the Ring `handler` on `host`:`port` with Jetty and return the
  function that stops it. `body-limit` is the limit every body starts at
  (tik.http-front/unauthenticated-body-bytes unless given),
  `idle-ms` the connector's idle timeout (idle-timeout-ms unless
  given) and `rate-grace` how long a body may take before its rate is
  judged (rate-grace-ms unless given)."
  [ring-handler {:keys [host port body-limit idle-ms rate-grace]}]
  (let [pool (doto (QueuedThreadPool.)
               (.setName "tik-http")
               (.setVirtualThreadsExecutor (Executors/newVirtualThreadPerTaskExecutor)))
        server (Server. pool)
        idle (long (or idle-ms idle-timeout-ms))
        cfg (doto (HttpConfiguration.)
              (.setRequestHeaderSize (int request-header-bytes))
              (.setSendServerVersion false)
              (.setSendXPoweredBy false)
              (.setIdleTimeout idle))
        connector (doto (ServerConnector. server ^"[Lorg.eclipse.jetty.server.ConnectionFactory;"
                                          (into-array ConnectionFactory [(HttpConnectionFactory. cfg)]))
                    (.setHost (str host))
                    (.setPort (int port))
                    ;; a burst of connections waits for the acceptor instead
                    ;; of being reset (the OS may cap the queue lower)
                    (.setAcceptQueueSize (int accept-queue))
                    (.setIdleTimeout idle))]
    (.addConnector server connector)
    (.setHandler server (handler ring-handler
                                 (or body-limit front/unauthenticated-body-bytes)
                                 (or rate-grace rate-grace-ms)))
    (.start server)
    (fn stop [] (.stop server))))
