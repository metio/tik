;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.body-gate
  "The listening socket of tik-server's HTTP surfaces: it reads each
  request's head, decides how large a body the request may send, and
  passes the request on to the HTTP server behind it, which listens on a
  socket only this process reaches.

  A request whose body fits `:small-limit` passes without further
  question. A larger one, or one whose chunked length is not known in
  advance, is allowed up to `:large-limit` only when `:authenticated?`
  holds for its head, which it judges from the headers alone; otherwise
  its limit stays the small one. A body over its limit is answered 413:
  a declared Content-Length at once, before a byte of the body is read,
  and a chunked body as soon as a chunk would pass the limit, before
  that chunk's data is read. Expect: 100-continue is answered here, with
  100 or the 413, so a client that waits for it sends nothing it would
  have to throw away.

  httpkit, the server behind the gate, reads a whole body before any
  handler runs and has one limit for all requests, so the decision has
  to be made before httpkit sees the request. Each request travels to it
  on a connection of its own with `Connection: close`, and its answer
  travels back unchanged; the client's connection closes after the
  answer. A request whose body is framed twice (Content-Length with
  Transfer-Encoding, or two different lengths) or with a transfer coding
  other than chunked is refused with 400, because the gate and httpkit
  could read its end differently."
  (:require [clojure.string :as str])
  (:import (java.io BufferedInputStream ByteArrayOutputStream InputStream IOException OutputStream)
           (java.net InetAddress InetSocketAddress ServerSocket Socket SocketAddress)
           (java.nio.channels Channels SocketChannel)
           (java.nio.charset StandardCharsets)
           (java.util.concurrent Semaphore)))

(set! *warn-on-reflection* true)

(def max-head-bytes
  "The most bytes a request line and its headers may take together."
  (* 64 1024))

(def ^:private max-chunk-line-bytes
  "The most bytes a chunk-size line or a trailer line may take."
  4096)

(def read-timeout-ms
  "How long the gate waits for the next bytes of a request."
  30000)

(def max-connections
  "How many client connections the gate serves at once; one more is
  answered 503."
  256)

(def ^:private linger-bytes
  "How much of a refused body is still read and discarded, at most, so
  the refusal reaches a client that is still sending instead of being
  lost to a connection reset."
  (* 1024 1024))

(def ^:private linger-ms
  "How long a refused body is still read and discarded, at most."
  1000)

(def ^:private hop-by-hop
  "Headers that describe the client's connection to the gate; the gate
  sets its own for the connection to the server behind it."
  #{"connection" "keep-alive" "proxy-connection" "expect" "upgrade" "te"})

(def ^:private reasons
  {100 "Continue" 400 "Bad Request" 408 "Request Timeout" 413 "Content Too Large"
   417 "Expectation Failed" 431 "Request Header Fields Too Large" 502 "Bad Gateway"
   503 "Service Unavailable"})

(defn- refuse!
  "Stop serving the request: it is answered `status` with `text`."
  [status text]
  (throw (ex-info text {::status status})))

;; ------------------------------------------------------------ reading

(defn- read-line!
  "The next line of `in` without its line end (LF or CRLF), counting its
  bytes against the volatile `budget`; refused with `status` once the
  budget is spent. nil at the end of the stream before any byte."
  ^String [^InputStream in budget status]
  (let [out (ByteArrayOutputStream.)]
    (loop []
      (let [b (.read in)]
        (cond
          (neg? b) (when (pos? (.size out)) (refuse! 400 "the request ends inside a line"))
          (neg? (vswap! budget dec)) (refuse! status "a request line is too long")
          (= b 10) (let [s (.toString out "ISO-8859-1")]
                     (if (str/ends-with? s "\r") (subs s 0 (dec (count s))) s))
          :else (do (.write out b) (recur)))))))

(def ^:private token-pattern #"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")

(defn read-head
  "The head of the next request on `in`: {:request-method :uri :target
  :version :headers :lines}, where :headers maps each lower-case name to
  its values joined by commas, as ring does, and :lines keeps the header
  lines as [name value] in order. nil when the stream ends before a
  request starts."
  [^InputStream in]
  (let [budget (volatile! max-head-bytes)
        request-line (loop []
                       (let [l (read-line! in budget 431)]
                         ;; RFC 9112 2.2: a server ignores empty lines before the request line
                         (if (= "" l) (recur) l)))]
    (when request-line
      (let [[_ method target version] (re-matches #"(\S+) (\S+) (HTTP/1\.[01])" request-line)
            _ (when-not (and method (re-matches token-pattern method))
                (refuse! 400 "the request line is not METHOD TARGET HTTP/1.x"))
            lines (loop [acc []]
                    (let [l (read-line! in budget 431)]
                      (cond
                        (nil? l) (refuse! 400 "the request ends inside its head")
                        (= "" l) acc
                        :else
                        (let [[_ n v] (re-matches #"([^:\s]+):[ \t]*(.*?)[ \t]*" l)]
                          (when-not (and n (re-matches token-pattern n))
                            (refuse! 400 "a header line is not NAME: VALUE"))
                          (recur (conj acc [n v]))))))]
        {:request-method (keyword (str/lower-case method))
         :method method
         :target target
         :uri (first (str/split target #"\?" 2))
         :version version
         :lines lines
         :headers (reduce (fn [m [n v]]
                            (update m (str/lower-case n) #(if % (str % "," v) v)))
                          {} lines)}))))

(defn framing
  "How the body of the request with head `head` is delimited:
  {:length n} or {:chunked true}; refused with 400 when it is framed
  twice or with a coding the gate cannot delimit."
  [{:keys [lines]}]
  (let [values (fn [n] (keep (fn [[k v]] (when (.equalsIgnoreCase ^String n ^String k) v)) lines))
        te (seq (values "transfer-encoding"))
        cl (distinct (mapcat #(map str/trim (str/split % #",")) (values "content-length")))]
    (cond
      (and te (seq cl)) (refuse! 400 "the body is framed by both Content-Length and Transfer-Encoding")
      te (if (= ["chunked"] (map (comp str/lower-case str/trim) (mapcat #(str/split % #",") te)))
           {:chunked true}
           (refuse! 400 "the only transfer coding read is chunked"))
      (next cl) (refuse! 400 "the request carries different Content-Lengths")
      (seq cl) (if (re-matches #"[0-9]{1,15}" (first cl))
                 {:length (parse-long (first cl))}
                 (refuse! 400 "Content-Length is not a number"))
      :else {:length 0})))

;; ------------------------------------------------------------ writing

(defn- latin1
  "The ISO-8859-1 bytes of `s`, the encoding of an HTTP head."
  ^bytes [^String s]
  (.getBytes s StandardCharsets/ISO_8859_1))

(defn- answer!
  "Write a whole answer of `status` with the text `text` to `out`."
  [^OutputStream out status text]
  (let [body (.getBytes (str "tik: " text "\n") StandardCharsets/UTF_8)]
    (.write out (latin1 (str "HTTP/1.1 " status " " (reasons status "Error") "\r\n"
                             "Content-Type: text/plain; charset=utf-8\r\n"
                             "Content-Length: " (alength body) "\r\n"
                             "Connection: close\r\n\r\n")))
    (.write out body)
    (.flush out)))

(defn- forwarded-head
  "The bytes of `head` as the server behind the gate reads it: the
  client's own headers without the hop-by-hop ones, then
  `Connection: close`."
  ^bytes [{:keys [method target version lines]}]
  (let [sb (StringBuilder.)]
    (.append sb (str method " " target " " version "\r\n"))
    (doseq [[n v] lines :when (not (hop-by-hop (str/lower-case n)))]
      (.append sb (str n ": " v "\r\n")))
    (.append sb "Connection: close\r\n\r\n")
    (latin1 (str sb))))

(defn- copy-exactly!
  "Copy `n` bytes from `in` to `out`; refused when `in` ends first."
  [^InputStream in ^OutputStream out n]
  (let [buf (byte-array 65536)]
    (loop [left (long n)]
      (when (pos? left)
        (let [k (.read in buf 0 (int (min left (alength buf))))]
          (when (neg? k) (refuse! 400 "the request ends inside its body"))
          (.write out buf 0 k)
          (recur (- left k)))))))

(defn- copy-chunked!
  "Copy a chunked body from `in` to `out`, chunk by chunk, refusing with
  413 before the data of a chunk that would take the body past `limit`."
  [^InputStream in ^OutputStream out limit]
  (loop [total 0]
    (let [line (read-line! in (volatile! max-chunk-line-bytes) 400)
          _ (when (nil? line) (refuse! 400 "the request ends inside its body"))
          hex (str/trim (first (str/split line #";" 2)))
          _ (when-not (re-matches #"[0-9A-Fa-f]{1,15}" hex) (refuse! 400 "a chunk size is not hexadecimal"))
          size (Long/parseLong hex 16)
          total' (+ total size)]
      (when (> total' (long limit))
        (refuse! 413 (str "the request body is larger than " limit " bytes")))
      (.write out (latin1 (str line "\r\n")))
      (if (zero? size)
        (loop []
          (let [t (read-line! in (volatile! max-chunk-line-bytes) 400)]
            (when (nil? t) (refuse! 400 "the request ends inside its trailers"))
            (.write out (latin1 (str t "\r\n")))
            (when-not (= "" t) (recur))))
        (do (copy-exactly! in out size)
            (let [end (read-line! in (volatile! 2) 400)]
              (when-not (= "" end) (refuse! 400 "a chunk does not end where its size says")))
            (.write out (latin1 "\r\n"))
            (recur total'))))))

(defn- linger-close!
  "Close `socket` after its answer: stop writing, then read and discard
  what the client still sends, at most linger-bytes for linger-ms, so the
  answer is not lost to a reset."
  [^Socket socket]
  (try
    (.shutdownOutput socket)
    (.setSoTimeout socket linger-ms)
    (let [in (.getInputStream socket)
          buf (byte-array 65536)
          deadline (+ (System/currentTimeMillis) linger-ms)]
      (loop [left (long linger-bytes)]
        (when (and (pos? left) (< (System/currentTimeMillis) deadline))
          (let [k (.read in buf 0 (int (min left (alength buf))))]
            (when (pos? k) (recur (- left k)))))))
    (catch IOException _ nil)
    (finally (.close socket))))

;; ------------------------------------------------------------ one connection

(defn- limit-of
  "The largest body the request with head `head` and `frame` may send."
  [head frame {:keys [small-limit large-limit authenticated?]}]
  (if (and (:length frame) (<= (long (:length frame)) (long small-limit)))
    small-limit
    (if (try (authenticated? head) (catch Exception _ false))
      large-limit
      small-limit)))

(defn- relay!
  "Pass the request with head `head` and body framing `frame` from `in`
  to a new connection to `backend`, then its answer to `out`."
  [head frame limit ^InputStream in ^OutputStream out ^SocketAddress backend]
  (let [ch (try (SocketChannel/open backend)
                (catch IOException _ (refuse! 502 "the server behind the gate does not answer")))]
    (with-open [^SocketChannel ch ch]
      (let [to (Channels/newOutputStream ch)
            from (Channels/newInputStream ch)]
        (.write to (forwarded-head head))
        (if (:chunked frame)
          (copy-chunked! in to limit)
          (copy-exactly! in to (:length frame)))
        (.flush to)
        (.transferTo from out)
        (.flush out)))))

(defn- serve-connection!
  "Serve the one request of the client connection `socket`."
  [^Socket socket backend opts]
  (let [out (.getOutputStream socket)
        refused (volatile! false)]
    (try
      (.setSoTimeout socket (int read-timeout-ms))
      (let [in (BufferedInputStream. (.getInputStream socket) 65536)]
        (when-let [head (read-head in)]
          (let [frame (framing head)
                limit (limit-of head frame opts)
                expect (some-> (get-in head [:headers "expect"]) str/trim str/lower-case)]
            (when (and expect (not= "100-continue" expect))
              (refuse! 417 "the only expectation met is 100-continue"))
            (when (and (:length frame) (> (long (:length frame)) (long limit)))
              (refuse! 413 (str "the request body is larger than " limit " bytes")))
            (when (and expect (or (:chunked frame) (pos? (long (:length frame)))))
              (.write out (latin1 "HTTP/1.1 100 Continue\r\n\r\n"))
              (.flush out))
            (relay! head frame limit in out backend))))
      (catch clojure.lang.ExceptionInfo e
        (if-let [status (::status (ex-data e))]
          (do (vreset! refused true)
              (try (answer! out status (ex-message e)) (catch IOException _ nil)))
          (throw e)))
      (catch java.net.SocketTimeoutException _
        (vreset! refused true)
        (try (answer! out 408 "the request was not sent in time") (catch IOException _ nil)))
      (catch IOException _ nil)
      (finally
        (if @refused
          (linger-close! socket)
          (try (.close socket) (catch IOException _ nil)))))))

;; ------------------------------------------------------------ the server

(defn start!
  "Listen on `host`:`port` (0 picks a free port) and pass every request
  on to the HTTP server at the SocketAddress `backend`, with the limits
  `small-limit` and `large-limit` and the predicate `authenticated?` of a
  request head (see the namespace). The function returned stops
  listening; its metadata names the :port listened on."
  [{:keys [host port backend] :as opts}]
  (let [server (doto (ServerSocket.)
                 (.setReuseAddress true)
                 (.bind (InetSocketAddress. (InetAddress/getByName (str host)) (int port)) 128))
        permits (Semaphore. (int max-connections))
        connection (fn [^Socket socket]
                     (if (.tryAcquire permits)
                       (doto (Thread. ^Runnable (fn []
                                                  (try (serve-connection! socket backend opts)
                                                       (finally (.release permits))))
                                      "tik-http-gate")
                         (.setDaemon true)
                         (.start))
                       (try (answer! (.getOutputStream socket) 503 "too many connections")
                            (catch IOException _ nil)
                            (finally (.close socket)))))
        acceptor (doto (Thread. ^Runnable (fn accept []
                                            (when-let [s (try (.accept server)
                                                              (catch IOException _ nil))]
                                              (connection s)
                                              (recur)))
                                "tik-http-gate-accept")
                   (.setDaemon true)
                   (.start))]
    (with-meta (fn stop []
                 (.close server)
                 (.join ^Thread acceptor 1000))
      {:port (.getLocalPort server)})))
