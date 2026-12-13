;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
;;
;; Hostile-client probes against a running `tik-server serve` on loopback,
;; one per way a front end can be made to misread a request or stop
;; answering. dev/http-front-end-probe.sh starts the server and runs this
;; with babashka:
;;
;;   bb dev/http-front-end-probe.clj PORT TOKEN-FILE [only…]
;;
;; Each probe prints one ok/FAIL line and the script exits 1 when any
;; failed. The probes speak raw HTTP/1.1 over sockets, because every one of
;; them sends something a well-behaved client library refuses to send.
(require '[clojure.string :as str])
(import '(java.io ByteArrayOutputStream)
        '(java.net InetSocketAddress Socket SocketTimeoutException))

(def port (parse-long (first *command-line-args*)))
(def token (str/trim (first (str/split-lines (slurp (second *command-line-args*))))))
(def only (set (drop 2 *command-line-args*)))
(def failures (atom 0))

(def small-limit
  "The largest body a request without credentials may carry."
  (* 64 1024))

(defn- connect
  "A socket to the server whose reads give up after `timeout-ms`."
  ^Socket [timeout-ms]
  (doto (Socket.)
    (.connect (InetSocketAddress. "127.0.0.1" (int port)) 5000)
    (.setSoTimeout (int timeout-ms))))

(defn- send!
  "Write `raw` (ISO-8859-1) to `s`; false when the server already closed it."
  [^Socket s ^String raw]
  (try (doto (.getOutputStream s) (.write (.getBytes raw "ISO-8859-1")) (.flush)) true
       (catch java.io.IOException _ false)))

(defn- read-until-close
  "Everything `s` answers until the server closes it, the read times out
  or `cap` bytes arrived, with :closed? telling which."
  [^Socket s cap]
  (let [in (.getInputStream s) out (ByteArrayOutputStream.) buf (byte-array 8192)]
    (loop []
      (let [r (try (.read in buf) (catch SocketTimeoutException _ :timeout)
                   (catch java.io.IOException _ -1))]
        (cond (= r :timeout) {:text (.toString out "ISO-8859-1") :closed? false}
              (neg? r) {:text (.toString out "ISO-8859-1") :closed? true}
              :else (do (.write out buf 0 r)
                        (if (< (.size out) cap) (recur)
                            {:text (.toString out "ISO-8859-1") :closed? false})))))))

(defn- exchange
  "Send `raw` on a fresh connection and read the answer; the status lines
  seen, the whole text and the milliseconds it took."
  ([raw] (exchange raw 15000))
  ([raw timeout-ms]
   (with-open [s (connect timeout-ms)]
     (let [t0 (System/nanoTime)]
       (send! s raw)
       (let [{:keys [text]} (read-until-close s (* 1024 1024))]
         {:statuses (mapv #(parse-long (second %)) (re-seq #"HTTP/1\.1 (\d{3})" text))
          :text text
          :ms (quot (- (System/nanoTime) t0) 1000000)})))))

(defn- fresh-answer
  "The status and latency of one ordinary request on a new connection."
  []
  (try (let [{:keys [statuses ms]} (exchange (str "GET /tickets.edn HTTP/1.1\r\nHost: localhost:" port "\r\nConnection: close\r\n\r\n") 5000)]
         {:status (first statuses) :ms ms})
       (catch java.io.IOException e {:status (str "no answer: " (ex-message e))})))

(defn- check
  "Print one ok/FAIL line for probe `id`; `ok?` decides, `detail` explains."
  [id what ok? detail]
  (if ok?
    (println (str "ok   " id " " what " (" detail ")"))
    (do (swap! failures inc)
        (println (str "FAIL " id " " what " (" detail ")")))))

(defmacro probe
  "Run `body` unless the command line named other probes than `id`."
  [id & body]
  `(when (or (empty? only) (only ~id))
     (try ~@body
          (catch Exception e#
            (check ~id "raised" false (str (.getName (class e#)) ": " (ex-message e#)))))))

(defn- head
  "A request head for `method` `path` with `headers` (a seq of [name value])."
  [method path headers]
  (str method " " path " HTTP/1.1\r\nHost: localhost:" port "\r\n"
       (apply str (for [[k v] headers] (str k ": " v "\r\n")))
       "\r\n"))

;; trailer-smuggling: a chunked body whose trailer section holds a request
;; line must never yield a second answer; the trailer is a field section and
;; a request line is not a field.
(probe "trailer-smuggling"
  (let [{:keys [statuses]} (exchange (str (head "POST" "/mcp" [["Transfer-Encoding" "chunked"]
                                                               ["Authorization" (str "Bearer " token)]
                                                               ["Accept" "application/json, text/event-stream"]
                                                               ["Content-Type" "application/json"]
                                                               ["Connection" "close"]])
                                          "2\r\n{}\r\n0\r\n"
                                          "GET /tickets.edn HTTP/1.1\r\nHost: localhost:" port "\r\n\r\n"))]
    (check "trailer-smuggling" "a request line in a trailer section is not answered as a request"
           (<= (count statuses) 1) (str "answers " statuses))))

;; pipelined-after-chunked: a well-formed chunked request followed by a
;; second request on the same connection is two requests; this pins that
;; the refusal above is the parser's and not a broken keep-alive.
(probe "keep-alive"
  (let [{:keys [statuses]} (exchange (str (head "POST" "/mcp" [["Transfer-Encoding" "chunked"]
                                                               ["Authorization" (str "Bearer " token)]
                                                               ["Accept" "application/json, text/event-stream"]
                                                               ["Content-Type" "application/json"]])
                                          "2\r\n{}\r\n0\r\n\r\n"
                                          (head "GET" "/tickets.edn" [["Connection" "close"]])))]
    (check "keep-alive" "two pipelined requests are answered twice, in order"
           (and (= 2 (count statuses)) (= 200 (second statuses))) (str "answers " statuses))))

;; header-flood: a head larger than the header limit is refused with 431
;; (or the connection dropped) at once, never parsed into a request.
(probe "header-flood"
  (let [fields (for [i (range 4000)] [(str "X-F" i) (apply str (repeat 60 "a"))])
        {:keys [statuses ms]} (exchange (head "GET" "/tickets.edn" (conj (vec fields) ["Connection" "close"])))]
    (check "header-flood" "a 256 KiB head is refused, not answered"
           (and (not-any? #{200} statuses) (< ms 2000)) (str "answers " statuses " in " ms " ms"))))

;; quadratic-header: one long field line of whitespace, the shape that
;; makes a backtracking field pattern take seconds, is refused fast.
(probe "quadratic-header"
  (let [{:keys [statuses ms]} (exchange (str "GET /tickets.edn HTTP/1.1\r\nHost: localhost:" port "\r\nX-A:"
                                             (apply str (repeat (* 60 1024) " "))
                                             "b\r\nConnection: close\r\n\r\n"))]
    (check "quadratic-header" "a 60 KiB whitespace field line is refused within 1 s"
           (and (not-any? #{200} statuses) (< ms 1000)) (str "answers " statuses " in " ms " ms"))))

;; small-body: nothing of a request without credentials is read past
;; small-limit. /mcp checks the credentials from the head and answers 401
;; without reading the body; a declared length past any limit is 413
;; before a handler runs; a body that never declares its length is cut
;; off once it passes the limit.
(defn- refused?
  "Whether `status` refuses a request without reading its body."
  [status]
  (contains? #{401 413} status))

(defn- declared-answer
  "The status of the answer to a POST /mcp head declaring `length` bytes
  without credentials, read before any of the body is sent."
  [length]
  (with-open [s (connect 10000)]
    (send! s (head "POST" "/mcp" [["Content-Type" "application/json"]
                                  ["Content-Length" (str length)]]))
    (let [{:keys [text]} (read-until-close s 65536)]
      (some-> (re-find #"HTTP/1\.1 (\d{3})" text) second parse-long))))

(probe "unauthenticated-length"
  (let [status (declared-answer (* 9 1024 1024))]
    (check "unauthenticated-length" "9 MiB declared without credentials is refused before it is sent"
           (refused? status) (str "answer " status))))

(probe "past-every-limit"
  (let [status (declared-answer (inc (* 64 1024 1024)))]
    (check "past-every-limit" "a length past 64 MiB is refused with 413 before it is sent"
           (= 413 status) (str "answer " status))))

(probe "unauthenticated-small"
  (let [body (apply str (repeat (* 1024 1024) "a"))
        {:keys [statuses]} (exchange (str (head "POST" "/mcp" [["Content-Type" "application/json"]
                                                               ["Content-Length" (str (count body))]
                                                               ["Connection" "close"]])
                                          body))]
    (check "unauthenticated-small" "1 MiB without credentials is refused"
           (and (= 1 (count statuses)) (refused? (first statuses))) (str "answers " statuses))))

(probe "unauthenticated-chunked"
  (with-open [s (connect 10000)]
    (send! s (head "POST" "/mcp" [["Content-Type" "application/json"] ["Transfer-Encoding" "chunked"]]))
    (let [chunk (str "10000\r\n" (apply str (repeat 65536 "a")) "\r\n")
          sent (loop [n 0] (if (and (< n 256) (send! s chunk)) (recur (inc n)) n))
          {:keys [text]} (read-until-close s 65536)
          status (some-> (re-find #"HTTP/1\.1 (\d{3})" text) second parse-long)]
      (check "unauthenticated-chunked" "an endless chunked body without credentials is refused within 2 MiB"
             (and (refused? status) (<= sent 32)) (str "answer " status " after " sent " chunks of 64 KiB")))))

;; authenticated: with the /mcp bearer token, a body past small-limit
;; reaches the handler, up to MCP's own 1 MiB message limit; it is
;; answered as JSON-RPC, so anything but 413 means the front end let it
;; through.
(probe "authenticated-past-small"
  (let [body (str "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"pad\":\""
                  (apply str (repeat (* 900 1024) "a")) "\"}}")
        {:keys [statuses]} (exchange (str (head "POST" "/mcp" [["Content-Type" "application/json"]
                                                               ["Accept" "application/json, text/event-stream"]
                                                               ["Authorization" (str "Bearer " token)]
                                                               ["Content-Length" (str (count body))]
                                                               ["Connection" "close"]])
                                          body)
                                     60000)]
    (check "authenticated-past-small" (str "a 900 KiB message with the bearer token passes the " small-limit "-byte limit")
           (and (seq statuses) (not-any? #{413} statuses)) (str "answers " statuses))))

;; pinned-and-slow: many connections that each hold an unfinished request
;; (a head without its blank line, a body that never comes) must neither
;; exhaust a pool nor delay an ordinary client. The server may answer that
;; client 429 once its per-address rate limit has counted the requests
;; before it, all from the same loopback address; any answer within a
;; second shows it is still serving.
(probe "slow-clients"
  (let [n 1000
        socks (vec (for [i (range n)]
                     (try (let [s (connect 60000)]
                            (send! s (if (even? i)
                                       (str "GET /tickets.edn HTTP/1.1\r\nHost: localhost:" port "\r\n")
                                       (head "POST" "/mcp" [["Authorization" (str "Bearer " token)]
                                                            ["Content-Type" "application/json"]
                                                            ["Content-Length" "1000"]])))
                            s)
                          (catch java.io.IOException _ nil))))
        opened (count (filter some? socks))
        during (fresh-answer)]
    (doseq [^Socket s socks :when s] (.close s))
    (check "slow-clients" (str n " half-sent requests leave an ordinary client answered within 1 s")
           (and (contains? #{200 429} (:status during)) (< (:ms during) 1000) (= n opened))
           (str opened " opened, fresh client " during))))

;; idle-timeout: a connection that sends nothing after its first bytes is
;; closed by the server within its idle timeout, so silent connections do
;; not accumulate.
(probe "idle-timeout"
  (with-open [s (connect 75000)]
    (send! s "GET /tickets.edn HTTP/1.1\r\n")
    (let [t0 (System/nanoTime)
          {:keys [closed?]} (read-until-close s 65536)
          s-elapsed (quot (- (System/nanoTime) t0) 1000000000)]
      (check "idle-timeout" "a silent half-sent request is closed within 60 s"
             (and closed? (<= s-elapsed 60)) (str (if closed? "closed" "still open") " after " s-elapsed " s")))))

;; slow-body: a body trickling in far below the minimum data rate is
;; refused long before the idle timeout would close it.
(probe "slow-body"
  (with-open [s (connect 5000)]
    (send! s (head "POST" "/mcp" [["Authorization" (str "Bearer " token)]
                                  ["Content-Type" "application/json"]
                                  ["Content-Length" "100000"]]))
    (.setSoTimeout s 100)
    (let [t0 (System/nanoTime)
          ;; refused: an answer, a closed connection or a failed write
          answered? (fn [] (try (not= -2 (try (.read (.getInputStream s))
                                                (catch SocketTimeoutException _ -2)))
                                (catch java.io.IOException _ true)))
          refused (loop [i 0]
                    (when (< i 20)
                      (if (or (not (send! s "a")) (answered?))
                        (quot (- (System/nanoTime) t0) 1000000000)
                        (do (Thread/sleep 2000) (recur (inc i))))))]
      (check "slow-body" "a body sent at 0.5 bytes per second is refused within 40 s"
             (some? refused) (if refused (str "refused after " refused " s") "still read after 40 s")))))

;; write-timeout: a client that pipelines requests and never reads the
;; answers must not keep a connection (or a thread) forever, and others
;; are answered meanwhile.
(probe "unread-answers"
  (with-open [s (connect 90000)]
    (.setReceiveBufferSize s 4096)
    (let [one (head "GET" "/tickets.edn" [])
          sent (loop [n 0] (if (and (< n 20000) (send! s one)) (recur (inc n)) n))
          during (fresh-answer)
          t0 (System/nanoTime)
          _ (Thread/sleep 70000)
          ;; a server that gave up closed the connection, so at most what
          ;; the two socket buffers hold arrives before the close; one that
          ;; still writes keeps answering past 4 MiB
          _ (.setSoTimeout s 5000)
          {:keys [closed?]} (read-until-close s (* 4 1024 1024))
          s-elapsed (quot (- (System/nanoTime) t0) 1000000000)]
      (check "unread-answers" "a client that never reads is dropped and others are answered"
             (and closed? (= 200 (:status during)))
             (str sent " requests sent, fresh client " during ", " (if closed? "closed" "still open")
                  " " s-elapsed " s later")))))

;; accept-loop: running out of descriptors refuses connections for a
;; while but never stops the server accepting once they are free again.
;; The driver starts the server with a low descriptor limit for this.
(probe "accept-loop"
  (let [socks (vec (keep (fn [_] (try (connect 2000) (catch java.io.IOException _ nil))) (range 400)))
        _ (doseq [^Socket s socks] (.close s))
        _ (Thread/sleep 1000)
        after (fresh-answer)]
    (check "accept-loop" "the server answers again after its descriptors ran out"
           (= 200 (:status after)) (str (count socks) " connections opened, then " after))))

(println (if (zero? @failures) "all probes passed" (str @failures " probe(s) failed")))
(System/exit (if (zero? @failures) 0 1))
