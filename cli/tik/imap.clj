;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.imap
  "A minimal IMAP-over-TLS client: exactly the subset needed to fetch new
  mail — LOGIN, NAMESPACE, LIST, SELECT, UID SEARCH, UID FETCH
  BODY.PEEK[] and IDLE — and nothing more. No mail library: jakarta.mail's Java classes are absent on
  babashka and fight GraalVM native-image, whereas an SSLSocket and a
  line-plus-literal protocol run identically on both. MIME/DKIM/routing
  are handled downstream by the existing bridge; this layer only moves
  raw RFC822 bytes off the server.

  The protocol runs against a plain input/output stream pair (`session`,
  `fetch-since`), so it is testable end-to-end against in-memory streams;
  `connect` supplies the real TLS socket. Bytes are read as ISO-8859-1
  (each octet -> one char) so a message round-trips losslessly into the
  MIME decoder."
  (:require [clojure.string :as str]
            [tik.netmail :as net :refer [read-line-crlf]])
  (:import (java.io ByteArrayOutputStream InputStream OutputStream
                    OutputStreamWriter)
           (java.net Socket)
           (java.nio.charset StandardCharsets)
           (java.util Base64)))

(defn- read-n
  "Exactly n octets as a latin-1 string — an IMAP literal payload."
  ^String [^InputStream in n]
  (let [buf (ByteArrayOutputStream.)]
    (loop [left n]
      (if (pos? left)
        (let [b (.read in)]
          (if (= b -1)
            (String. (.toByteArray buf) StandardCharsets/ISO_8859_1)
            (do (.write buf b) (recur (dec left)))))
        (String. (.toByteArray buf) StandardCharsets/ISO_8859_1)))))

(defn- read-response
  "Read one full tagged response: every untagged `*` line — splicing in
  any `{n}` literal payloads — until the line beginning with `tag`.
  Returns {:status :ok|:no|:bad :lines [line…] :literals [payload…]}."
  [^InputStream in tag]
  (loop [lines [] literals []]
    (let [line (read-line-crlf in)]
      (if (nil? line)
        {:status :bad :lines lines :literals literals :eof true}
        (let [lit (when-let [[_ n] (re-find #"\{(\d+)\}$" line)]
                    (read-n in (parse-long n)))
              lines' (conj lines line)
              literals' (cond-> literals lit (conj lit))]
          (if (str/starts-with? line (str tag " "))
            {:status (cond (str/starts-with? line (str tag " OK")) :ok
                           (str/starts-with? line (str tag " NO")) :no
                           :else :bad)
             :lines lines' :literals literals'}
            (recur lines' literals')))))))

(defprotocol Session
  (cmd [_ line] "Send one tagged command; block for and return its response map.")
  (idle! [_] "Run one IMAP IDLE cycle; see the idle! wrapper for semantics."))

(defn session
  "An IMAP command session over an already-open input/output stream pair.
  Tags commands `a1`, `a2`, … and blocks for each tagged completion; the
  server greeting is consumed on construction."
  [^InputStream in ^OutputStream out]
  (let [w (OutputStreamWriter. out StandardCharsets/ISO_8859_1)
        n (atom 0)]
    (read-line-crlf in)                                   ; greeting
    (reify Session
      (cmd [_ line]
        (let [tag (str "a" (swap! n inc))]
          (.write w (str tag " " line "\r\n"))
          (.flush w)
          (read-response in tag)))
      ;; One IMAP IDLE cycle (RFC 2177): announce IDLE, wait for the
      ;; server to PUSH activity — returning the new `* n EXISTS` count —
      ;; or for the socket read to time out (nil, a refresh signal), then
      ;; DONE and consume the completion. The caller bounds the wait with
      ;; the socket read timeout so IDLE is re-issued before the ~29-min
      ;; server drop. Correctness never rides on the push: a nil wake still
      ;; drives a cursor fetch, so a missed notification only costs latency.
      (idle! [_]
        (let [tag (str "a" (swap! n inc))]
          (.write w (str tag " IDLE\r\n")) (.flush w)
          (read-line-crlf in)                             ; "+ idling"
          (let [exists (loop []
                         (let [l (try (read-line-crlf in)
                                      (catch java.net.SocketTimeoutException _ ::timeout))]
                           (cond
                             (or (= l ::timeout) (nil? l)) nil
                             :else (if-let [m (re-find #"(?i)^\* (\d+) EXISTS" l)]
                                     (parse-long (second m))
                                     (recur)))))]         ; ignore RECENT etc., keep waiting
            (.write w "DONE\r\n") (.flush w)
            (loop []                                       ; drain to the tagged completion
              (let [l (read-line-crlf in)]
                (when (and l (not (str/starts-with? l (str tag " ")))) (recur))))
            exists))))))

;; ---------------------------------------------------------------- names

(defn- printable?
  "Whether `c` is printable US-ASCII, the only characters a mailbox name
  carries on the wire unencoded."
  [c]
  (<= 0x20 (int c) 0x7e))

(defn encode-name
  "A mailbox name as the server spells it: modified UTF-7 (RFC 3501
  5.1.3). Printable ASCII stands for itself, `&` becomes `&-`, and every
  run of other characters becomes `&`, its UTF-16BE bytes in base64 with
  `,` for `/` and no padding, and `-`."
  ^String [^String s]
  (let [sb (StringBuilder.)
        n (.length s)
        enc (.withoutPadding (Base64/getEncoder))]
    (loop [i 0]
      (if (>= i n)
        (str sb)
        (let [c (.charAt s i)]
          (cond
            (= c \&) (do (.append sb "&-") (recur (inc i)))
            (printable? c) (do (.append sb c) (recur (inc i)))
            :else (let [j (loop [j i]
                            (if (and (< j n) (not (printable? (.charAt s j)))) (recur (inc j)) j))
                        b64 (.encodeToString enc (.getBytes (subs s i j) StandardCharsets/UTF_16BE))]
                    (.append sb "&")
                    (.append sb (str/replace b64 "/" ","))
                    (.append sb "-")
                    (recur j))))))))

(defn- base64-bytes
  "The bytes of an unpadded modified-base64 run, or nil when it is not one."
  ^bytes [^String b64]
  (when (re-matches #"[A-Za-z0-9+,]+" b64)
    (let [padded (case (int (mod (count b64) 4)) 0 b64 2 (str b64 "==") 3 (str b64 "=") nil)]
      (when padded
        (try (.decode (Base64/getDecoder) (str/replace padded "," "/"))
             (catch IllegalArgumentException _ nil))))))

(defn decode-name
  "A mailbox name the server sent, decoded from modified UTF-7; nil when
  it is not valid modified UTF-7 (an unprintable or 8-bit octet, an
  unterminated or malformed `&…-` run)."
  [^String raw]
  (when (and (string? raw) (every? printable? raw))
    (let [sb (StringBuilder.)
          n (count raw)]
      (loop [i 0]
        (if (>= i n)
          (str sb)
          (let [c (.charAt raw i)]
            (if (not= c \&)
              (do (.append sb c) (recur (inc i)))
              (when-let [j (str/index-of raw "-" (inc i))]
                (if (= j (inc i))
                  (do (.append sb "&") (recur (inc (long j))))
                  (let [bs (base64-bytes (subs raw (inc i) j))]
                    (when (and bs (pos? (alength bs)) (even? (alength bs)))
                      (.append sb (String. bs StandardCharsets/UTF_16BE))
                      (recur (inc (long j))))))))))))))

(defn- quoted
  "An encoded mailbox name as an IMAP quoted string. A name holding an
  octet outside printable ASCII (CR, LF, NUL, 8-bit) cannot be quoted and
  is refused rather than sent, so a name never splits a command line."
  [^String raw]
  (when-not (every? printable? raw)
    (throw (ex-info (str "imap: the mailbox name " (pr-str raw) " cannot be sent as a quoted string")
                    {:reason :imap/unquotable})))
  (str "\"" (-> raw (str/replace "\\" "\\\\") (str/replace "\"" "\\\"")) "\""))

(defn quote-name
  "A mailbox name, encoded and quoted for a command."
  [mailbox]
  (quoted (encode-name (str mailbox))))

(defn- parse-items
  "The parenthesised lists, quoted strings and atoms of a response line:
  a list as a vector, a quoted string as {:q text}, anything else as
  {:a text}. Total over any input: a stray `)` or an unterminated list or
  string ends the parse."
  [^String s]
  (let [n (count s)
        i (volatile! 0)
        ws! #(while (and (< @i n) (= \space (.charAt s @i))) (vswap! i inc))
        item (fn item []
               (ws!)
               (when (< @i n)
                 (let [c (.charAt s @i)]
                   (cond
                     (= c \)) nil
                     (= c \() (do (vswap! i inc)
                                  (loop [acc []]
                                    (ws!)
                                    (cond
                                      (>= @i n) acc
                                      (= \) (.charAt s @i)) (do (vswap! i inc) acc)
                                      :else (if-let [x (item)] (recur (conj acc x)) acc))))
                     (= c \") (let [sb (StringBuilder.)]
                                (vswap! i inc)
                                (loop []
                                  (when (< @i n)
                                    (let [ch (.charAt s @i)]
                                      (vswap! i inc)
                                      (cond
                                        (= ch \") nil
                                        (= ch \\) (do (when (< @i n)
                                                        (.append sb (.charAt s @i))
                                                        (vswap! i inc))
                                                      (recur))
                                        :else (do (.append sb ch) (recur))))))
                                {:q (str sb)})
                     :else (let [start @i]
                             (while (and (< @i n) (not (#{\space \( \) \"} (.charAt s @i))))
                               (vswap! i inc))
                             {:a (subs s start @i)})))))]
    (loop [acc []]
      (if-let [x (item)] (recur (conj acc x)) acc))))

(defn namespaces
  "The account's namespaces (RFC 2342) as {:personal [prefix…] :other
  [prefix…] :shared [prefix…]}, each prefix as the server spells it. A
  server without NAMESPACE has only the personal namespace \"\"."
  [s]
  (let [{:keys [status lines]} (cmd s "NAMESPACE")
        line (when (= :ok status)
               (some #(second (re-matches #"(?i)\* NAMESPACE (.*)" %)) lines))]
    (if-not line
      {:personal [""] :other [] :shared []}
      (let [[p o sh] (parse-items line)
            prefixes (fn [g] (if (vector? g)
                               (vec (keep #(when (vector? %) (:q (first %))) g))
                               []))]
        {:personal (prefixes p) :other (prefixes o) :shared (prefixes sh)}))))

(defn list-folders
  "Every mailbox LIST \"\" \"*\" names, as [{:raw name :flags #{\"\\\\noselect\" …}}],
  the name as the server spells it and the flags in lower case. A name
  sent as a literal is read from it."
  [s]
  (let [{:keys [status lines literals] :as r} (cmd s "LIST \"\" \"*\"")]
    (when-not (= :ok status)
      (throw (ex-info "imap: LIST failed" {:reason :imap/list :response (last (:lines r))})))
    (loop [[l & more] lines unread literals acc []]
      (if (nil? l)
        acc
        (let [literal? (re-find #"\{\d+\}$" l)
              lit (when literal? (first unread))
              unread' (if literal? (rest unread) unread)]
          (if-let [body (second (re-matches #"(?i)\* LIST (.*)" l))]
            (let [[flags _delim name] (parse-items body)
                  raw (cond
                        (and literal? (:a name) (re-matches #"\{\d+\}" (:a name))) lit
                        (:q name) (:q name)
                        (:a name) (:a name))]
              (recur more unread'
                     (cond-> acc
                       (and (string? raw) (vector? flags))
                       (conj {:raw raw
                              :flags (into #{} (keep #(some-> (:a %) str/lower-case)) flags)}))))
            (recur more unread' acc)))))))

(defn pattern?
  "Whether a `:folders` entry is a prefix pattern, a string ending in `*`,
  such as \"suppliers/*\": every folder of the account whose name starts
  with what comes before the `*`."
  [entry]
  (and (string? entry) (str/ends-with? entry "*")))

(defn- inbox?
  "Whether `raw` names the INBOX, which IMAP spells case-insensitively."
  [^String raw]
  (= "INBOX" (str/upper-case raw)))

(defn personal?
  "Whether the folder spelt `raw` lies in the account's own namespace: the
  longest namespace prefix it starts with is a personal one, and no other
  namespace has a prefix as long. INBOX always does. A folder under an
  other-users or shared prefix belongs to somebody else."
  [ns ^String raw]
  (or (inbox? raw)
      (let [cands (for [[kind ps] ns p ps :when (str/starts-with? raw p)] [(count p) kind])]
        (when (seq cands)
          (let [longest (apply max (map first cands))]
            (every? #(= :personal (second %)) (filter #(= longest (first %)) cands)))))))

(defn resolve-folders
  "The folders a mailbox reads, from its `:folders` entries, the LIST
  `listing` and the namespaces `ns`: every explicit name as written, then
  the selectable folders of the account's own namespace whose decoded
  name starts with a pattern's prefix, sorted. Returns {:folders [{:name
  :raw}…] :unmatched [pattern…] :undecodable [raw…]}: a pattern matching
  nothing and a folder whose name is not modified UTF-7 are reported,
  never read."
  [entries listing ns]
  (let [patterns (filter pattern? entries)
        own (for [{:keys [raw flags]} listing
                  :when (not (or (flags "\\noselect") (flags "\\nonexistent")))
                  :when (personal? ns raw)]
              {:raw raw :name (if (inbox? raw) "INBOX" (decode-name raw))})
        named (filter :name own)
        matches (into {} (for [pat patterns
                               :let [prefix (subs pat 0 (dec (count pat)))]]
                           [pat (sort-by :name (filter #(str/starts-with? (:name %) prefix) named))]))
        explicit (for [e entries :when (not (pattern? e))] {:name e :raw (encode-name e)})]
    {:folders (loop [[f & more] (concat explicit (sort-by :name (mapcat val matches)))
                     seen #{} acc []]
                (cond
                  (nil? f) acc
                  (seen (:name f)) (recur more seen acc)
                  :else (recur more (conj seen (:name f)) (conj acc f))))
     :unmatched (vec (sort (keep (fn [[pat fs]] (when (empty? fs) pat)) matches)))
     :undecodable (when (seq patterns) (vec (sort (map :raw (remove :name own)))))}))

(defn folder-entries
  "The folder entries of a mailbox's :imap settings: its `:folders`, or
  its one `:mailbox` (INBOX when neither is given)."
  [{:keys [folders mailbox]}]
  (or (not-empty folders) [(or mailbox "INBOX")]))

(defn current-folders
  "The folders a session reads now: the explicit entries as they are, and
  the patterns resolved against LIST and NAMESPACE, asked anew on every
  call so a folder created since the last call is included."
  [s conn]
  (let [entries (folder-entries conn)]
    (if (some pattern? entries)
      (resolve-folders entries (list-folders s) (namespaces s))
      {:folders (mapv (fn [e] {:name e :raw (encode-name e)}) entries) :unmatched [] :undecodable []})))

(defn- report-resolution!
  "Say on stdout which patterns match nothing and which folders cannot be
  decoded. Neither is an error: a tag folder may not exist yet."
  [conn {:keys [unmatched undecodable]}]
  (doseq [p unmatched]
    (println (str "imap: " (:user conn) ": folder pattern " (pr-str p) " matches no folder")))
  (doseq [r undecodable]
    (println (str "imap: " (:user conn) ": skipping folder " (pr-str r) ", its name is not modified UTF-7"))))

;; ---------------------------------------------------------------- commands

(defn login! [s user pass]
  (let [{:keys [status] :as r} (cmd s (str "LOGIN " (pr-str (str user)) " " (pr-str (str pass))))]
    (when-not (= :ok status)
      (throw (ex-info "imap: LOGIN failed (check user/password)"
                      {:reason :imap/login :response (last (:lines r))})))
    s))

(defn- select-raw!
  "SELECT the folder spelt `raw` on the wire, shown as `shown` in errors.
  Returns {:exists n :uidvalidity v :uidnext u}, each nil when the server
  did not say."
  [s raw shown]
  (let [{:keys [status lines] :as r} (cmd s (str "SELECT " (quoted raw)))
        code (fn [re] (some #(some-> (re-find re %) second parse-long) lines))]
    (when-not (= :ok status)
      (throw (ex-info (str "imap: cannot SELECT " (pr-str shown))
                      {:reason :imap/select :response (last (:lines r))})))
    {:exists (code #"(?i)^\* (\d+) EXISTS")
     :uidvalidity (code #"(?i)\[UIDVALIDITY (\d+)\]")
     :uidnext (code #"(?i)\[UIDNEXT (\d+)\]")}))

(defn select!
  "SELECT a mailbox by its name, encoded and quoted for the wire."
  [s mailbox]
  (select-raw! s (encode-name (str mailbox)) mailbox)
  s)

(defn search-uids
  "UIDs matching an IMAP search key (e.g. \"UNSEEN\", \"ALL\", \"UID
  n:*\"). Parses the untagged `* SEARCH …` line; [] on a NO/BAD."
  [s search-key]
  (let [{:keys [status lines]} (cmd s (str "UID SEARCH " search-key))]
    (if (not= :ok status)
      []
      (->> lines
           (some #(second (re-matches #"(?i)\* SEARCH\s*(.*)" %)))
           str
           (re-seq #"\d+")
           (mapv parse-long)))))

(defn fetch-raw
  "The raw RFC822 message for one UID via BODY.PEEK[] — PEEK so the
  \\Seen flag is untouched and the fetch stays a pure, repeatable read.
  Returns the latin-1 message string, or nil if no literal came back."
  [s uid]
  (first (:literals (cmd s (str "UID FETCH " uid " (BODY.PEEK[])")))))

(defn fetch-since
  "Fetch every message matching `search-key` (default \"UNSEEN\") from an
  open, selected session. Returns [{:uid n :raw \"…\"} …] in UID order.
  Read-only: BODY.PEEK never sets \\Seen, so re-running re-fetches the
  same set and downstream content-addressing dedups it."
  ([s] (fetch-since s "UNSEEN"))
  ([s search-key]
   (->> (search-uids s search-key)
        (keep (fn [uid] (when-let [raw (fetch-raw s uid)] {:uid uid :raw raw})))
        vec)))

(defn connect
  "Open a session to an IMAP server — implicit TLS on port 993 by default,
  or plaintext (port 143) when the config sets `:tls false` for a
  loopback/trusted-relay mailbox. Returns {:session … :socket …}; the
  caller LOGINs/SELECTs and closes the socket when done."
  [{:keys [host port] :as conn}]
  (let [tls? (not (false? (:tls conn true)))]
    (try
      (let [sock ^Socket (if tls? (net/tls-socket host port 993) (net/plain-socket host port 143))]
        {:socket sock
         :session (session (.getInputStream sock) (.getOutputStream sock))})
      ;; a server that is down / unresolvable is an OPERATIONAL error, not a
      ;; bug: fail well with a clean ex-info instead of leaking a raw
      ;; ConnectException/UnknownHostException to the "bug in tik" handler.
      (catch java.io.IOException e
        (throw (ex-info (str "imap: cannot connect to " host ":" (or port (if tls? 993 143))
                             " — " (ex-message e))
                        {:reason :imap/connect :host host} e))))))

(defn- uid-label
  "How a message is named in the output: its UID alone for a mailbox that
  reads one `:mailbox`, the folder and the UID for one with `:folders`,
  since a UID is unique only within its folder."
  [conn folder uid]
  (if (seq (:folders conn)) (str (pr-str (:name folder)) ":" uid) uid))

(defn fetch-messages
  "The whole client: connect, LOGIN, resolve the folders, SELECT and fetch
  each, LOGOUT, close. Returns [{:uid :raw} …], folder by folder. A
  folder named explicitly that cannot be selected fails the poll; a
  pattern that matches nothing is reported on stdout. Network/auth
  failures surface as ex-info (fail-well); the socket is always closed."
  [{:keys [search] :as conn}]
  (let [{:keys [^Socket socket session]} (connect conn)]
    (try
      (login! session (:user conn) (:password conn))
      (let [{:keys [folders] :as resolution} (current-folders session conn)
            _ (report-resolution! conn resolution)
            msgs (into [] (mapcat (fn [{:keys [raw] shown :name :as f}]
                                    (select-raw! session raw shown)
                                    (map #(update % :uid (partial uid-label conn f))
                                         (fetch-since session (or search "UNSEEN")))))
                       folders)]
        (try (cmd session "LOGOUT") (catch Exception _ nil))
        msgs)
      (finally
        (try (.close socket) (catch Exception _ nil))))))

(def ^:dynamic *watch-cycles*
  "nil in production (idle forever); a positive integer in tests caps the
  number of IDLE iterations so the loop terminates."
  nil)

(def single-folder-poll-ms
  "How long one IDLE waits by default when a mailbox reads one folder:
  below the ~29-minute drop servers apply to an idle connection."
  (* 25 60 1000))

(def several-folders-poll-ms
  "How long one IDLE waits by default when a mailbox reads several folders
  or a pattern: the folders beside the IDLE one are read on every wake,
  so this bounds how late their mail and a newly created folder are seen."
  (* 5 60 1000))

(defn poll-ms
  "The longest one IDLE waits for `conn`: its `:poll-ms`, else the default
  for one folder or for several."
  [conn]
  (let [entries (folder-entries conn)]
    (int (or (:poll-ms conn)
             (if (or (< 1 (count entries)) (some pattern? entries))
               several-folders-poll-ms
               single-folder-poll-ms)))))

(defn- visit-folder!
  "Read what is new in one folder and return its cursor {:uidvalidity
  :next}. The first visit, or one after the server changed the folder's
  UIDVALIDITY, sweeps it with `search-key`; every later visit fetches the
  UIDs from the cursor on, read or unread, so mail that arrived while the
  watch was busy elsewhere or disconnected is never skipped."
  [s conn {:keys [raw] shown :name :as folder} cursor search-key handle]
  (let [{:keys [uidvalidity uidnext]} (select-raw! s raw shown)
        deliver! (fn [uid msg] (handle (uid-label conn folder uid) msg))]
    (if (or (nil? cursor) (not= uidvalidity (:uidvalidity cursor)))
      (let [msgs (fetch-since s search-key)]
        (doseq [{:keys [uid raw]} msgs] (deliver! uid raw))
        {:uidvalidity uidvalidity
         :next (or uidnext
                   (inc (long (reduce max 0 (concat (map :uid msgs) (search-uids s "ALL"))))))})
      (let [from (long (:next cursor))
            uids (sort (filter #(>= (long %) from) (search-uids s (str "UID " from ":*"))))]
        (doseq [uid uids]
          (when-let [msg (fetch-raw s uid)] (deliver! uid msg)))
        {:uidvalidity uidvalidity
         :next (max from (long (or uidnext 0)) (if (seq uids) (inc (long (last uids))) 0))}))))

(defn watch
  "Hold a persistent IMAP connection and deliver mail as it arrives, via
  IMAP IDLE — the long-running counterpart to fetch-messages. On connect
  it LOGINs and then loops: resolve the folders (patterns against LIST
  and NAMESPACE, every time), read each one, and IDLE on the first of
  them until the server pushes activity or `poll-ms` elapses, then read
  every folder again. IDLE watches one folder per connection, so the
  other folders of the mailbox are read on every wake: the IDLE folder's
  mail arrives at once, the others' within `poll-ms` (five minutes by
  default when there are several). Each folder keeps a UID cursor
  across reconnects; its first visit sweeps it with `:search`.

  Any failure closes the socket, says why on `*err*`, and reconnects
  with exponential backoff (1 s doubling to 60 s, back to 1 s once a
  session got as far as IDLE). Runs until the process is killed.
  Correctness is the caller's `handle` (idempotent, loop-safe); this only
  decides WHEN to deliver, so a dropped connection or a missed push never
  loses or double-books mail — the cursor read covers it, and dedup
  absorbs overlap.

  A refusal that no retry can fix — plaintext to a remote host — ends
  the watch by throwing instead of retrying forever."
  [{:keys [search] :as conn} handle]
  (let [poll (poll-ms conn)
        remaining (atom *watch-cycles*)
        more? #(or (nil? @remaining) (pos? @remaining))
        cursors (atom {})
        reported (atom nil)]
    (loop [backoff 1000]
      (when (more?)
        (let [idled? (atom false)
              reconnect?
              (try
                (let [{:keys [^Socket socket session]} (connect conn)]
                  (try
                    (login! session (:user conn) (:password conn))
                    (.setSoTimeout socket poll)
                    (loop []
                      (let [{:keys [folders] :as resolution} (current-folders session conn)
                            idle-folder (first folders)]
                        (when (not= @reported (dissoc resolution :folders))
                          (reset! reported (dissoc resolution :folders))
                          (report-resolution! conn resolution))
                        ;; the IDLE folder last, so it stays selected for IDLE
                        (doseq [f (concat (rest folders) (take 1 folders))]
                          (when-not (contains? @cursors (:name f))
                            (println (str "imap: " (:user conn) ": reading folder " (pr-str (:name f)))))
                          (swap! cursors assoc (:name f)
                                 (visit-folder! session conn f (get @cursors (:name f))
                                                (or search "UNSEEN") handle)))
                        (when (more?)
                          (when @remaining (swap! remaining dec))
                          (if idle-folder
                            (idle! session)
                            (Thread/sleep (long poll)))
                          (reset! idled? true)
                          (recur))))
                    false
                    (finally
                      (try (.close socket) (catch Exception _ nil)))))
                (catch clojure.lang.ExceptionInfo e
                  (when (= :mail/plaintext-refused (:reason (ex-data e))) (throw e))
                  (binding [*out* *err*] (println (str (ex-message e) "; reconnecting")))
                  true)
                (catch Exception e
                  (binding [*out* *err*]
                    (println (str "imap: connection to " (:host conn) " dropped ("
                                  (.getSimpleName (class e)) (some->> (ex-message e) (str ": "))
                                  "); reconnecting")))
                  true))
              backoff (if @idled? 1000 backoff)]
          (when (and reconnect? (more?))
            (Thread/sleep (long backoff))
            (recur (min (* backoff 2) 60000))))))))
