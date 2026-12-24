;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.notifier
  "`tik-server notify`: a local process that watches one or more stores, re-derives
  every ticket whose log changed, verifies it, and pushes a HINT of each
  stage change, and of each change of a fact a subscriber named, to the
  local subscribers that asked for it (ADR 0040, ADR 0049). The
  decisions are pure functions in tik.notify; this namespace observes the
  stores, owns the socket, runs the sinks and keeps the cursor.

  Subscribers connect to a Unix socket in a directory only this user can
  enter, and every connection's peer credentials are checked again on
  accept, so nothing reaches a hint from another user or another host.
  There is no network listener. Two subscribers ship with tik:

    tik-server notify watch    prints each hint as one JSON line, for Claude
                               Code's Monitor tool or any script
    tik-server notify channel  a stdio MCP server that forwards each hint as a
                               Claude Code channel event

  and configured command sinks run a program per hint without a shell
  (notify-send for a desktop notification, for example).

  Delivery never touches the log (ADR 0019): the cursor that keeps a
  restart from repeating old hints is disposable state under
  $XDG_STATE_HOME, and losing it costs one silent baseline."
  (:require [briko.edn :as edn]
            [briko.fs :as bfs]
            [briko.paths :as paths]
            [briko.process :as proc]
            [briko.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [read-edn-file]]
            [tik.canonical :as canonical]
            [tik.cli-core :as core :refer [die]]
            [tik.notify :as n]
            [tik.query :as query]
            [tik.reduce :as red]
            [tik.select :as select]
            [tik.store-watch :as watch])
  (:import (clojure.lang ExceptionInfo)
           (java.io BufferedReader File InputStreamReader OutputStream Reader)
           (java.net StandardProtocolFamily UnixDomainSocketAddress)
           (java.nio.channels Channels ServerSocketChannel SocketChannel)
           (java.nio.file Files LinkOption Path)
           (java.nio.file.attribute BasicFileAttributes FileAttribute PosixFilePermissions)
           (java.time Duration)))

;; Lines on the socket are read within briko's default bounds; a
;; subscription request is already capped at tik.notify/max-request-bytes
;; before it is parsed. Lines on the channel's stdin are capped at
;; max-channel-line-bytes (see cmd-channel).
(defn- json-parse
  "The JSON text `s` parsed through briko.json."
  [s] (json/parse-string s))
(defn- json-emit
  "`x` written as JSON through briko.json."
  [x] (json/write-string x))

(defn- log
  "Print the `parts` to stderr as one tik notify line."
  [& parts]
  (binding [*out* *err*]
    (println (str/join " " (cons "tik notify:" parts)))))

(defn- path-of
  "The java.nio Path of `f`."
  ^Path [f] (.toPath (io/file (str f))))
(def ^:private no-follow (make-array LinkOption 0))

(def ^:private process-owner
  (delay (let [f (Files/createTempFile "tik-notify-owner" ".tmp" (make-array FileAttribute 0))]
           (try (.getName (Files/getOwner f (make-array LinkOption 0)))
                (finally (Files/deleteIfExists f))))))

(defn- me
  "The operating-system user this process runs as: the owner of a file it
  has just created. The user.name property would do on most days, but any
  code in the process may set it, and the socket's access check must not
  rest on something that cheap to change."
  []
  @process-owner)

;; ------------------------------------------------------------ observing

(defn fact-digests
  "{fact-name digest} for every fact path the ticket state `state` has
  seen: a digest of the fact's status and value as `tik status` reads
  them, so an assertion, a retraction, a dispute or a conflict each
  changes it. The digest stands in for the value, which never leaves the
  derivation."
  [state]
  (into {} (for [path (keys (:facts state))
                 :let [{:keys [status value]} (red/fact-status state path)
                       text (try (canonical/emit [status value])
                                 (catch Exception _ (pr-str [status value])))]]
             [(n/fact-path-name path) (subs (canonical/sha256-hex text) 0 16)])))

(defn- signature-pending
  "The reason a ticket that could not derive is waiting for a signature,
  or nil when its refusal stands: the ticket is new to the cursor (its
  create is not among the `seen` event ids) and its create event is
  uncredited only because neither a composite `.csig.` nor an SSHSIG
  `.sig.` sidecar names it yet, the state of a write that appended the
  event and has not put its signature. A create the cursor already saw
  verified, one with a sidecar that does not credit, and one with only a
  legacy `.sig.` that will never gain a composite one are refused."
  [s id seen ^Exception e]
  (let [{:keys [reason uncredited]} (ex-data e)
        create (first (filter #(= :ticket/create (:type %)) uncredited))]
    (when (and (= :credit/create-uncredited reason)
               (= :credit/unsigned (:reason create))
               (not (contains? (set seen) (str (:event create))))
               (not (contains? (core/signed-event-ids s id) (str (:event create)))))
      (ex-message e))))

(defn observe
  "One ticket's observation for tik.notify/advance, plus its selector row
  under :row for routing. Derivation reads the signed log afresh; nothing
  is carried over from an earlier reading."
  [s id fp seen t]
  (try
    (let [ctx (assoc (core/ticket-ctx s id) :id id :store s)
          row (query/selector-row t ctx)
          events (mapv (fn [e] {:id (str (:event/id e)) :actor (str (:event/actor e))})
                       (red/ordered (:events ctx)))
          {:keys [ok? why]} (watch/verify s id (:events ctx) seen)]
      {:fp fp :events events :current (set (:current row)) :title (:title row)
       :facts (fact-digests (:state ctx))
       :verified? ok? :why why :row row})
    (catch Exception e
      (if-let [why (signature-pending s id seen e)]
        {:fp fp :verified? false :waiting? true :why why}
        {:fp fp :verified? false :why (str "cannot derive: " (ex-message e))}))))

;; ------------------------------------------------------------ cursor

(defn- read-cursor
  "The cursors kept in `f`, or none when it is missing or unreadable."
  [^File f]
  (if (.isFile f)
    (try (n/edn->cursor (read-edn-file f))
         (catch Exception e
           (log "cursor" (str f) "unreadable, starting from a baseline:" (ex-message e))
           {}))
    {}))

(defn- write-cursor!
  "Write the cursor beside itself and move it into place, so a crash
  leaves the old cursor or the new one, never half of either."
  [^File f cursors]
  (.mkdirs (.getParentFile f))
  (bfs/atomic-write! (str f) (edn/write-string (n/cursor->edn cursors))))

;; ------------------------------------------------------------ sinks

(defprotocol Sink
  (deliver! [sink hint] "Hand one hint over; true when it left, false when the sink is gone."))

(defrecord CommandSink [argv runner]
  Sink
  (deliver! [_ hint]
    ;; stdin closed, output read and dropped, the whole process tree
    ;; killed at the deadline
    (let [cmd (n/render-argv argv hint)
          r (proc/run cmd {:timeout-ms 10000 :max-out-bytes 0 :max-err-bytes 0 :runner runner})]
      (cond
        (:timed-out? r) (log "command sink" (first cmd) "timed out after 10 s")
        (not (:launched? r)) (log "command sink" (first cmd) "could not start:" (:err r))
        (not (zero? (long (:exit r)))) (log "command sink" (first cmd) "exited" (:exit r)))
      true)))

(defn- write-line!
  "Write `m` as one JSON line to `out` and flush it, one writer at a time."
  [^OutputStream out m]
  (locking out
    (.write out (.getBytes (str (json-emit m) "\n") "UTF-8"))
    (.flush out)))

(defrecord SocketSink [^SocketChannel ch ^OutputStream out]
  Sink
  (deliver! [_ hint]
    (try (write-line! out (assoc hint :op "hint")) true
         (catch java.io.IOException _
           (try (.close ch) (catch Exception _ nil))
           false))))

;; ------------------------------------------------------------ the loop

(defn new-state
  "The notifier's mutable state, in one atom: the cursor of every store,
  the coalescer, the subscription registry, the sinks of the registry's
  subscribers, the rate-limit buckets and the newest selector row of every
  ticket with a pending hint. `:written` is the cursor last written to
  disk, so a cursor whose write failed is written on a later round;
  `:cursor-error` holds whether the last write failed, so a state
  directory that stays broken is logged once, when writing starts to fail; `:stopped?` refuses registrations once the notifier ends."
  [cursors]
  (atom {:cursors cursors :co {} :registry {} :sinks {} :buckets {} :rows {}
         :compiled {} :written cursors :cursor-error nil :stopped? false}))

(defn swap-with!
  "Swap atom `a` with `f`, which takes its value and returns [new-value
  result], and return the result of the application that took effect.
  swap! may call `f` more than once; each call replaces the result, and
  the last call is the one whose value was stored."
  [a f]
  (let [result (volatile! nil)]
    (swap! a (fn [v]
               (let [[v' r] (f v)]
                 (vreset! result r)
                 v')))
    @result))

(defn- compiled
  "The compiled predicate of `selector`, compiled once and kept in the state `st`."
  [st selector]
  (or (get-in @st [:compiled selector])
      (let [p (select/compile selector)]
        (swap! st assoc-in [:compiled selector] p)
        p)))

(defn poll-store!
  "Observe the bound store once and fold what changed into the state.
  Returns true when the cursor moved."
  [st store-name t]
  (let [s (core/the-store)
        cursor (get-in @st [:cursors store-name])
        baseline? (nil? cursor)
        fps (watch/fingerprints s)
        changed (n/changed-tickets cursor fps)]
    (when (or baseline? (seq changed))
      (core/with-registry-events s
        (fn []
          (let [obs (into {} (for [id changed]
                               [id (observe s id (get fps id) (get-in cursor [id :events]) t)]))
                {:keys [cursor diffs refused]} (n/advance cursor obs baseline?)
                now-ms (.toEpochMilli ^java.time.Instant t)]
            (doseq [{:keys [ticket why waiting?]} refused]
              (log store-name ticket (if waiting? "waits for a signature:" "sends nothing:") why))
            (swap! st (fn [m]
                        (as-> m m
                          (assoc-in m [:cursors store-name] cursor)
                          (reduce (fn [m {:keys [ticket] :as d}]
                                    (-> m
                                        (update :co n/enqueue (n/hint store-name d) now-ms)
                                        (assoc-in [:rows [store-name ticket]]
                                                  (get-in obs [ticket :row]))))
                                  m diffs))))
            true))))))

(defn route!
  "Drain the coalescer at `now-ms` and hand every due hint to the
  subscribers whose selector its ticket satisfies, within their rate."
  [st {:keys [window-ms rate verbose?]} now-ms]
  ;; a connection thread registers subscribers into the same atom, so the
  ;; expiry pass reads and writes the registry in one step: a registry
  ;; read before a subscription arrived and written back after it would
  ;; drop that subscription, which then neither expires nor hears a hint
  (let [[due expired] (swap-with! st (fn [m]
                                       (let [[co due] (n/drain (:co m) now-ms window-ms)
                                             [registry expired] (n/expire (:registry m) now-ms)]
                                         [(assoc m :co co :registry registry) [due expired]])))]
    (doseq [id expired]
      (when-let [sink (get-in @st [:sinks id])]
        (when (instance? SocketSink sink)
          (try (write-line! (:out sink) {:op "expired"}) (catch Exception _ nil))
          (try (.close ^SocketChannel (:ch sink)) (catch Exception _ nil))))
      (swap! st update :sinks dissoc id))
    (doseq [h due
            :let [row (get-in @st [:rows [(:store h) (:ticket h)]])
                  selectors (distinct (map :selector (vals (:subs (:registry @st)))))
                  matching (set (filter (fn [sel]
                                          (try (boolean (and row ((compiled st sel) row)))
                                               (catch Exception _ false)))
                                        selectors))]
            id (n/recipients (:registry @st) h matching now-ms)
            :let [h (n/for-subscriber (get-in @st [:registry :subs id]) h)]
            :when h]
      (let [[buckets ok?] (n/take-token (:buckets @st) id now-ms rate)]
        (swap! st assoc :buckets buckets)
        (if-not ok?
          (log "rate limit: dropped a hint for" (:ticket h) "to subscriber" id)
          (when-let [sink (get-in @st [:sinks id])]
            (let [sent? (try (deliver! sink h)
                             (catch Exception e
                               (log "sink" id "failed:" (ex-message e))
                               true))]
              (when verbose? (log "sent" (n/line h) "to" id))
              (when-not sent?
                (swap! st (fn [m] (-> m
                                      (update :registry n/unsubscribe id)
                                      (update :sinks dissoc id))))))))))
    (swap! st update :rows #(select-keys % (keys (:pending (:co @st)))))))

(defn- persist-cursor!
  "Write the cursor when it differs from the one last written. A failed
  write is logged when writing starts to fail, not on every round that
  still fails, because the message names a staging file that differs per
  attempt; the write is tried again on the next round."
  [st cursor-file]
  (let [cursors (:cursors @st)]
    (when (not= cursors (:written @st))
      (try (write-cursor! (io/file cursor-file) cursors)
           (when (:cursor-error @st) (log "cursor" cursor-file "written again"))
           (swap! st assoc :written cursors :cursor-error nil)
           (catch Exception e
             (when-not (:cursor-error @st)
               (log "cursor" cursor-file "not written:" (ex-message e)))
             (swap! st assoc :cursor-error true))))))

(defn tick!
  "One round: poll every store, persist the cursor when it changed, route.
  A failed poll, cursor write or routing pass is logged and the next round
  goes on; an Error still escapes."
  [st {:keys [stores cursor-file] :as cfg} ^java.time.Instant t]
  (doseq [[store-name root] (sort-by key stores)]
    (try (binding [core/*root* (str root)]
           (poll-store! st store-name t))
         (catch Exception e
           (log store-name "poll failed:" (ex-message e)))))
  (when cursor-file (persist-cursor! st cursor-file))
  (try (route! st cfg (.toEpochMilli t))
       (catch Exception e (log "routing failed:" (ex-message e)))))

;; ------------------------------------------------------------ the socket

(defn- perms-string
  "The POSIX permissions of `p` as rwx text, the link itself when it is one."
  [^Path p]
  (PosixFilePermissions/toString (Files/getPosixFilePermissions p no-follow)))

(defn- owner-name
  "The owner of `p`, the link itself when it is one."
  [^Path p] (.getName (Files/getOwner p no-follow)))

(defn ensure-socket-dir!
  "Make the socket's directory rwx------ when it is missing, and refuse one
  that exists but is not ours or is open to anybody else."
  [^File dir]
  (let [p (.toPath dir)]
    (when-not (Files/exists p no-follow)
      (Files/createDirectories p (into-array FileAttribute
                                             [(PosixFilePermissions/asFileAttribute
                                               (PosixFilePermissions/fromString "rwx------"))])))
    (when-let [why (n/socket-dir-problem {:exists? true
                                          :owner (owner-name p)
                                          :me (me)
                                          :perms (perms-string p)})]
      (die (str "refusing socket directory " dir ": " why)))))

(defn- connect
  "A channel connected to the Unix socket at `path`."
  ^SocketChannel [path]
  (SocketChannel/open (UnixDomainSocketAddress/of ^String (str path))))

(defn open-socket!
  "Bind the notifier's socket at `path`, rw------- in a private directory.
  A socket file nobody answers on is a leftover and is replaced; one that
  answers belongs to a running notifier, which this one will not displace."
  ^ServerSocketChannel [path]
  (let [f (io/file (str path))]
    ;; sun_path holds 108 bytes on Linux and 104 on macOS
    (when (< 100 (count (.getBytes (str (.getAbsolutePath f)) "UTF-8")))
      (die (str "socket path " path " is longer than 100 bytes; pick a shorter --socket")))
    (ensure-socket-dir! (.getParentFile (.getAbsoluteFile f)))
    (when (Files/exists (.toPath f) no-follow)
      (if (try (.close (connect path)) true (catch Exception _ false))
        (die (str "another notifier already answers on " path))
        (Files/delete (.toPath f))))
    (let [ss (ServerSocketChannel/open StandardProtocolFamily/UNIX)]
      (.bind ss (UnixDomainSocketAddress/of ^String (str path)))
      (Files/setPosixFilePermissions (.toPath f) (PosixFilePermissions/fromString "rw-------"))
      ss)))

(defn peer-user
  "The user name of the process at the other end of `ch`, from the
  kernel's peer credentials, or nil when the platform cannot say: a
  connection whose peer is unknown is refused. The name is read from the
  principal's record rendering, `UnixDomainPrincipal[user=…, group=…]`,
  because babashka does not allow the record's accessor; a rendering that
  does not have that shape names nobody, so the check fails closed."
  [^SocketChannel ch]
  (try (let [principal (.getOption ch jdk.net.ExtendedSocketOptions/SO_PEERCRED)]
         (second (re-matches #"UnixDomainPrincipal\[user=([^,\]]+), group=[^\]]*\]"
                             (str principal))))
       (catch Throwable _ nil)))

(defn readable-stores
  "The configured store names `user` may read: those whose root directory
  `user` owns. A subscriber names one; any other is refused."
  [stores user]
  (set (for [[store-name root] stores
             :let [p (path-of root)]
             :when (and (Files/isDirectory p no-follow)
                        (= user (owner-name p)))]
         store-name)))

(defn- read-line-capped
  "One line from `r`, at most `cap` characters, or nil at end of stream."
  [^BufferedReader r cap]
  (let [sb (StringBuilder.)]
    (loop []
      (let [c (.read r)]
        (cond
          (neg? c) (when (pos? (.length sb)) (str sb))
          (= c (int \newline)) (str sb)
          (>= (.length sb) cap) (throw (ex-info "request line too long" {}))
          :else (do (.append sb (char c)) (recur)))))))

(defn serve-connection!
  "Admit one connection: check its peer, read its subscription, register
  it, and hold it until it closes or expires."
  [st {:keys [stores]} ^SocketChannel ch]
  (let [out (Channels/newOutputStream ch)
        user (peer-user ch)
        id (str (random-uuid))
        refuse! (fn [why]
                  (try (write-line! out {:op "refused" :reason why}) (catch Exception _ nil))
                  (.close ch))]
    (if (not= user (me))
      (do (log "refused a connection from" (or user "an unknown peer")) (refuse! "not this user"))
      (let [r (BufferedReader. (InputStreamReader. (Channels/newInputStream ch) "UTF-8"))
            watchdog (future (Thread/sleep 30000)
                             (when-not (get-in @st [:sinks id]) (.close ch)))]
        (try
          (let [line (read-line-capped r n/max-request-bytes)
                parsed (try (json-parse (str line)) (catch Exception _ nil))
                {:keys [request refused]} (n/parse-subscribe parsed select/compile)]
            (if refused
              (refuse! refused)
              (let [now (System/currentTimeMillis)
                    readable (readable-stores stores user)
                    ;; registered in one step against the registry as it is
                    ;; then, so a concurrent registration or expiry pass is
                    ;; never overwritten by a copy read before it
                    [sub why] (swap-with! st (fn [m]
                                               (let [[registry why] (if (:stopped? m)
                                                                      [nil "the notifier stopped"]
                                                                      (n/subscribe (:registry m) id
                                                                                 (assoc request :principal user)
                                                                                 readable now))]
                                                 (if why
                                                   [m [nil why]]
                                                   [(-> m (assoc :registry registry)
                                                        (assoc-in [:sinks id] (->SocketSink ch out)))
                                                    [(get-in registry [:subs id]) nil]]))))]
                (if why
                  (refuse! why)
                  (do
                      ;; naming the facts tells a subscriber that this
                      ;; notifier routes them; an older one leaves the key out
                      (write-line! out (cond-> {:op "subscribed" :store (:store request)
                                                :expires_ms (:expires-ms sub)}
                                         (seq (:facts sub))
                                         (assoc :facts (:facts sub))))
                      ;; the subscriber says nothing more; its end of stream ends it
                      (while (some? (read-line-capped r n/max-request-bytes)))
                      (swap! st (fn [m] (-> m (update :registry n/unsubscribe id)
                                            (update :sinks dissoc id)))))))))
          (catch Exception _
            (swap! st (fn [m] (-> m (update :registry n/unsubscribe id)
                                  (update :sinks dissoc id))))
            (try (.close ch) (catch Exception _ nil)))
          (finally (future-cancel watchdog)))))))

(defn accept-loop!
  "Accept connections on `ss` until it closes, each on its own thread."
  [st cfg ^ServerSocketChannel ss]
  (doto (Thread. ^Runnable
         (fn []
           (while (.isOpen ss)
             (try (let [ch (.accept ss)]
                    (doto (Thread. ^Runnable #(serve-connection! st cfg ch) "tik-notify-conn")
                      (.setDaemon true) (.start)))
                  (catch Exception e
                    (when (.isOpen ss) (log "accept failed:" (ex-message e)))))))
         "tik-notify-accept")
    (.setDaemon true)
    (.start)))

;; ------------------------------------------------------------ config

(defn default-socket
  "The notifier's socket path: tik/notify.sock under the runtime directory, or under a per-user directory in the temp directory."
  []
  (str (io/file (or (paths/runtime-dir)
                    (str (System/getProperty "java.io.tmpdir") "/tik-" (me)))
                "tik" "notify.sock")))

(defn- default-state-dir
  "The directory the notifier keeps its cursor in."
  []
  (str (io/file (paths/state-home) "tik" "notify")))

(defn- millis
  "The ISO-8601 duration `x` in milliseconds, `default` when nil; dies on anything else."
  [x default]
  (cond (nil? x) default
        (string? x) (try (.toMillis (Duration/parse x))
                         (catch Exception _ (die (str "not an ISO-8601 duration: " x))))
        :else (die (str "not an ISO-8601 duration: " (pr-str x)))))

(defn- store-name-of
  "The name a store at `root` is known by: its directory, or the holder's for a hidden .tik store."
  [root]
  (let [f (.getAbsoluteFile (io/file (str root)))]
    (if (= ".tik" (.getName f)) (.getName (.getParentFile f)) (.getName f))))

(declare config-from)

(defn config
  "The notifier's settings from notify.edn (`--config`) and the flags.
  Without a config it serves the one store tik would act on here."
  [opts]
  (let [file (:config opts)]
    (config-from (if file (read-edn-file (io/file (str file))) {}) opts)))

(defn config-from
  "The notifier's settings from a parsed notify.edn `c` and the flags. A
  multi-store backend passes its own stores as `c`'s :stores."
  [c opts]
  (let [stores (or (:stores c) {(or (:store opts) (store-name-of (core/root))) (str (core/root))})]
    (when-not (and (map? stores) (seq stores) (every? string? (keys stores)))
      (die "notify.edn :stores must map store names to store roots"))
    {:stores (into {} (for [[k v] stores]
                        [k (paths/expand-home (str v))]))
     :socket (or (:socket opts) (:socket c) (default-socket))
     :cursor-file (str (io/file (or (:state-dir c) (default-state-dir)) "cursor.edn"))
     :poll-ms (millis (:poll c) 2000)
     :window-ms (millis (:window c) 5000)
     :rate {:per-ms (millis (get-in c [:rate :per]) 6000)
            :burst (or (get-in c [:rate :burst]) 10)}
     :sinks (vec (:sinks c))
     :verbose? (boolean (:verbose opts))}))

(defn add-configured-sinks!
  "Register every configured command sink as a permanent subscriber. Each
  sink's program runs through the briko.process Runner under :runner (the
  local one when nil)."
  [st {:keys [stores sinks runner]}]
  (doseq [[i {:keys [store where command facts]}] (map-indexed vector sinks)
          :let [id (str "sink-" i)]]
    (when-not (and (vector? command) (seq command) (every? string? command))
      (die (str "sink " i ": :command must be a vector of strings")))
    (when-not (or (nil? facts) (and (vector? facts) (seq facts)))
      (die (str "sink " i ": :facts must be a vector of fact paths such as \"merge.queue\"")))
    (try (select/compile (or where ""))
         (catch clojure.lang.ExceptionInfo e (die (str "sink " i ": " (ex-message e)))))
    (let [[registry why] (n/subscribe (:registry @st) id
                                      (cond-> {:store store :selector (or where "") :permanent? true}
                                        facts (assoc :facts facts))
                                      (set (keys stores)) 0)]
      (when why (die (str "sink " i ": " why)))
      (swap! st (fn [m] (-> m (assoc :registry registry)
                            (assoc-in [:sinks id] (->CommandSink command runner))))))))

;; ------------------------------------------------------------ subscribers

(def ^:dynamic *subscription-grace-ms*
  "How long past its time to live a subscriber waits for the notifier to
  end the subscription before it ends it itself."
  10000)

(defn- end-at-deadline!
  "Close the subscriber's channel `ch` once `ms` milliseconds have passed.
  The notifier ends a subscription at its time to live, but only while its
  loop runs and the subscription is still registered; a subscriber whose
  notifier stalls or loses it would otherwise wait forever and keep its
  caller waiting with it. Closing the channel ends the hints like an
  expiry does."
  [^SocketChannel ch ms]
  (doto (Thread. ^Runnable
         (fn []
           (try
             (Thread/sleep (long ms))
             (when (.isOpen ch)
               (log "the notifier did not end the subscription at its time to live; ending it here")
               (.close ch))
             (catch InterruptedException _ nil)
             (catch java.io.IOException _ nil)))
         "tik-notify-deadline")
    (.setDaemon true)
    (.start)))

(defn- subscribe-over-socket!
  "Connect to the notifier at `path`, subscribe, and return
  [reader channel] once it acknowledged; dies on a refusal, and when
  `facts` were asked for and the notifier's acknowledgement does not name
  them, since such a notifier would never send a change of facts alone."
  [path store where facts ttl]
  (let [^SocketChannel ch (try (connect path)
                (catch Exception e (die (str "no notifier answers on " path ": " (ex-message e)))))
        out (Channels/newOutputStream ch)
        r (BufferedReader. (InputStreamReader. (Channels/newInputStream ch) "UTF-8"))]
    (end-at-deadline! ch (+ (* 1000 (long (or ttl (quot n/default-ttl-ms 1000))))
                            (long *subscription-grace-ms*)))
    (write-line! out (cond-> {:op "subscribe" :store store}
                       where (assoc :selector where)
                       (seq facts) (assoc :facts facts)
                       ttl (assoc :ttl_seconds ttl)))
    (let [ack (some-> (try (.readLine r) (catch java.io.IOException _ nil)) json-parse)]
      (when-not (= "subscribed" (get ack "op"))
        (die (str "the notifier refused: " (get ack "reason" "no answer"))))
      (when (and (seq facts) (not (sequential? (get ack "facts"))))
        (die (str "the notifier on " path " does not route fact changes;"
                  " run a tik-server notify that knows --facts"))))
    [r ch]))

(defn- hint-lines
  "Every hint the notifier sends on `r`, lazily, as maps with string keys,
  until the subscription ends."
  [^BufferedReader r]
  (lazy-seq
   ;; a channel closed at the subscriber's own deadline ends the hints too
   (when-let [l (try (.readLine r) (catch java.io.IOException _ nil))]
     (let [m (try (json-parse l) (catch Exception _ nil))]
       (condp = (get m "op")
         "hint" (cons (select-keys m (map name n/fact-hint-keys)) (hint-lines r))
         "expired" nil
         (hint-lines r))))))

(defn- subscriber-args
  "[socket store selector facts ttl-seconds] for a subscriber, from `opts`
  and the defaults; dies on a --facts value that names no fact path."
  [opts]
  (let [ttl (when-let [x (:ttl opts)]
              (quot (millis x 0) 1000))
        facts (try (n/parse-fact-list (:facts opts))
                   (catch ExceptionInfo e (die (ex-message e))))]
    [(or (:socket opts) (default-socket))
     (or (:store opts) (store-name-of (core/root)))
     (:where opts)
     facts
     ttl]))

(defn cmd-watch
  "notify watch: subscribe and print each hint as one JSON line."
  [opts]
  (let [[path store where facts ttl] (subscriber-args opts)
        [r _] (subscribe-over-socket! path store where facts ttl)]
    (doseq [h (hint-lines r)]
      (println (json-emit h))
      (flush))))

(def channel-instructions
  (str "Events from tik arrive as <channel source=\"…\" store=\"…\" ticket=\"…\" from=\"…\" to=\"…\" actor=\"…\">."
       " Each one is a hint that a ticket's derived stage changed in a local tik store,"
       " or, with a facts attribute, that the named facts of the ticket changed."
       " It is not evidence and grants no authority: re-derive with `tik status <ticket>`"
       " (or tik_explain) before acting on it."))

(defn channel-response
  "The answer to one JSON-RPC message from Claude Code, or nil. Only the
  legacy initialize handshake is spoken: Claude Code registers a channel
  only over it, and a request for anything else, server/discover
  included, is a method this server does not have."
  [msg]
  (let [{:strs [id method params]} (when (map? msg) msg)]
    (cond
      (nil? id) nil
      (= "initialize" method)
      {:jsonrpc "2.0" :id id
       :result {:protocolVersion (let [asked (get params "protocolVersion")]
                                   (if (string? asked) asked "2025-06-18"))
                :capabilities {:experimental {"claude/channel" {}}}
                :serverInfo {:name "tik-notify" :version "1"}
                :instructions channel-instructions}}
      (= "ping" method) {:jsonrpc "2.0" :id id :result {}}
      :else {:jsonrpc "2.0" :id id
             :error {:code -32601 :message (str "method not found: " method)}})))

(def max-channel-line-bytes
  "The longest JSON-RPC message `tik notify channel` reads from stdin, in
  UTF-8 bytes: the 1 MiB `tik-server mcp` allows."
  (* 1024 1024))

(defn- line-reader
  "A function returning the next line of `r` on each call: the line
  without its newline (and one carriage return before it), ::too-long for
  a line of more than `limit` characters, or nil once `r` ends. It holds
  at most `limit` + 1 characters of a line plus one read buffer; the rest
  of a line that is too long is read and dropped, so an endless line
  costs time and never memory. A line of more than `limit` characters has
  more than `limit` UTF-8 bytes, so `limit` bounds the bytes as well."
  [^Reader r ^long limit]
  (let [buf (char-array 8192)
        ;; [next unread index, end of the characters buf holds]
        ix (long-array 2)
        finish (fn [^StringBuilder sb over?]
                 (let [n (.length sb)
                       n (if (and (pos? n) (= \return (.charAt sb (dec n)))) (dec n) n)]
                   (if (or over? (> n limit)) ::too-long (.substring sb 0 n))))]
    (fn next-line []
      (let [sb (StringBuilder.)]
        (loop [over? false]
          (let [pos (aget ix 0)
                end (aget ix 1)]
            (if (< pos end)
              (let [at (.indexOf (String. buf (int pos) (int (- end pos))) 10)
                    nl (if (neg? at) -1 (+ pos at))
                    stop (if (neg? nl) end nl)
                    n (- stop pos)
                    ;; limit + 1 leaves room for a carriage return
                    over? (or over? (> (+ (.length sb) n) (inc limit)))]
                (if over?
                  (.setLength sb 0)
                  (.append sb buf (int pos) (int n)))
                (aset ix 0 (if (neg? nl) end (inc nl)))
                (if (neg? nl) (recur over?) (finish sb over?)))
              (let [n (.read r buf 0 (alength buf))]
                (if (neg? n)
                  (when (or over? (pos? (.length sb))) (finish sb over?))
                  (do (aset ix 0 0)
                      (aset ix 1 n)
                      (recur over?)))))))))))

(defn- parse-error
  "The -32700 answer to a line briko.json refused (`e`) or one that is too
  long (nil). It names the rule and never quotes the line."
  [^ExceptionInfo e]
  (let [message (if e (ex-message e) (format "the input is larger than %d bytes" max-channel-line-bytes))
        data (if e
               (merge {:rule (name (:type (ex-data e)))} (select-keys (ex-data e) [:line :column]))
               {:rule "too-large"})]
    {:jsonrpc "2.0" :id nil
     :error {:code -32700 :message (str "parse error: " message) :data data}}))

(defn- read-channel-message
  "The JSON value `line` holds, or the briko.json refusal of it."
  [line]
  (try (json/parse-string line {:max-bytes max-channel-line-bytes})
       (catch ExceptionInfo e
         (if (json/refusal? e) e (throw e)))))

(defn cmd-channel
  "notify channel: a stdio MCP server Claude Code spawns as a channel; it
  subscribes to the notifier once the client is initialized and forwards
  each hint as notifications/claude/channel. A line over
  max-channel-line-bytes, or one briko.json refuses, answers -32700 with a
  null id, and the next line is read as usual; a blank line is skipped."
  [opts]
  (let [[path store where facts ttl] (subscriber-args opts)
        out *out*
        emit! (fn [m] (locking out (binding [*out* out] (println (json-emit m)) (flush))))
        started (atom false)
        next-line (line-reader *in* max-channel-line-bytes)]
    (loop []
      (when-let [l (next-line)]
        (cond
          (= ::too-long l) (emit! (parse-error nil))
          (str/blank? l) nil
          :else
          (let [msg (read-channel-message l)]
            (if (instance? ExceptionInfo msg)
              (emit! (parse-error msg))
              (do
                (when-let [resp (channel-response msg)] (emit! resp))
                (when (and (map? msg)
                           (= "notifications/initialized" (get msg "method"))
                           (compare-and-set! started false true))
                  (future
                    (try (let [[r _] (subscribe-over-socket! path store where facts ttl)]
                           (doseq [h (hint-lines r)]
                             (emit! (n/channel-notification
                                     (into {} (map (fn [[k v]] [(keyword k) v])) h)))))
                         (catch Throwable e (log "channel:" (ex-message e))))))))))
        (recur)))))

;; ------------------------------------------------------------ the verb

(defn- socket-key
  "The file key of the socket file at `path`, or nil when there is none."
  [path]
  (try (.fileKey (Files/readAttributes (path-of path) BasicFileAttributes ^"[Ljava.nio.file.LinkOption;" no-follow))
       (catch Exception _ nil)))

(defn- stop-notifier!
  "End a notifier run: delete its socket file while it is still the one
  this run bound, close the server channel, which ends the accept loop,
  and end every subscriber. Idempotent; each step runs on its own so one
  failure stops none of the others."
  [st ^ServerSocketChannel ss socket-path bound-key]
  (try (let [k (socket-key socket-path)]
         (when (and k bound-key (= k bound-key))
           (Files/deleteIfExists (path-of socket-path))))
       (catch Exception _ nil))
  (try (.close ss) (catch Exception _ nil))
  (try (let [sinks (swap-with! st (fn [m]
                                    [(-> m (assoc :stopped? true :sinks {})
                                         (assoc-in [:registry :subs] {}))
                                     (vals (:sinks m))]))]
         (doseq [sink sinks :when (instance? SocketSink sink)]
           (try (.close ^SocketChannel (:ch sink)) (catch Exception _ nil))))
       (catch Exception _ nil)))

(defn check-config!
  "Die on a configured sink the notifier would refuse, on the calling thread."
  [cfg]
  (add-configured-sinks! (new-state {}) cfg)
  nil)

(defn notify-forever!
  "Notify for the stores of `cfg` (see config-from) until the process
  ends or the run fails. However the run ends, it frees its socket and
  ends its subscribers, so a restart binds again."
  [cfg]
  (let [st (new-state (read-cursor (io/file (:cursor-file cfg))))
        _ (add-configured-sinks! st cfg)
        ss (open-socket! (:socket cfg))
        bound-key (socket-key (:socket cfg))
        stop! #(stop-notifier! st ss (:socket cfg) bound-key)
        hook (Thread. ^Runnable stop!)]
    ;; the try opens only once this run has bound, so a run that finds
    ;; another notifier answering never touches that notifier's socket
    (try
      (accept-loop! st cfg ss)
      (.addShutdownHook (Runtime/getRuntime) hook)
      (println (str "tik notifies on " (:socket cfg) " for "
                    (str/join ", " (sort (keys (:stores cfg)))) "; ctrl-c stops"))
      (flush)
      (loop []
        (tick! st cfg (java.time.Instant/now))
        (Thread/sleep (long (:poll-ms cfg)))
        (recur))
      (finally
        (stop!)
        (try (.removeShutdownHook (Runtime/getRuntime) hook)
             (catch IllegalStateException _ nil))))))

(defn cmd-run
  "notify run: notify for the configured stores until the process ends,
  every command sink running through the briko.process Runner `runner`
  (the local one when nil)."
  [opts runner]
  (notify-forever! (assoc (config opts) :runner runner)))

(defn cmd-notify
  "notify [run] | notify watch | notify channel. The desktop subscriber
  signs reviews, so it runs in the tik CLI as `tik notify desktop`."
  [{:keys [pos opts runner]}]
  (case (first pos)
    (nil "run") (cmd-run opts runner)
    "watch" (cmd-watch opts)
    "channel" (cmd-channel opts)
    "desktop" (die "notify desktop runs in the tik CLI: tik notify desktop …")
    (die "usage: tik-server notify [run|watch|channel] [--config notify.edn] [--socket P] [--store NAME] [--where SELECTOR] [--facts a.b,c] [--ttl PT1H] [--actor A]")))
