;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.remote
  "The CLI's remote mode (ADR 0050 parts 1, 4 and 6): a replica of a store
  served elsewhere, kept in sync through the sync API (tik.sync-server).

  A replica is a store directory holding a remote.edn:

    {:url \"https://tik.example.org/s/metio\"
     :origin \"https://tik.example.org/s/metio\"   ; optional, :url by default
     :trust {\"actors\" \"sha256-…\" \"signatures.edn\" \"sha256-…\"}
     :freshness \"PT2S\"}

  Every verb reads and derives from the replica's own events, so a server
  cannot misstate a stage. What a pull brings is judged first by the
  admission gate's steps 1 to 3 (tik.admit: bytes, parents, signatures)
  against trust inputs the replica pinned by digest at `tik clone`; a pull
  whose trust inputs differ from the pins stops until `tik remote trust
  --accept`. A ticket of which the server serves what the gate refuses
  is isolated (`pull!`): the pull goes on with every other ticket and
  the cursor advances. The replica only grows: a pull after which the replica holds
  an event the server does not, other than one it wrote itself and has not
  yet submitted, is refused as a rollback.

  A write is signed here, stored in the replica and named in its outbox
  (tik.replica-store). `tik sync`, and every command once it returns,
  submits the outbox; the server judges each event by the full admission
  gate for the actor this client's connection assertion proves. A refused
  event leaves the replica's set for .tik-refused/ with the reason, and its
  descendants follow it, since their parents are then missing.

  Before a command runs, the replica pulls when its last pull is older
  than :freshness, and always before a command that acts on a stage
  (`stage-verbs`). A replica that cannot reach its server works offline
  from what it holds, except for those commands. TIK_OFFLINE=1 keeps every
  command off the network.

  The cursor and the server state last seen live in .tik-remote-state.edn,
  a disposable index: without it a pull compares heads."
  (:require [briko.fs :as bfs]
            [briko.http :as http]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.admit :as admit]
            [tik.canonical :as canonical]
            [tik.cli-core :as core :refer [die]]
            [tik.context :as context]
            [tik.dag :as dag]
            [tik.mcp-auth :as auth]
            [tik.render :refer [emit-data]]
            [tik.replica-store :as replica]
            [tik.store.file :as fstore]
            [tik.store-registry :as registry]
            [tik.store.protocol :as store]
            [tik.sync-wire :as wire]
            [tik.verify :as verify])
  (:import (java.io File)
           (java.time Duration Instant)))

(set! *warn-on-reflection* true)

(def stage-verbs
  "The verbs that act on a stage: they always pull first and refuse to
  run on a replica that cannot."
  #{"agent" "probe" "review" "sign" "verify"})

(def dispatch-store-verbs
  "The subcommands of `tik dispatch` that ask the store. Every other one
  works with the sessions and the state file of one account."
  #{"plan" "why" "policy"})

(defn asks-store?
  "Does `tik dispatch` with the positionals `pos` ask the store?"
  [pos]
  (contains? dispatch-store-verbs (first pos)))

(defn- stage-verb?
  "Does `cmd` with the positionals `pos` act on a stage? The answer to a
  dispatcher does: over an old copy it could start what is already done."
  [cmd pos]
  (or (contains? stage-verbs cmd) (and (= "dispatch" cmd) (asks-store? pos))))

(def ^:private local-verbs
  "The verbs that never sync before or after they run: the sync verbs
  themselves, servers, and verbs that read no store; `dispatch` for the
  subcommands that ask none (`local-verb?`)."
  #{"clone" "sync" "remote" "outbox" "init" "serve" "backend" "mcp" "mcp-auth"
    "help" "version" "lint" "test" "sim" "skill" "keys" "key" "dispatch"})

(defn- local-verb? [cmd pos]
  (and (contains? local-verbs cmd) (not (and (= "dispatch" cmd) (asks-store? pos)))))

(def want-chunk
  "Tickets per want request."
  200)

(def submit-chunk
  "Entries per submit request, below the server's bound."
  1500)

;; ------------------------------------------------------------ files

(defn remote-file ^File [root] (io/file (str root) "remote.edn"))

(defn- state-file ^File [root] (io/file (str root) ".tik-remote-state.edn"))

(defn- heads-file
  "The server's heads and sidecar counts per ticket as of the last full
  comparison, so the next one wants only the tickets that differ. An
  entry holds only while both sides are known to have held exactly those
  events since: a ticket the replica submits to, or a changes listing
  names, loses its entry, since a server that then took the change back
  would serve the recorded heads again and pass for unchanged."
  ^File [root] (io/file (str root) ".tik-remote-heads.edn"))

(defn read-remote
  "The remote.edn of the replica at `root`, checked."
  [root]
  (let [f (remote-file root)
        cfg (try (edn/read-string (slurp f))
                 (catch Exception e (die (str f ": " (ex-message e)))))]
    (when-not (and (map? cfg) (string? (:url cfg)) (auth/origin? (:url cfg)))
      (die (str f ": :url is the store's URL, http[s]://host[:port][/s/<store>]")))
    (when (and (:origin cfg) (not (auth/origin? (:origin cfg))))
      (die (str f ": :origin is an origin, http[s]://host[:port][/path]")))
    (when-not (or (nil? (:trust cfg)) (and (map? (:trust cfg)) (every? string? (keys (:trust cfg)))))
      (die (str f ": :trust maps a trust input's name to its pinned digest")))
    cfg))

(defn- write-edn! [^File f x]
  (let [tmp (io/file (.getParentFile f) (str "." (.getName f) ".tmp"))]
    (spit tmp (with-out-str (binding [*print-namespace-maps* false] (prn x))))
    (.renameTo tmp f)))

(defn- write-remote! [root cfg] (write-edn! (remote-file root) cfg))

(defn- read-edn-file [^File f]
  (when (.isFile f)
    (try (let [s (edn/read-string (slurp f))] (when (map? s) s))
         (catch Exception _ nil))))

(defn- forget-heads!
  "Drop the recorded heads of `tickets` (strings), so the next full
  comparison wants them."
  [root tickets]
  (let [f (heads-file root)]
    (when (and (seq tickets) (.isFile f))
      (write-edn! f (apply dissoc (or (read-edn-file f) {}) tickets)))))

(defn- read-state [root]
  (let [f (state-file root)]
    (or (when (.isFile f)
          (try (let [s (edn/read-string (slurp f))] (when (map? s) s))
               (catch Exception _ nil)))
        {})))

(defn- write-state! [root st] (write-edn! (state-file root) st))

;; ------------------------------------------------------------ the client

(def ^:private assertions
  "Connection assertions minted by this process, reused until a minute
  before they expire: {[key actor origin] {:header :until}}."
  (atom {}))

(defn- authorization [{:keys [key actor origin]}]
  (let [k [key actor origin]
        now (Instant/now)
        hit (get @assertions k)]
    (if (and hit (.isBefore now ^Instant (:until hit)))
      (:header hit)
      (let [h (auth/mint {:key key :actor actor :origin origin :now now :ttl (Duration/ofMinutes 5)})]
        (swap! assertions assoc k {:header h :until (.plus now (Duration/ofMinutes 4))})
        h))))

(defn client
  "How this command reaches the server of `cfg`: its URL, the origin its
  assertions name, the actor and key that sign them, and the briko.http
  transport (nil for the network)."
  [cfg opts transport]
  (let [actor (or (:actor opts) (context/env "TIK_ACTOR")
                  (:actor (when-not context/*store* (registry/named-entry))))
        key (core/signing-key opts)]
    (when (str/blank? actor) (die "a replica signs every request as its actor: --actor or TIK_ACTOR"))
    (when-not key (die "a replica signs every request with its actor's key: --key or TIK_KEY"))
    {:url (str/replace (:url cfg) #"/+$" "")
     :origin (or (:origin cfg) (str/replace (:url cfg) #"/+$" ""))
     :actor actor :key key :transport transport}))

(defn- unreachable [c e]
  (ex-info (str "cannot reach " (:url c) ": " (ex-message e))
           {:reason :remote/unreachable :url (:url c)} e))

(defn- malformed [c path]
  (ex-info (str (:url c) " answered " path " with a malformed message")
           {:reason :remote/malformed}))

(defn call
  "Send one request of the sync API and answer [status message-or-bytes].
  `body` is a message to encode, or bytes sent as they are. Only a `raw?`
  request takes an answer's bytes as they are; any other answer is a sync
  message, so a 200 of another content type, such as a proxy's sign-in
  page, is refused as malformed, and a refusal of another content type
  carries no message. `timeout-ms` bounds the whole request, ten minutes
  unless it is given."
  [c method path & [body {:keys [raw? timeout-ms] :or {timeout-ms 600000}}]]
  (let [resp (try (http/request method (str (:url c) "/" path)
                                (cond-> {:headers (cond-> {"Authorization" (authorization c)}
                                                    (some? body) (assoc "Content-Type" (if (bytes? body) "application/octet-stream" wire/content-type)))
                                         :max-bytes (* 1024 1024 1024)
                                         :timeout-ms timeout-ms
                                         :transport (:transport c)}
                                  (some? body) (assoc :body (if (bytes? body) body (wire/encode body)))))
                  (catch clojure.lang.ExceptionInfo e
                    (if (http/refusal? e) (throw (unreachable c e)) (throw e))))
        status (long (:status resp))
        bs (:body resp)]
    [status (cond
              raw? bs
              (str/starts-with? (str (http/header resp "content-type")) wire/content-type)
              (try (wire/decode bs)
                   (catch clojure.lang.ExceptionInfo _ (throw (malformed c path))))
              (= 200 status) (throw (malformed c path))
              :else nil)]))

(defn- ok!
  "The message of a 200 answer, which is always a map, else an ex-info
  naming the server's reason."
  [c path [status msg]]
  (cond
    (and (= 200 status) (map? msg)) msg
    (= 200 status) (throw (malformed c path))
    :else
    (throw (ex-info (str (:url c) " refused " path " (" status "): "
                         (or (when (map? msg) (str (get msg "error") (some->> (get msg "detail") (str ": "))))
                             "no reason given"))
                    {:reason (if (= 401 status) :remote/unauthenticated :remote/refused)
                     :status status}))))

;; ------------------------------------------------------------ trust

(defn- pins-of
  "name → digest of the trust inputs `inputs`, each digest computed from
  the bytes rather than taken from what the server states."
  [inputs]
  (into (sorted-map) (map (juxt #(get % "name") #(canonical/address-of-bytes (get % "bytes")))) inputs))

(defn- pins-digest [pins]
  (wire/trust-digest (map (fn [[n d]] {"name" n "digest" d}) pins)))

(defn- local-matches-pins?
  "Whether the replica holds exactly the pinned trust inputs, each with
  its pinned digest. A trust input the replica holds without a pin would
  go on deciding signers, roles and issuers the server no longer grants."
  [s pins]
  (and (= (set (keys pins)) (set (store/trust-input-names s)))
       (every? (fn [[n d]] (some-> (store/trust-input-bytes s n) canonical/address-of-bytes (= d))) pins)))

(defn trust-changed
  "The ex-info of a pull refused because the served trust inputs are not
  the pinned ones."
  [pinned served]
  (ex-info (str "the server's trust inputs differ from the ones this replica pinned; nothing was pulled\n"
                (str/join "\n" (for [n (sort (into (set (keys pinned)) (keys served)))
                                     :when (not= (get pinned n) (get served n))]
                                 (str "  " n ": pinned " (or (get pinned n) "nothing")
                                      ", served " (or (get served n) "nothing"))))
                "\n  check the change, then: tik remote trust --accept")
           {:reason :remote/trust-changed :pinned pinned :served served}))

(defn- write-trust!
  "Make the trust inputs of the store `s` exactly the served `inputs`:
  write each whose bytes differ and remove every one the server no longer
  serves. Every input must hash to the digest `pins` holds for its name,
  or nothing is written: the pin, not the server, decides which bytes a
  replica trusts."
  [s pins inputs]
  (doseq [{:strs [name bytes]} inputs]
    (when-not (= (get pins name) (canonical/address-of-bytes bytes))
      (throw (ex-info (str "the server's trust input " name " does not hash to its pin "
                           (or (get pins name) "(none)") "; nothing was written")
                      {:reason :remote/trust-changed :name name}))))
  (doseq [{:strs [name bytes]} inputs]
    (when-not (let [^bytes held (store/trust-input-bytes s name)]
                (and held (java.util.Arrays/equals held ^bytes bytes)))
      (store/put-trust-input! s name bytes)))
  (let [served (set (map #(get % "name") inputs))]
    (doseq [n (store/trust-input-names s) :when (not (contains? served n))]
      (store/delete-trust-input! s n))))

(defn- fetch-trust
  "The server's trust inputs, each checked to be a named byte string
  whose stated digest is the digest of its bytes. A server that names
  other bytes' digest is refused: a replica compares its pins with what
  it receives, never with what it is told it receives."
  [c]
  (let [inputs (get (ok! c "v1/trust" (call c :get "v1/trust")) "inputs")]
    (when-not (and (sequential? inputs)
                   (every? #(and (map? %) (string? (get % "name")) (bytes? (get % "bytes"))) inputs)
                   (or (empty? inputs) (apply distinct? (map #(get % "name") inputs))))
      (throw (malformed c "v1/trust")))
    (doseq [{:strs [name bytes digest]} inputs
            :let [real (canonical/address-of-bytes bytes)]
            :when (not= digest real)]
      (throw (ex-info (str (:url c) " states the digest " digest " for its trust input " name
                           ", whose bytes hash to " real "; nothing was pulled or pinned")
                      {:reason :remote/trust-misstated :name name :stated digest :digest real})))
    inputs))

(defn- ensure-trust!
  "Check the server's trust inputs against the pins of `cfg` when the
  digest it served (`served-digest`) or the replica's own copies differ
  from them, and bring the copies in line."
  [c cfg s served-digest]
  (let [pins (into (sorted-map) (:trust cfg))]
    (when-not (and (= served-digest (pins-digest pins)) (local-matches-pins? s pins))
      (let [inputs (fetch-trust c)
            served (pins-of inputs)]
        (when (not= pins served) (throw (trust-changed pins served)))
        (write-trust! s pins inputs)))))

;; ------------------------------------------------------------ definitions

(defn- sync-definitions!
  "Bring the replica's process definitions in line with the server's when
  the digest it served differs from the one last synced: named
  definitions are replaced, archived ones are checked against their hash,
  and the signatures that publish them are added; whether such a
  signature counts is judged against the pinned actors whenever a
  definition is pinned (ADR 0054). Answers the digest now held."
  [c root inner served-digest synced-digest]
  (if (and served-digest (= served-digest synced-digest))
    synced-digest
    (let [msg (ok! c "v1/definitions" (call c :get "v1/definitions"))
          dir (io/file (str root) "processes")]
      (doseq [{:strs [name bytes]} (get msg "named")
              :when (wire/named-definition? name)
              :let [f (io/file dir name)]
              :when (not (and (.isFile f) (java.util.Arrays/equals ^bytes bytes (java.nio.file.Files/readAllBytes (.toPath f)))))]
        (.mkdirs dir)
        (bfs/atomic-write! (str f) bytes {}))
      (doseq [{:strs [name bytes]} (get msg "archived")]
        (if (wire/archived-sidecar-target name)
          (let [f (io/file dir "by-hash" name)]
            (when-not (.isFile f)
              (.mkdirs (.getParentFile f))
              (bfs/atomic-write! (str f) bytes {})))
          (let [h (str/replace (str name) #"\.edn$" "")]
            (when (and (store/address? h) (nil? (store/definition-bytes inner h)))
              (store/put-definition! inner h bytes)))))
      (get msg "digest"))))

;; ------------------------------------------------------------ pull

(defn- local-heads
  "The heads of ticket `t` in the replica, leaving out what its outbox
  names: the server's part of the ticket as this replica holds it."
  [root s t]
  (let [mine (replica/pending-ids root t)]
    (dag/heads (remove #(mine (:event/id %)) (store/events s t)))))

(defn- rollback [t why]
  (ex-info (str "the server no longer holds what this replica holds of ticket " t
                " (" why "); nothing of it was pulled. A server may not take back an event"
                " a replica has seen: compare with another replica or a witness")
           {:reason :remote/rollback :ticket (str t)}))

(defn- admit-pulled!
  "Judge pulled events and sidecars by admission steps 1 to 3 and store
  what passes in the replica's file store; answer the refusals."
  [inner batch]
  (if (and (empty? (:events batch)) (empty? (:sidecars batch)))
    []
    (let [result (admit/admit (assoc (core/admission-ctx {}) :store-only true :covered-classical? true) batch)]
      (doseq [e (admit/admitted-events batch result)]
        (store/append! inner e))
      (doseq [{:keys [ticket name bytes]} (admit/admitted-sidecars batch result)]
        (store/put-sidecar! inner ticket name bytes))
      (admit/refused result))))

(defn- want-rows [c entries]
  (let [msg (ok! c "v1/want" (call c :post "v1/want" {"tickets" entries}))]
    [(get msg "tickets") (get msg "definitions")]))

(defn- pull-tickets!
  "Bring the tickets of `rows` (server rows: ticket, heads, sidecars) into
  the replica. Answers {:events n :sidecars n :isolated {ticket
  [refusal …]}}: a ticket of which the server served something the
  replica does not admit keeps what passed and is isolated, and every
  other ticket is pulled as usual. Throws on a rollback, after storing
  what passed."
  [c root s inner rows]
  (reduce
   (fn [acc chunk]
     (let [ids (mapv #(parse-uuid (get % "ticket")) chunk)
           [answers defs] (want-rows c (mapv (fn [t] {"ticket" (str t) "have" (vec (sort (local-heads root s t)))}) ids))
           _ (doseq [{:strs [hash bytes]} defs]
               (when-not (store/definition-bytes inner hash)
                 (store/put-definition! inner hash bytes)))
           mine (fn [t] (replica/pending-ids root t))
           batch {:events (vec (for [a answers e (get a "events")]
                                 {:ticket (parse-uuid (get a "ticket")) :id (get e "id") :bytes (get e "bytes")}))
                  :sidecars (vec (for [a answers sc (get a "sidecars")]
                                   {:ticket (parse-uuid (get a "ticket")) :name (get sc "name") :bytes (get sc "bytes")}))}]
       (doseq [a answers]
         (when (get a "missing") (throw (rollback (get a "ticket") "the server holds no such ticket")))
         (let [t (parse-uuid (get a "ticket"))
               unknown (remove (mine t) (get a "unknown"))]
           (when (seq unknown) (throw (rollback t (str (count unknown) " event(s) unknown to it"))))))
       (let [refused (admit-pulled! inner batch)
             ;; sidecars added to events this replica already held
             later (vec (for [a answers
                              :let [t (parse-uuid (get a "ticket"))
                                    held (set (store/sidecar-names inner t))
                                    missing (remove held (get a "sidecar-names"))]
                              :when (seq missing)]
                          {"ticket" (str t) "have" (get a "heads") "sidecars" (vec missing)}))
             refused (into refused
                           (when (seq later)
                             (let [[more _] (want-rows c later)]
                               (admit-pulled! inner {:events []
                                                     :sidecars (vec (for [a more sc (get a "sidecars")]
                                                                      {:ticket (parse-uuid (get a "ticket"))
                                                                       :name (get sc "name") :bytes (get sc "bytes")}))}))))
             ;; a refusal isolates its ticket: what passed of it stays,
             ;; and its heads are no measure of a rollback
             isolated (group-by #(str (:ticket %)) refused)]
         (doseq [a answers
                 :when (not (contains? isolated (get a "ticket")))]
           (let [t (parse-uuid (get a "ticket"))
                 have (set (local-heads root s t))
                 theirs (set (get a "heads"))]
             (when (seq (remove theirs have))
               (throw (rollback t "it serves heads that leave out events this replica holds")))))
         (-> acc
             (update :events + (- (count (:events batch)) (count (filter :id refused))))
             (update :sidecars + (- (count (:sidecars batch)) (count (filter :name refused))))
             (update :isolated merge isolated)))))
   {:events 0 :sidecars 0 :isolated {}}
   (partition-all want-chunk rows)))

(defn- check-not-dropped!
  "Refuse as a rollback when the full listing `rows` leaves out a ticket
  of which the replica holds an event it did not write itself."
  [root s rows]
  (let [served (into #{} (map #(get % "ticket")) rows)
        mine (replica/pending root)]
    (doseq [t (store/ticket-ids s)
            :when (not (served (str t)))
            :when (seq (remove (get mine t #{}) (map :event/id (store/events s t))))]
      (throw (rollback t "it no longer lists the ticket")))))

(defn- report-isolated!
  "Name each isolated ticket and the first refusal that isolates it on
  stderr."
  [isolated]
  (when (seq isolated)
    (binding [*out* *err*]
      (doseq [[t {:keys [since refused]}] isolated
              :let [{:keys [id name step reason detail]} (first refused)]]
        (println (str "warning: ticket " t " is isolated since " since ": the server served "
                      (count refused) " entr" (if (= 1 (count refused)) "y" "ies")
                      " this replica does not admit, e.g. " (or id name) " step " step " "
                      reason ": " detail
                      ". Every other ticket keeps syncing; the server's maintainer repairs"
                      " the ticket (tik quarantine)"))))))

(defn pull!
  "Pull the replica at the current root from its server: the tickets that
  changed since the last pull, or every ticket whose heads differ from
  the ones the last full comparison saw when there is no usable cursor.
  A ticket of which the server serves something the replica does not
  admit is isolated: what passed of it is kept, the refusal is reported
  on stderr and kept in .tik-remote-state.edn under :isolated, the
  cursor advances, and every later pull asks for the ticket again until
  it passes. Answers what it brought in, with :isolated."
  [opts transport]
  (let [root (core/root)
        cfg (read-remote root)
        c (client cfg opts transport)
        st (read-state root)
        s (core/the-store)
        inner (fstore/file-store root)
        [status msg] (if-let [cur (:cursor st)]
                       (call c :get (str "v1/changes?since=" cur))
                       [410 nil])
        [mode msg] (if (= 410 status)
                     [:heads (ok! c "v1/heads" (call c :get "v1/heads"))]
                     [:changes (ok! c "v1/changes" [status msg])])
        _ (ensure-trust! c cfg s (get msg "trust"))
        defs (sync-definitions! c root inner (get msg "definitions") (:definitions st))
        rows (get msg "tickets")
        row-state (fn [r] [(get r "heads") (get r "sidecars")])
        stale (if (= :heads mode)
                (let [known (or (read-edn-file (heads-file root)) {})]
                  (check-not-dropped! root s rows)
                  (filterv #(not= (get known (get % "ticket")) (row-state %)) rows))
                rows)
        ;; an isolated ticket is asked for again on every pull until it
        ;; passes, since the cursor moved past the change that brought it
        was-isolated (into (sorted-map) (filter (fn [[k v]] (and (string? k) (map? v))))
                           (:isolated st))
        wanted (into stale
                     (for [t (keys was-isolated)
                           :when (not-any? #(= t (get % "ticket")) stale)]
                       {"ticket" t}))
        {:keys [isolated] :as result} (pull-tickets! c root s inner wanted)
        isolated (into (sorted-map)
                       (for [[t refusals] isolated]
                         [t {:since (or (get-in was-isolated [t :since]) (str (Instant/now)))
                             :refused (mapv #(select-keys % [:id :name :step :reason :detail]) refusals)}]))]
    (core/cache-flush!)
    (if (= :heads mode)
      (write-edn! (heads-file root) (into {} (map (juxt #(get % "ticket") row-state))
                                          (remove #(contains? isolated (get % "ticket")) rows)))
      (forget-heads! root (map #(get % "ticket") rows)))
    (write-state! root (cond-> {:cursor (get msg "cursor")
                                :definitions defs
                                :pulled-at (System/currentTimeMillis)}
                         (seq isolated) (assoc :isolated isolated)))
    (report-isolated! isolated)
    (assoc result :tickets (count stale) :mode mode :isolated isolated)))

;; ------------------------------------------------------------ push

(defn- move! [^File from ^File to]
  (when (.isFile from)
    (.mkdirs (.getParentFile to))
    (.renameTo from to)))

(defn- events-dir ^File [root t] (io/file (str root) "tickets" (str t) "events"))

(defn- delete-if-empty! [^File d]
  (when (and (.isDirectory d) (empty? (.list d)))
    (io/delete-file d true)))

(defn- drop-empty-ticket!
  "Remove ticket `t` from the replica once a refusal left it without
  events. The file store lists every ticket directory as a ticket, so the
  blobs of its comments and attachments follow the events into `dest`
  rather than keep a ticket with no events in the replica's set."
  [root t ^File dest]
  (let [ev (events-dir root t)
        td (.getParentFile ev)
        bd (fstore/ticket-blob-dir root t)]
    (when (and (.isDirectory ev) (empty? (.list ev)))
      (io/delete-file ev true)
      (doseq [^File f (or (.listFiles bd) [])]
        (move! f (io/file dest "blobs" (.getName f))))
      (delete-if-empty! bd)
      (delete-if-empty! td))))

(defn- refuse-entry!
  "Move the refused event or sidecar `name` of ticket `t` out of the
  replica's set into .tik-refused/, beside the server's verdict `v`."
  [root t name v]
  (let [file-name (if (store/address? name) (str name ".edn") name)
        dest (io/file (replica/refused-dir root) (str t))]
    (move! (io/file (events-dir root t) file-name) (io/file dest file-name))
    (.mkdirs dest)
    (spit (io/file dest (str name ".reason.edn"))
          (pr-str (into {:at (str (Instant/now))}
                        (for [k ["step" "reason" "detail"] :when (get v k)] [(keyword k) (get v k)]))))
    (replica/unmark! root t name)
    (drop-empty-ticket! root t dest)))

(defn- upload-blobs!
  "PUT every blob the outbox names; answers how many were uploaded.
  The server takes a blob only for a ticket it holds, so this runs after
  the events are submitted. A ticket it still does not hold then had
  every event refused, and its blob left with them for .tik-refused/ or
  stays in the replica alone."
  [c root inner pending]
  (reduce + 0
          (for [[t names] pending
                n names
                :when (str/starts-with? n "blob.")
                :let [h (subs n 5)
                      b (store/blob-bytes inner t h)]]
            (if (nil? b)
              (do (replica/unmark! root t n) 0)
              (let [path (str "v1/blob/" t "/" h)
                    [status msg :as answer] (call c :put path b)]
                (if (and (= 404 status) (map? msg) (= "sync/no-ticket" (get msg "error")))
                  (do (replica/unmark! root t n) 0)
                  (do (ok! c path answer)
                      (replica/unmark! root t n)
                      1)))))))

(defn parents-first
  "The events of ticket `t` that `inner` holds among the pending `ids`,
  ordered so each comes after every one of its parents among them, in
  (at, id) order among those ready."
  [inner t ids]
  (let [evs (into {} (for [e (store/events inner t)
                           :when (contains? ids (:event/id e))]
                       [(:event/id e) e]))
        downs (reduce-kv (fn [m id e] (reduce #(update %1 %2 (fnil conj []) id) m (filter evs (:event/parents e))))
                         {} evs)
        k (fn [id] [(:event/at (evs id)) id])]
    (loop [waiting (into {} (for [[id e] evs] [id (count (filter evs (:event/parents e)))]))
           ready (into (sorted-set) (for [[id n] waiting :when (zero? n)] (k id)))
           out []]
      (if-let [[_ id :as r] (first ready)]
        (let [kids (get downs id)
              waiting (reduce #(update %1 %2 dec) waiting kids)]
          (recur waiting
                 (into (disj ready r) (for [c kids :when (zero? (waiting c))] (k c)))
                 (conj out (evs id))))
        out))))

(defn- submit-units
  "The outbox `pending` of the replica at `root` as submit units: an
  event with the sidecars the outbox names for it, or the sidecars of an
  event the server already holds. Each ticket's events come parents
  first, so a cut between two units never puts an event in an earlier
  submit than a parent it names, and never parts an event from its
  signature, which the server requires in the same submit. An entry
  whose bytes are missing is a write in progress and appears as
  [::gone t name]; the descendants and sidecars of such an event wait
  for a later push.

  An event also waits while the outbox names a sidecar of it this push
  does not carry: a write in progress named its signature before storing
  the event (tik.replica-store), and the server refuses an event that
  arrives without one. The outbox is listed after the event's bytes were
  read, so it holds every sidecar name that write made first. The
  event's descendants wait with it."
  [root inner pending]
  (for [[t names] pending
        :let [ids (into #{} (filter store/address?) names)
              scs (group-by store/sidecar-target (filter store/sidecar-target names))
              sidecar (fn [n] (if-let [b (store/read-sidecar inner t n)]
                                {"ticket" (str t) "name" n "bytes" b}
                                [::gone t n]))
              ordered (parents-first inner t ids)
              gone (remove (set (map :event/id ordered)) (sort ids))
              events (:units
                      (reduce (fn [{:keys [held] :as acc} e]
                                (let [id (:event/id e)
                                      b (when-not (some held (:event/parents e))
                                          (store/event-bytes inner t id))
                                      side (mapv sidecar (get scs id))
                                      carried (into #{} (keep #(get % "name")) side)]
                                  (if (and b (every? carried (replica/sidecars-of root t id)))
                                    (update acc :units conj
                                            (into [{"ticket" (str t) "id" id "bytes" b}] side))
                                    (update acc :held conj id))))
                              {:held (set gone) :units []} ordered))]
        unit (concat
              (for [id gone] [[::gone t id]])
              events
              (for [[target ns] scs :when (not (contains? ids target))]
                (mapv sidecar ns)))]
    unit))

(defn submits
  "The entries of `units` cut into submits of at most `n`, never inside a
  unit."
  [n units]
  (lazy-seq
   (when (seq units)
     (loop [taken [] size 0 [u & more :as left] units]
       (if (and u (or (empty? taken) (<= (+ size (count u)) n)))
         (recur (conj taken u) (+ size (count u)) more)
         (cons (into [] cat taken) (submits n left)))))))

(defn- registry-first
  "The outbox `pending` of a replica as [registry others]: the entries of
  its identity-registry tickets, and those of every other ticket. The
  server admits an event a delegation names by digest only once it holds
  the delegation (tik.admit step 3), so the registry goes first."
  [inner pending]
  (let [registry? (fn [[t _]] (some verify/identity-registry-create? (store/events inner t)))
        {registry true others false} (group-by (comp boolean registry?) pending)]
    [registry others]))

(defn push!
  "Submit what the outbox of the current replica names, the identity
  registry before any other ticket (`registry-first`). Answers the counts
  of each verdict."
  [opts transport]
  (let [root (core/root)
        pending (replica/pending root)]
    (if (empty? pending)
      {:stored 0 :present 0 :refused 0 :blobs 0}
      (let [c (client (read-remote root) opts transport)
            inner (fstore/file-store root)
            phases (mapv #(vec (submit-units root inner %)) (registry-first inner pending))
            counts (atom {:stored 0 :present 0 :refused 0 :blobs 0})]
        ;; an entry without its bytes is a write in progress, which a later
        ;; push submits, until its write window passed: then its writer died
        ;; before the write landed or the bytes were removed by hand
        (doseq [units phases
                u units
                e u :when (vector? e)
                :let [[_ t n] e]
                :when (replica/abandoned? root t n)]
          (replica/unmark! root t n))
        (forget-heads! root (map str (keys pending)))
        (doseq [units phases
                chunk (submits submit-chunk (keep #(not-empty (into [] (remove vector?) %)) units))]
          (let [msg {"events" (filterv #(get % "id") chunk)
                     "sidecars" (filterv #(get % "name") chunk)}
                answer (ok! c "v1/submit" (call c :post "v1/submit" msg))]
            (doseq [v (concat (get answer "events") (get answer "sidecars"))
                    :let [t (parse-uuid (str (get v "ticket")))
                          n (or (get v "id") (get v "name"))
                          verdict (get v "verdict")]
                    :when (and t n)]
              (swap! counts update (keyword verdict) (fnil inc 0))
              (if (= "refused" verdict)
                (refuse-entry! root t n v)
                (replica/unmark! root t n)))))
        (swap! counts assoc :blobs (upload-blobs! c root inner (replica/pending root)))
        (core/cache-flush!)
        @counts))))

;; ------------------------------------------------------------ hooks

(defn- warn [& msg]
  (binding [*out* *err*] (println (apply str "tik: " msg))))

(defn- offline? [] (some? (not-empty (System/getenv "TIK_OFFLINE"))))

(defn- fresh? [cfg st]
  (let [^Duration ttl (try (Duration/parse (str (or (:freshness cfg) "PT2S")))
                 (catch Exception _ (Duration/ofSeconds 2)))
        at (:pulled-at st)]
    (and (number? at) (< (- (System/currentTimeMillis) (long at)) (.toMillis ttl)))))

(declare clone!)

(defn- ensure-url-replica!
  "Clone the replica a URL in TIK_ROOT, or the :url of the registry entry
  --store or TIK_STORE names, stands for on first use, pinning the trust
  inputs it serves then and saying so (trust on first use). A replica
  already there whose :url names another store is refused: its pins, its
  outbox and the credentials it sends belong to that store."
  [opts transport]
  (let [r (context/env "TIK_ROOT")
        url (if (replica/url-root? r) r (:url (registry/named-entry)))
        root (core/root)]
    (when url
      (if (.isFile (remote-file root))
        (let [had (:url (read-remote root))]
          (when-not (= (replica/normal-url had) (replica/normal-url url))
            (die (str root " is the replica of " had ", not of " url
                      "; move it away to clone " url " there"))))
        (do (warn "cloning " url " into " root " and pinning the trust inputs it serves now")
            (clone! url root (assoc opts :accept-trust true) transport))))))

(defn before-command!
  "Bring the replica in line before `cmd` runs: submit its outbox and pull
  when the last pull is stale, always for a stage verb. A stage verb on a
  replica that cannot pull dies; any other command works offline. A
  change of trust inputs or a rollback always stops a pull."
  [cmd {:keys [pos opts transport]}]
  (when-not (or context/*store* (local-verb? cmd pos) (nil? cmd))
    (ensure-url-replica! opts transport)
    (when (core/replica?)
      (let [stage? (stage-verb? cmd pos)
            root (core/root)]
        (if (offline?)
          (when stage? (die (str "tik " cmd " acts on a stage and pulls first; TIK_OFFLINE is set")))
          (when-not (and (not stage?) (fresh? (read-remote root) (read-state root)))
            (try (push! opts transport)
                 (pull! opts transport)
                 (catch clojure.lang.ExceptionInfo e
                   (let [reason (:reason (ex-data e))]
                     (cond
                       (#{:remote/trust-changed :remote/rollback :remote/refused-pull} reason)
                       (if stage? (die (str "tik: " (ex-message e))) (warn (ex-message e)))
                       (#{:remote/unreachable :remote/unauthenticated :remote/refused :remote/malformed} reason)
                       (if stage?
                         (die (str "tik " cmd " acts on a stage and must pull first: " (ex-message e)))
                         (warn "working offline from the replica: " (ex-message e)))
                       :else (throw e)))))))))))

(defn after-command!
  "Submit what `cmd` left in the outbox; a failure keeps it there for
  `tik sync`."
  [cmd {:keys [pos opts transport]}]
  (when-not (or context/*store* (local-verb? cmd pos) (nil? cmd) (offline?))
    (when (and (core/replica?) (seq (replica/pending (core/root))))
      (try (let [{:keys [refused]} (push! opts transport)]
             (when (pos? (long refused))
               (warn refused " entr" (if (= 1 refused) "y was" "ies were")
                     " refused by the server and moved to .tik-refused/; tik outbox names why")))
           (catch clojure.lang.ExceptionInfo e
             (if (#{:remote/unreachable :remote/unauthenticated :remote/refused :remote/malformed} (:reason (ex-data e)))
               (warn "kept in the outbox, tik sync submits it: " (ex-message e))
               (throw e)))))))

;; ------------------------------------------------------------ verbs

(defn- describe-trust
  "Lines that let a person judge trust inputs before pinning them."
  [inputs]
  (for [{:strs [name bytes digest]} inputs]
    (str "  " name " " digest
         (when (= "actors" name)
           (let [principals (->> (str/split-lines (String. ^bytes bytes "UTF-8"))
                                 (map str/trim)
                                 (remove #(or (str/blank? %) (str/starts-with? % "#")))
                                 (map #(first (str/split % #"\s+")))
                                 distinct)]
             (str "\n    actors: " (str/join ", " principals)))))))

(defn- confirmed? [opts question]
  (or (:accept-trust opts) (:accept opts)
      (when (System/console)
        (print (str question " [y/N] "))
        (flush)
        (contains? #{"y" "yes"} (str/lower-case (str/trim (str (read-line))))))))

(defn clone!
  "Make `dir` a replica of the store at `url` and pull it."
  [url dir opts transport]
  (let [d (io/file (str dir))]
    (when (and (.exists d) (seq (.list d)))
      (die (str "tik clone: " d " exists and is not empty")))
    (.mkdirs d)
    (binding [core/*root* (str d)]
      (let [cfg (cond-> {:url (str/replace url #"/+$" "") :freshness "PT2S"}
                  (:origin opts) (assoc :origin (:origin opts)))
            _ (when-not (auth/origin? (:url cfg))
                (die "tik clone: the URL is http[s]://host[:port][/s/<store>]"))
            c (client cfg opts transport)
            inputs (try (fetch-trust c)
                        (catch clojure.lang.ExceptionInfo e
                          (core/delete-tree-quietly! d)
                          (die (str "tik clone: " (ex-message e)))))]
        (binding [*out* *err*]
          (println (str "the store at " (:url cfg) " serves these trust inputs:"))
          (doseq [l (describe-trust inputs)] (println l)))
        (when-not (confirmed? opts "pin them and clone?")
          (core/delete-tree-quietly! d)
          (die "tik clone: the trust inputs were not accepted; re-run with --accept-trust once you checked them"))
        (write-trust! (fstore/file-store (str d)) (pins-of inputs) inputs)
        (.mkdirs (io/file d "tickets"))
        (write-remote! (str d) (assoc cfg :trust (pins-of inputs)))
        (pull! opts transport)))))

(defn cmd-clone
  "clone <url> [dir] [--accept-trust] [--origin O] [--actor A] [--key F]:
  make a replica of the store at <url> (ADR 0050). It shows the store's
  trust inputs (actors, signature policy, issuer keys) with their
  digests and pins them in remote.edn once accepted, then pulls every
  ticket, verifying each event against them. <dir> defaults to the
  store's name in the current directory."
  [{:keys [pos opts transport]}]
  (let [[url dir] pos
        _ (when-not url (die "usage: tik clone <url> [dir] [--accept-trust]"))
        dir (or dir (second (re-find #"/s/([^/]+)/*$" (str url))) "tik-replica")
        {:keys [events sidecars tickets]} (clone! url dir opts transport)]
    (when-not (emit-data opts {:dir (str dir) :tickets tickets :events events :sidecars sidecars})
      (println (str "cloned " url " into " dir ": " tickets " ticket(s), "
                    events " event(s), " sidecars " sidecar(s)")))))

(defn- need-replica! []
  (when-not (core/replica?)
    (die (str (core/root) " is no replica of a remote store (no remote.edn); tik clone makes one"))))

(defn cmd-sync
  "sync: submit the outbox, then pull every change of the remote store
  into the replica. Exits 3 when the server refused an entry."
  [{:keys [opts transport]}]
  (need-replica!)
  (let [pushed (push! opts transport)
        pulled (pull! opts transport)
        out {:pushed pushed :pulled (dissoc pulled :mode)}]
    (when-not (emit-data opts out)
      (println (str "submitted events and signatures: " (:stored pushed) " stored, "
                    (:present pushed) " already present, " (:refused pushed) " refused; "
                    (:blobs pushed) " blob(s) uploaded"))
      (println (str "pulled: " (:events pulled) " event(s), " (:sidecars pulled) " sidecar(s) in "
                    (:tickets pulled) " ticket(s)"
                    (when (seq (:isolated pulled))
                      (str "; " (count (:isolated pulled)) " ticket(s) isolated, see the warnings above")))))
    (when (pos? (long (:refused pushed)))
      (binding [*out* *err*] (println "tik: refused entries moved to .tik-refused/; tik outbox names why"))
      (core/exit! 3))))

(defn- cmd-remote-trust [{:keys [opts transport]}]
  (let [root (core/root)
        cfg (read-remote root)
        c (client cfg opts transport)
        inputs (fetch-trust c)
        pins (into (sorted-map) (:trust cfg))
        served (pins-of inputs)]
    (if (= pins served)
      (println "the served trust inputs are the pinned ones")
      (do (println (ex-message (trust-changed pins served)))
          (doseq [l (describe-trust inputs)] (println l))
          (if (:accept opts)
            (do (write-trust! (core/the-store) served inputs)
                (write-remote! root (assoc cfg :trust served))
                (println "pinned the served trust inputs"))
            (core/exit! 3))))))

(defn- cmd-remote-blob [{:keys [pos opts transport]}]
  (let [[_ t h] pos
        tid (some-> t parse-uuid)
        _ (when-not (and tid (store/address? h)) (die "usage: tik remote blob <ticket uuid> <sha256-…>"))
        c (client (read-remote (core/root)) opts transport)
        [status b] (call c :get (str "v1/blob/" tid "/" h) nil {:raw? true})]
    (when-not (= 200 status)
      (die (str "the server holds no blob " h " for " tid " (" status ")")))
    (println (name (store/put-blob! (fstore/file-store (core/root)) tid h b)) h)))

(defn cmd-remote
  "remote trust [--accept] | remote blob <ticket> <hash>: compare the
  served trust inputs with the pins and, with --accept, pin the served
  ones; or fetch one blob into the replica."
  [{:keys [pos] :as parsed}]
  (need-replica!)
  (case (first pos)
    "trust" (cmd-remote-trust parsed)
    "blob" (cmd-remote-blob parsed)
    (die "usage: tik remote trust [--accept] | tik remote blob <ticket> <hash>")))

(defn outbox
  "What the replica's outbox and refusals hold:
  {:pending [{:ticket :name}] :refused [{:ticket :name :reason …}]}."
  [root]
  {:pending (vec (for [[t names] (sort-by (comp str key) (replica/pending root)) n names]
                   {:ticket (str t) :name n}))
   :refused (vec (for [^File td (sort (or (.listFiles (replica/refused-dir root)) []))
                       ^File f (sort (or (.listFiles td) []))
                       :let [n (.getName f)]
                       :when (str/ends-with? n ".reason.edn")]
                   (merge {:ticket (.getName td) :name (str/replace n #"\.reason\.edn$" "")}
                          (try (edn/read-string (slurp f)) (catch Exception _ nil)))))})

(defn cmd-outbox
  "outbox: what this replica wrote and has not yet submitted, and what the
  server refused, with its reason."
  [{:keys [opts]}]
  (need-replica!)
  (let [o (outbox (core/root))]
    (when-not (emit-data opts o)
      (println (str (count (:pending o)) " pending, " (count (:refused o)) " refused"))
      (doseq [{:keys [ticket name]} (:pending o)]
        (println (str "  pending " ticket " " name)))
      (doseq [{:keys [ticket name step reason detail]} (:refused o)]
        (println (str "  REFUSED " ticket " " name " step " step " " reason ": " detail))))))
