;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.sync-server
  "The sync API of ADR 0050 part 2, below /s/<store>/v1/ (or /v1/ of a
  single-store `tik-server serve`): the object exchange through which a replica
  pulls a store and submits what its actor signed.

    GET  v1/heads                 per ticket, its sorted head ids and the
                                  number of its sidecars, and a cursor
    GET  v1/changes?since=<c>     the tickets whose heads or sidecars
                                  changed after cursor c; 410 when the
                                  cursor is unknown
    POST v1/want                  per ticket and the heads a client holds,
                                  the events that are not among their
                                  ancestors, their sidecars, any sidecar
                                  asked for by name, and the definitions
                                  the events pin
    POST v1/submit                events and sidecars, judged by the
                                  admission gate (tik.admit) for the
                                  actor the connection proved; per entry
                                  stored, present or refused with a reason
    GET  v1/trust                 the trust inputs, each with its digest
    GET  v1/registries            the ids of the identity-registry tickets,
                                  from the warm records
    GET  v1/definitions           the named process definitions, the
                                  archived ones and the signatures that
                                  publish them (ADR 0054), and the probe
                                  scripts with the helpers below probes/lib/
    GET  v1/blob/<ticket>/<hash>  one blob
    PUT  v1/blob/<ticket>/<hash>  one blob, checked against its hash

  The derived reads of ADR 0062 section 3 answer what the CLI's lenses
  print with --edn, run on the server against the store it serves:

    GET  v1/status/<id>           tik status <id> --edn
    GET  v1/explain/<id>?actor=   tik explain <id> --edn [--actor a]
    GET  v1/log/<id>              tik log <id> --edn
    GET  v1/tickets?where=&all=   tik ls --edn [--where s] [--all], and
                                  under skipped the tickets it left out
    GET  v1/next?all=             tik next --edn --actor <the proven actor>
    GET  v1/next?waiting=self     the tickets that may wait on the proven
         &paths=&filters=         actor alone, for tik review: paths are the
                                  fact paths it passes values for, filters
                                  its positional filters, both EDN vectors
    GET  v1/actions/<id>          tik agent actions <id> --actor <the proven actor>
    GET  v1/waiting?role=         tik waiting --role R [--known d] [--wait n]:
         &known=&wait=            what waits on a role, with a digest. While
                                  the digest equals known the request is held
                                  for up to wait seconds (tik.hold, ADR 0064);
                                  503 while no ticket is derived yet

  explain takes any actor the store's actors file registers, so a
  reader sees another role's frontier without that role's key; it reads
  and signs nothing for that actor.

  Each answers {\"edn\" text \"receipts\" [...] \"trust\" digest}: the
  lens's EDN text exactly as the CLI prints it, and per ticket the
  answer covers its sorted head ids and the hash of its pinned
  definition, beside the digest of the trust inputs. A receipt names
  what an answer was derived from, so a doubting reader can fetch those
  heads and derive them itself; it is never stored and never an input.

  Every request carries the signed connection assertion of ADR 0038
  (tik.mcp-auth) for the server's origin, verified against the actors of
  the store the path names; a request without one is answered 401. The
  limits of ADR 0050 part 5 (tik.limits) apply before the work they
  protect: the actor's request rate right after authentication, its byte
  rate before a body is decoded, events per submit before admission
  verifies a signature, and the store's blob quota before a blob is
  stored. The wire carries exact bytes and never derived state, in the
  envelope of tik.sync-wire.

  The cursor is an index of this process: a random epoch and a sequence
  number that grows each time it sees a ticket's event and sidecar
  listing change. It is disposable (ADR 0013): a restarted server has a
  new epoch, answers an old cursor 410, and the client compares heads
  instead. Nothing here takes part in deciding what a store holds."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.admit :as admit]
            [tik.canonical :as canonical]
            [tik.cli-core :as core :refer [cache-flush! root the-store]]
            [tik.dag :as dag]
            [tik.derivation-cache :as dc]
            [tik.hold :as hold]
            [tik.http-front :as front]
            [tik.inspect :as inspect]
            [tik.limits :as limits]
            [tik.mcp-auth :as auth]
            [tik.composite-key :as ck]
            [tik.compose :as compose]
            [tik.prepare :as prepare]
            [tik.query :as query]
            [tik.store.protocol :as store]
            [tik.sync-wire :as wire]
            [tik.verify :as verify]
            [tik.waiting :as waiting])
  (:import (java.io ByteArrayInputStream InputStream)
           (java.net URLDecoder)
           (java.nio.file FileVisitOption Files LinkOption Path)
           (java.nio.file.attribute PosixFilePermission)
           (java.time Instant)
           (java.util UUID)
           (tik.store.file FileStore)))

(set! *warn-on-reflection* true)

(def max-request-bytes
  "The largest request body read: a submit of a few hundred events with
  hybrid signatures, or one blob."
  (* 64 1024 1024))

(def max-tickets-per-want
  "The most tickets one want may name."
  1000)

;; ------------------------------------------------------------ responses

(defn- answer [status x]
  {:status status
   :headers {"Content-Type" wire/content-type "Cache-Control" "no-store"}
   :body (ByteArrayInputStream. (wire/encode x))})

(defn- refusal [status reason & [detail]]
  (answer status (cond-> {"error" (str reason)} detail (assoc "detail" (str detail)))))

(defn- read-body
  "The bytes of `request`'s body, or nil when it exceeds max-request-bytes."
  ^bytes [request]
  (let [b (:body request)]
    (cond
      (nil? b) (byte-array 0)
      (bytes? b) (when (<= (alength ^bytes b) max-request-bytes) b)
      (string? b) (let [bs (.getBytes ^String b "UTF-8")] (when (<= (alength bs) max-request-bytes) bs))
      (instance? InputStream b) (let [bs (.readNBytes ^InputStream b (inc (long max-request-bytes)))]
                                  (when (<= (alength bs) max-request-bytes) bs))
      :else nil)))

;; ------------------------------------------------------------ the index

(def ^:private indexes
  "The cursor index of each store this process serves, by root."
  (atom {}))

(def ^:private refresh-lock
  "Held while an index is refreshed."
  (Object.))

(defn- new-index []
  {:epoch (subs (str (UUID/randomUUID)) 0 8) :seq 0 :tickets {}})

(defn- tickets-dir
  "The directory of the store's ticket trees when it is a file store,
  whose listings identify an event set without reading it."
  [s]
  (when (instance? FileStore s) (io/file (str (root)) "tickets")))

(defn- ticket-entry
  "What the index keeps about ticket `t`: its listing token, its sorted
  heads and the number of its sidecars."
  [s fp t]
  {:fp fp
   :heads (vec (sort (dag/heads (store/events s t))))
   :sidecars (count (store/sidecar-names s t))})

(defn refresh!
  "The store's index after one look at every ticket's listing: a ticket
  whose listing changed is re-read and stamped with the next sequence
  number. One refresh at a time, so no stamp is ever lost to a
  concurrent one; the lock guards this process's indexes only."
  [s]
  (let [r (str (root))]
    (locking refresh-lock
      (let [tdir (tickets-dir s)
            idx (reduce (fn [idx t]
                          (let [fp (dc/event-token s tdir t)
                                old (get-in idx [:tickets t])]
                            (if (= fp (:fp old))
                              idx
                              (let [n (inc (long (:seq idx)))]
                                (-> idx
                                    (assoc :seq n)
                                    (assoc-in [:tickets t] (assoc (ticket-entry s fp t) :seq n)))))))
                        (get @indexes r (new-index))
                        (store/ticket-ids s))]
        (swap! indexes assoc r idx)
        idx))))

(defn- cursor-of [{:keys [epoch seq]}] (str epoch "." seq))

(defn- parse-cursor
  "[epoch seq] of the cursor text `c`, or nil."
  [c]
  (when-let [[_ e n] (and (string? c) (re-matches #"([0-9a-f]{8})\.([0-9]{1,18})" c))]
    [e (parse-long n)]))

(defn trust-inputs
  "The store's trust inputs: [{name bytes digest}], sorted by name."
  [s]
  (vec (for [n (sort (store/trust-input-names s))
             :let [b (store/trust-input-bytes s n)]
             :when b]
         {"name" n "bytes" b "digest" (canonical/address-of-bytes b)})))

;; ------------------------------------------------------------ definitions

(defn- files-in [^java.io.File dir re]
  (vec (for [^java.io.File f (sort (or (.listFiles dir) []))
             :when (and (.isFile f) (re-matches re (.getName f)))]
         f)))

(defn definition-files
  "The definitions a replica needs to mint and derive as the server does:
  {\"named\" [{name bytes}] \"archived\" [{name bytes}]}, the named
  definitions processes/<name>.edn and every archived definition
  processes/by-hash/<hash>.edn with the signatures beside it that publish
  it. Read from the files below the root, where every backend keeps them."
  []
  (let [dir (io/file (str (root)) "processes")
        entry (fn [^java.io.File f] {"name" (.getName f)
                                     "bytes" (java.nio.file.Files/readAllBytes (.toPath f))})]
    {"named" (mapv entry (files-in dir wire/named-definition-re))
     "archived" (mapv entry (concat (files-in (io/file dir "by-hash") #"sha256-[0-9a-f]{64}\.edn")
                                     (files-in (io/file dir "by-hash") wire/archived-sidecar-re)))}))

(def ^:private no-follow
  (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))

(defn- executable?
  "Whether the owner may execute `p`; false where the file system keeps
  no POSIX permissions."
  [^Path p]
  (try (contains? (Files/getPosixFilePermissions p no-follow) PosixFilePermission/OWNER_EXECUTE)
       (catch UnsupportedOperationException _ false)))

(defn- helper-files
  "The regular files at any depth below `lib`, as [name path] with the
  name relative to the directory above `lib`. Symbolic links are neither
  followed nor listed, so nothing outside the root is served."
  [^Path lib]
  (when (Files/isDirectory lib no-follow)
    (with-open [paths (Files/walk lib (make-array FileVisitOption 0))]
      (vec (for [^Path p (iterator-seq (.iterator paths))
                 :let [n (str/join "/" (.relativize (.getParent lib) p))]
                 :when (and (Files/isRegularFile p no-follow) (wire/probe-path? n))]
             [n p])))))

(defn probe-files
  "The files a probe runs with, below the root: the scripts
  probes/<name> that a definition's :probe names, and the helpers below
  probes/lib/ they load: [{name bytes digest executable}], sorted by
  name, a helper named by its path relative to probes/. A client in
  direct mode keeps no checkout of the store, so it runs the script as
  the server serves it and checks every file against the digest stated
  here."
  []
  (let [dir (io/file (str (root)) "probes")]
    (vec (for [[n ^Path p] (sort-by first
                                    (concat (for [^java.io.File f (files-in dir wire/probe-script-re)]
                                              [(.getName f) (.toPath f)])
                                            (helper-files (.toPath (io/file dir "lib")))))
               :let [bs (Files/readAllBytes p)]]
           {"name" n "bytes" bs "digest" (canonical/address-of-bytes bs) "executable" (executable? p)}))))

(defn- served-definitions
  "Everything GET definitions serves, and what its digest covers:
  `definition-files` with the `probe-files` under \"probes\"."
  []
  (assoc (definition-files) "probes" (probe-files)))

(defn definitions-digest
  "One digest over every file of `served`, as `served-definitions` gives
  it: names and contents, and for a probe file whether it is executable."
  [served]
  (canonical/address-of-bytes
   (.getBytes (str/join "\n" (concat (for [k ["named" "archived"] {:strs [name bytes]} (get served k)]
                                        (str k "/" name " " (canonical/address-of-bytes bytes)))
                                      (for [{:strs [name digest executable]} (get served "probes")]
                                        (str "probes/" name " " digest (when executable " x")))))
              "UTF-8")))

(defn- row [t {:keys [heads sidecars]}]
  {"ticket" (str t) "heads" heads "sidecars" sidecars})

;; ------------------------------------------------------------ endpoints

(defn- heads [s]
  (let [idx (refresh! s)]
    (answer 200 {"cursor" (cursor-of idx)
                 "trust" (wire/trust-digest (trust-inputs s))
                 "definitions" (definitions-digest (served-definitions))
                 "tickets" (mapv (fn [[t e]] (row t e)) (sort-by (comp str key) (:tickets idx)))})))

(defn- changes [s request]
  (let [since (some->> (:query-string request) (re-find #"(?:^|&)since=([^&]*)") second)
        [epoch n] (parse-cursor since)
        idx (refresh! s)]
    (if (and epoch (= epoch (:epoch idx)) (<= (long n) (long (:seq idx))))
      (answer 200 {"cursor" (cursor-of idx)
                   "trust" (wire/trust-digest (trust-inputs s))
                   "definitions" (definitions-digest (served-definitions))
                   "tickets" (vec (for [[t e] (sort-by (comp str key) (:tickets idx))
                                        :when (> (long (:seq e)) (long n))]
                                    (row t e)))})
      (refusal 410 "sync/cursor-unknown" "compare heads instead"))))

(defn- ancestors-of
  "Every id reachable from `ids` through the parents in `by-id`,
  `ids` included."
  [by-id ids]
  (loop [todo (vec ids) seen #{}]
    (if-let [id (peek todo)]
      (if (seen id)
        (recur (pop todo) seen)
        (recur (into (pop todo) (:event/parents (by-id id))) (conj seen id)))
      seen)))

(defn- pinned-hash
  "The definition hash event `e` pins, or nil."
  [e]
  (case (:event/type e)
    :ticket/create (get-in e [:event/body :ticket/process-hash])
    :process/migrate (get-in e [:event/body :process/hash])
    nil))

(defn- strings? [x] (and (vector? x) (every? string? x)))

(defn- want-ticket
  "The answer of `want` for one ticket entry of the request."
  [s {:strs [ticket have sidecars]}]
  (let [t (parse-uuid (str ticket))
        evs (when t (store/events s t))]
    (if (empty? evs)
      {"ticket" (str ticket) "missing" true}
      (let [by-id (into {} (map (juxt :event/id identity)) evs)
            have (filter string? have)
            known (filter by-id have)
            reach (ancestors-of by-id known)
            send (remove #(reach (:event/id %)) evs)
            send-ids (set (map :event/id send))
            asked (set (filter string? sidecars))
            names (vec (sort (store/sidecar-names s t)))]
        {"ticket" (str t)
         "heads" (vec (sort (dag/heads evs)))
         "unknown" (vec (sort (remove by-id have)))
         "events" (vec (for [e (sort-by :event/id send)]
                         {"id" (:event/id e) "bytes" (store/event-bytes s t (:event/id e))}))
         "sidecars" (vec (for [n names
                               :when (or (send-ids (store/sidecar-target n)) (asked n))
                               :let [b (store/read-sidecar s t n)]
                               :when b]
                           {"name" n "bytes" b}))
         "sidecar-names" names
         ::pins (keep pinned-hash send)}))))

(defn- want [s msg]
  (let [entries (get msg "tickets")]
    (cond
      (not (and (vector? entries) (every? map? entries)
                (every? #(and (string? (get % "ticket"))
                              (strings? (get % "have" []))
                              (strings? (get % "sidecars" [])))
                        entries)))
      (refusal 400 "sync/malformed" "want takes {\"tickets\" [{\"ticket\" id \"have\" [ids] \"sidecars\" [names]}]}")

      (> (count entries) max-tickets-per-want)
      (refusal 413 "sync/too-many-tickets" (str "at most " max-tickets-per-want " tickets per want"))

      :else
      (let [rows (mapv #(want-ticket s %) entries)
            pins (into (sorted-set) (comp (mapcat ::pins) (filter store/address?)) rows)]
        (answer 200 {"tickets" (mapv #(dissoc % ::pins) rows)
                     "definitions" (vec (for [h pins
                                              :let [b (store/definition-bytes s h)]
                                              :when b]
                                          {"hash" h "bytes" b}))})))))

(def ^:private verdict-names {:admitted "stored" :present "present" :refused "refused"})

(defn- verdict-row [v]
  (cond-> {"verdict" (verdict-names (:verdict v))}
    (:id v) (assoc "id" (:id v))
    (:name v) (assoc "name" (:name v))
    (:ticket v) (assoc "ticket" (str (:ticket v)))
    (:step v) (assoc "step" (str (:step v)))
    (:reason v) (assoc "reason" (str (:reason v)))
    (:detail v) (assoc "detail" (str (:detail v)))))

(defn- batch-of
  "The admission batch of the submit message `msg`, or nil when it is
  not one."
  [msg]
  (let [evs (get msg "events" [])
        scs (get msg "sidecars" [])
        entry? (fn [k m] (and (map? m) (string? (get m "ticket")) (parse-uuid (get m "ticket"))
                              (string? (get m k)) (bytes? (get m "bytes"))))]
    (when (and (vector? evs) (vector? scs)
               (every? #(entry? "id" %) evs)
               (every? #(entry? "name" %) scs))
      {:events (mapv (fn [m] {:ticket (parse-uuid (get m "ticket")) :id (get m "id") :bytes (get m "bytes")}) evs)
       :sidecars (mapv (fn [m] {:ticket (parse-uuid (get m "ticket")) :name (get m "name") :bytes (get m "bytes")}) scs)})))

(defn- submit [s actor msg l holder]
  (let [b (batch-of msg)
        most (long (:submit/events (limits/limits l)))]
    (cond
      (nil? b)
      (refusal 400 "sync/malformed" "submit takes {\"events\" [{\"ticket\" \"id\" \"bytes\"}] \"sidecars\" [{\"ticket\" \"name\" \"bytes\"}]}")

      (or (> (count (:events b)) most) (> (count (:sidecars b)) most))
      (limits/refusal :submit/events (limits/who l actor) (str "at most " most " events and " most " sidecars per submit"))

      :else
      (let [result (admit/admit (assoc (core/admission-ctx {:as actor}) :write? true) b)
            events (admit/admitted-events b result)
            sidecars (admit/admitted-sidecars b result)]
        (try
          (doseq [e events]
            (store/append! s e))
          (doseq [{:keys [ticket name bytes]} sidecars]
            (store/put-sidecar! s ticket name bytes))
          (cache-flush!)
          ;; a write that failed halfway still changed the store
          (finally (when (or (seq events) (seq sidecars)) (hold/changed! holder))))
        (answer 200 {"events" (mapv verdict-row (:events result))
                     "sidecars" (mapv verdict-row (:sidecars result))})))))

(defn- trust [s]
  (let [inputs (trust-inputs s)]
    (answer 200 {"digest" (wire/trust-digest inputs) "inputs" inputs})))

(defn- registries
  "The ids of the identity-registry tickets of store `s`, sorted: the
  ones tik.verify/registry-tickets finds, settled or not, read off the
  warm records. A ticket that does not derive has no record to ask, so
  its own create events decide, and a registry never drops out of the
  answer because a lens cannot render it."
  [s]
  (answer 200 {"registries" (vec (sort (for [{:keys [id error registry?]} (:rows (dc/warm-records s (core/now)))
                                             :when (if error (verify/registry-ticket s id) registry?)]
                                         (str id))))}))

(defn- put-blob!
  "Store blob `h` of ticket `tid` within the store's blob quota: a blob
  the ticket already lists costs nothing, any other is reserved first and
  given back when the store did not store it."
  [s l tid h ^bytes b]
  (let [n (if (some #{h} (store/blob-hashes s tid)) 0 (alength b))]
    (or (when (pos? n) (limits/reserve-blob! l n))
        (let [verdict (try (store/put-blob! s tid h b)
                           (catch clojure.lang.ExceptionInfo e
                             (limits/release-blob! l n)
                             (throw e)))]
          (when-not (= :stored verdict) (limits/release-blob! l n))
          (answer 200 {"verdict" (name verdict)})))))

(defn- blob [s method t h request actor l]
  (let [tid (parse-uuid t)]
    (cond
      (not (and tid (store/address? h))) (refusal 400 "sync/malformed" "blob/<ticket uuid>/<sha256-hex>")
      (empty? (store/events s tid)) (refusal 404 "sync/no-ticket")
      (= method :get) (if-let [b (store/blob-bytes s tid h)]
                        {:status 200 :headers {"Content-Type" "application/octet-stream"}
                         :body (ByteArrayInputStream. b)}
                        (refusal 404 "sync/no-blob"))
      :else (if-let [b (read-body request)]
              (or (limits/actor-bytes-refusal l actor (alength b))
                  (try (put-blob! s l tid h b)
                       (catch clojure.lang.ExceptionInfo e
                         (refusal 400 (:reason (ex-data e)) (ex-message e)))))
              (refusal 413 "sync/too-large")))))

;; ------------------------------------------------------------ prepare

(defn- refused [{:keys [status reason detail]}]
  (refusal status (str (namespace reason) "/" (name reason)) detail))

(defn- prepare-intent
  "POST prepare {\"intent\" <EDN text>}: the event the intent composes
  for `actor` now, unsigned and unstored, for the client to check and
  sign (tik.prepare)."
  [s actor msg]
  (let [intent (prepare/intent-of (get msg "intent"))
        {:keys [event] :as r} (if intent
                                (try (prepare/compose-intent s actor intent (core/now))
                                     (catch clojure.lang.ExceptionInfo e
                                       {:status 400 :reason :prepare/refused :detail (ex-message e)}))
                                {:status 400 :reason :sync/malformed
                                 :detail "prepare takes {\"intent\" <EDN text of an intent>}"})]
    (if event
      (answer 200 {"ticket" (str (:event/ticket event))
                   "id" (:event/id event)
                   "event" (prepare/event-bytes event)})
      (refused r))))

(defn- put-definition [s h msg]
  (let [sigs (get msg "signatures")
        sigs (when (and (vector? sigs)
                        (every? #(and (map? %) (string? (get % "name")) (bytes? (get % "bytes"))) sigs))
               (mapv (fn [m] {:name (get m "name") :bytes (get m "bytes")}) sigs))]
    (if (and sigs (bytes? (get msg "bytes")))
      (let [r (prepare/admit-definition! s h (get msg "bytes") sigs)]
        (if (:stored r) (answer 200 {"stored" (:stored r)}) (refused r)))
      (refusal 400 "sync/malformed" "definitions/<hash> takes {\"bytes\" … \"signatures\" [{\"name\" … \"bytes\" …}]}"))))

;; ------------------------------------------------------------ derived reads

(defn- query-param
  "The decoded value of parameter `k` in `request`'s query string, or nil."
  [request k]
  (some->> (:query-string request)
           (re-find (re-pattern (str "(?:^|&)" k "=([^&]*)")))
           second
           (#(try (URLDecoder/decode ^String % "UTF-8") (catch Exception _ nil)))))

(defn- receipts
  "What the answer was derived from, per ticket of `ids`: its sorted
  heads and the hash of its pinned definition, from the request's warm
  records. A description of the answer, never an input to one."
  [s ids]
  (let [by-id (into {} (map (juxt :id identity)) (:rows (dc/warm-records s (core/now))))]
    (vec (for [id (sort-by str ids)
               :let [{:keys [heads process-hash]} (by-id id)]]
           {"ticket" (str id)
            "heads" (vec (sort (map str heads)))
            "definition" (some-> process-hash str)}))))

(defn- derived
  "The answer to a derived read: the EDN text the CLI prints for the
  lens `lens` run with `argv`, the receipts of the tickets `ids-of` names
  in the lens's data, and the digest of the trust inputs. A lens that
  ends through exit is answered 400 with what it printed on stderr. Given
  the atom `skipped`, the answer names under `skipped` the tickets the
  lens left out, each with its reason: the client sees no stderr of this
  process."
  [s lens argv ids-of & [skipped]]
  (let [err (java.io.StringWriter.)
        text (try (binding [*err* err
                            core/*skipped* skipped]
                    (with-out-str (lens argv)))
                  (catch clojure.lang.ExceptionInfo e
                    (if (= :tik/exit (:reason (ex-data e))) ::exited (throw e))))]
    (if (= ::exited text)
      (refusal 400 "read/refused" (str/trim (str err)))
      (answer 200 (cond-> {"edn" text
                           "receipts" (receipts s (ids-of (edn/read-string {:default (fn [_ v] v)} text)))
                           "trust" (wire/trust-digest (trust-inputs s))}
                    skipped
                    (assoc "skipped" (vec (for [{:keys [id message]} (sort-by (comp str :id) @skipped)]
                                            {"ticket" (str id) "reason" message}))))))))

(defn- one-ticket [s lens prefix extra-opts]
  (if-let [id (core/resolve-id-soft s prefix)]
    (derived s lens {:pos [(str id)] :opts (merge {:edn true} extra-opts)} (constantly [id]))
    (refusal 404 "read/no-ticket" (str "no unique ticket matching '" prefix "'"))))

(defn- registered-actors
  "The actor names the store's `actors` file registers a key for."
  []
  (let [f (io/file (str (root)) "actors")]
    (set (keep :actor (:keys (ck/read-actors (when (.isFile f) (slurp f))))))))

(defn- edn-param
  "The EDN vector query parameter `k` of `request` holds, every element of
  which satisfies `ok?`; [] without the parameter, nil when it is
  anything else."
  [request k ok?]
  (if-let [text (query-param request k)]
    (let [v (try (canonical/parse text) (catch Exception _ nil))]
      (when (and (vector? v) (every? ok? v)) v))
    []))

(defn- waiting-on-self
  "GET next?waiting=self: {:waiting :self :actor :tickets [{:id :heads}]},
  the tickets of store `s` that may wait on `actor` alone
  (tik.waiting/candidates). :waiting says that the parameter was read: a
  server that does not know it answers the inbox."
  [s actor request]
  (let [paths (edn-param request "paths" #(and (vector? %) (seq %) (every? keyword? %)))
        filters (edn-param request "filters" string?)]
    (if (and paths filters)
      (derived s (fn [_]
                   (prn {:waiting :self :actor actor
                         :tickets (waiting/candidates (:rows (dc/warm-records s (core/now)))
                                                     actor (set paths) filters)}))
               {} #(map :id (:tickets %)))
      (refusal 400 "read/malformed"
               "next?waiting=self takes paths, an EDN vector of keyword vectors, and filters, an EDN vector of strings"))))

(defn- derived-read
  "The derived read `path` names for `actor`, or nil when it names none."
  [s actor path request]
  (let [[_ lens prefix] (re-matches #"(status|explain|log)/([0-9a-f-]{1,36})" path)]
    (cond
      (and (= lens "explain") (query-param request "actor"))
      (let [who (query-param request "actor")]
        (if (contains? (registered-actors) who)
          (one-ticket s inspect/cmd-explain prefix {:actor who})
          (refusal 400 "read/unknown-actor"
                   (str "explain explains for an actor the store's actors file registers; it names no '" who "'"))))

      lens (one-ticket s ({"status" inspect/cmd-status "explain" inspect/cmd-explain "log" inspect/cmd-log} lens)
                       prefix {})
      (re-matches #"actions/[0-9a-f-]{1,36}" path)
      (one-ticket s (fn [{:keys [pos]}]
                      (let [id (parse-uuid (first pos))]
                        (prn {:actor actor :ticket id
                              :admissible (mapv #(select-keys % [:action :stage])
                                                (compose/admissible id actor))})))
                  (subs path (count "actions/")) {})
      (= path "tickets")
      (derived s query/cmd-ls {:opts (cond-> {:edn true :all (= "true" (query-param request "all"))}
                                       (query-param request "where") (assoc :where (query-param request "where")))}
               #(keep :id %)
               (atom []))
      (and (= path "next") (= "self" (query-param request "waiting")))
      (waiting-on-self s actor request)
      (= path "next")
      (derived s inspect/cmd-next {:opts {:edn true :actor actor :all (= "true" (query-param request "all"))}}
               (fn [_] (map :id (remove dc/unexplained (:rows (dc/warm-records s (core/now))))))))))

(defn- hold-until
  "Read `answer-of`, a function of no arguments, at look after look of
  `holder` from `look` on until `changed?` holds for what it answers or
  the nanoTime reading `deadline` passes: [look answer] of the last one."
  [holder look answer changed? deadline answer-of]
  (loop [look look answer answer]
    (if-let [look' (when-not (changed? answer) (hold/await-look holder look deadline))]
      (recur look' (binding [dc/*warm* (:scope look')] (answer-of)))
      [look answer])))

(defn- waiting-on-role
  "GET waiting: what waits on a role (tik.waiting/role-list), or that it
  still has the digest the caller holds, once the request was held for as
  long as it asked. The assertion was checked when the request started, so
  a key revoked meanwhile is still answered once."
  [s actor l holder request]
  (let [role (waiting/role-of (query-param request "role"))
        known (query-param request "known")
        wait (or (query-param request "wait") "0")
        started (System/nanoTime)
        until #(+ started (* 1000000 (long %)))
        answer-of #(waiting/role-list (:rows (dc/warm-records s (core/now))) role)
        reply (fn [look answer]
                (binding [dc/*warm* (:scope look)]
                  (derived s (fn [_] (prn answer)) {} #(map :id (:tickets %)))))]
    (if-not (and role (or (nil? known) (store/address? known)) (re-matches #"[0-9]{1,9}" wait))
      (refusal 400 "read/malformed" "waiting takes role, a role name, known, a digest it answered, and wait, whole seconds")
      (if-let [look (hold/await-look holder nil (until hold/hold-ms-max))]
        (binding [dc/*warm* (:scope look)]
          (if-not (contains? (waiting/known-roles (:rows (dc/warm-records s (core/now))) (core/role-register)) role)
            (refusal 400 "read/unknown-role" (str "nothing in this store names the role " role))
            (let [same? #(= known (:digest %))
                  answer (answer-of)
                  ;; a thread of babashka's http-kit is one of a few, so
                  ;; only Jetty's virtual threads wait
                  held-ms (if (front/jetty?) (min (* 1000 (long (parse-long wait))) (long hold/hold-ms-max)) 0)]
              (cond
                (not (same? answer)) (reply look answer)
                (zero? held-ms) (reply look (waiting/unchanged answer))
                :else
                (or (limits/take-held! l actor)
                    (try
                      (let [[look answer] (hold-until holder look answer (complement same?) (until held-ms) answer-of)]
                        (reply look (if (same? answer) (waiting/unchanged answer) answer)))
                      (finally (limits/release-held! l actor))))))))
        (assoc-in (refusal 503 "read/warming" "the server is still deriving its tickets; ask again")
                  [:headers "Retry-After"] "5")))))

(defn- route [s actor l holder {:keys [request-method uri] :as request}]
  (let [path (subs uri (count "/v1/"))]
    (or (when (= :get request-method) (derived-read s actor path request))
    (cond
      (and (= :get request-method) (= path "heads")) (heads s)
      (and (= :get request-method) (= path "changes")) (changes s request)
      (and (= :get request-method) (= path "waiting")) (waiting-on-role s actor l holder request)
      (and (= :get request-method) (= path "trust")) (trust s)
      (and (= :get request-method) (= path "registries")) (registries s)
      (and (= :get request-method) (= path "definitions"))
      (let [served (served-definitions)]
        (answer 200 (assoc served "digest" (definitions-digest served))))
      (and (#{:get :put} request-method) (re-matches #"blob/[^/]+/[^/]+" path))
      (let [[_ t h] (re-matches #"blob/([^/]+)/([^/]+)" path)]
        (blob s request-method t h request actor l))

      (or (and (= :post request-method) (#{"want" "submit" "prepare"} path))
          (and (= :put request-method) (re-matches #"definitions/[^/]+" path)))
      (let [bs (read-body request)]
        (if (nil? bs)
          (refusal 413 "sync/too-large")
          (or (limits/actor-bytes-refusal l actor (alength bs))
              (let [msg (try (wire/decode bs) (catch clojure.lang.ExceptionInfo _ ::malformed))]
                (cond
                  (or (= ::malformed msg) (not (map? msg))) (refusal 400 "sync/malformed")
                  (= path "want") (want s msg)
                  (= path "prepare") (prepare-intent s actor msg)
                  (= :put request-method) (put-definition s (subs path (count "definitions/")) msg)
                  :else (submit s actor msg l holder))))))

      :else (refusal 404 "sync/not-found")))))

;; ------------------------------------------------------------ authentication

(defn- authenticate
  "tik.mcp-auth/check of `request`'s assertion against the composite
  keys of the store's `actors`."
  [request origin]
  (auth/check (get-in request [:headers "authorization"])
              {:origin origin :now (Instant/now)
               :registry (verify/composite-registry (root))}))

(defn sync-uri?
  "Whether `uri` is one the sync API answers."
  [uri]
  (str/starts-with? (str uri) "/v1/"))

(defn blob-usage
  "The bytes of every blob the store `s` holds."
  [s]
  (reduce + 0 (for [t (store/ticket-ids s)
                    h (store/blob-hashes s t)
                    :let [b (store/blob-bytes s t h)]
                    :when b]
                (alength ^bytes b))))

(defn handler
  "The ring handler of the sync API of the store the current context
  names, for a server reached at `origin`, the origin its clients name in
  their connection assertions. `policy` (tik.limits/Policy, a map of
  limits in a config) states the store's limits, `store-name` names it
  to the policy and in the log. The store's blob usage is counted from
  the store on the first upload."
  ([origin] (handler origin {}))
  ([origin {:keys [policy store-name]}]
   (let [l (limits/store-limiter policy store-name #(blob-usage (the-store)))
         holder (hold/holder)]
     (fn [request]
       (let [s (the-store)
             verdict (authenticate request origin)]
         (if-let [reason (:refused verdict)]
           (assoc-in (refusal 401 reason) [:headers "WWW-Authenticate"] auth/scheme)
           (or (limits/actor-request-refusal l (:actor verdict))
               (do (front/allow-body! request (inc max-request-bytes))
                   (route s (:actor verdict) l holder request)))))))))
