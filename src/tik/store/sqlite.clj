;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store.sqlite
  "SQLite-backed EventStore (ADR 0020): the single-file operational
  shape. The contract, honored literally:

  - events(id TEXT PRIMARY KEY, ticket TEXT, bytes BLOB): the bytes are
    the EXACT canonical hashed region, stored and returned verbatim —
    never a parsed-columns schema that re-serializes on read (that is a
    hash fork waiting to happen). The ticket column exists only as an
    index; reads always parse the bytes.
  - append is idempotent by id (INSERT OR IGNORE — union semantics).
  - reads are unordered (the reducer orders).

  The Xerial sqlite-jdbc driver is embedded (its bundled native library
  ships inside the native binary), so the shipped tik carries its own
  version-pinned SQLite with no external `sqlite3` on PATH. The java.sql
  layer lives in tik.store.sqlite-jdbc — babashka has no java.sql, so this
  namespace touches none of it and stays loadable everywhere, resolving
  the jdbc functions lazily (present on the JVM and in the native image,
  absent under bb → a clean runtime message). Event bytes cross as a bound
  BLOB parameter (the EXACT canonical hashed region), verify reads them
  back as hex; ids are fixed-charset asserted.

  Definitions, trust inputs and blobs stay files below the directory
  that holds the database, laid out as the CLI reads them there:
  processes/by-hash/<hash>.edn, the trust files at the root, and
  blobs/<ticket>/<hash>, since a tickets/ directory beside tik.db would make
  the store's shape ambiguous.

  The file store remains the auditor-grade interchange format
  (sha256sum(file) = filename needs files); `tik export` materializes
  any store as one."
  (:require [clojure.java.io :as io]
            [tik.canonical :as canonical]
            [tik.store.file :as fstore]
            [tik.store.protocol :as p]))

(defn hex->bytes ^bytes [^String h]
  (let [n (quot (count h) 2)
        out (byte-array n)]
    (dotimes [i n]
      (aset out i (unchecked-byte
                   (Integer/parseInt (subs h (* 2 i) (+ 2 (* 2 i))) 16))))
    out))

(defn- safe-id [s]
  (when-not (re-matches #"[A-Za-z0-9-]+" (str s))
    (throw (ex-info "unsafe identifier" {:value s})))
  (str s))

(defn- jdbc
  "Resolve a tik.store.sqlite-jdbc function at call time. It is present on
  the JVM and force-required into the native image; under babashka (no
  java.sql, no driver) the namespace cannot load, which IS the
  missing-capability answer — a clean message, not a raw throw."
  [sym]
  (or (try (requiring-resolve sym) (catch Throwable _ nil))
      (throw (ex-info (str "this store is SQLite-backed but no SQLite driver"
                           " is available on this runtime — use the native"
                           " tik binary, or a file-backed store"
                           " (`tik store migrate --to file`)")
                      {:reason :store/sqlite-unavailable}))))

(defn- query [db sql & params]
  (apply (jdbc 'tik.store.sqlite-jdbc/query) db sql params))

(defn- query-blob [db sql & params]
  (apply (jdbc 'tik.store.sqlite-jdbc/query-blob) db sql params))

(defn- exec! [db sql & params]
  (apply (jdbc 'tik.store.sqlite-jdbc/exec!) db sql params))

(defn- exec-all! [db stmts]
  ((jdbc 'tik.store.sqlite-jdbc/exec-all!) db stmts))

(defn- init! [db]
  (exec! db (str "CREATE TABLE IF NOT EXISTS events ("
                 "id TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"))
  (exec! db "CREATE INDEX IF NOT EXISTS events_ticket ON events(ticket)")
  ;; detached endorsements inline (the file store keeps them as sidecar
  ;; files): name is the sidecar filename (<id>.sig.<fpr> / <head>.witness
  ;; .<fpr>), globally unique, so it is the key; INSERT OR REPLACE keeps
  ;; put idempotent by name.
  (exec! db (str "CREATE TABLE IF NOT EXISTS sidecars ("
                 "name TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"))
  (exec! db "CREATE INDEX IF NOT EXISTS sidecars_ticket ON sidecars(ticket)")
  ;; the quarantine keeps what `quarantine!` moved out of the event set,
  ;; byte for byte, in tables no read of a ticket consults
  (exec! db (str "CREATE TABLE IF NOT EXISTS quarantine ("
                 "id TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"))
  (exec! db (str "CREATE TABLE IF NOT EXISTS quarantine_sidecars ("
                 "name TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)")))

(defn- has-quarantine?
  "Whether `db` holds the quarantine tables. A database that only a
  read-only connection has opened since tik learned to quarantine has
  none, and then holds nothing in quarantine."
  [db]
  (boolean (seq (query db "SELECT 1 FROM sqlite_master WHERE type='table' AND name='quarantine'"))))

(defn raw-rows
  "[[id hex-bytes] …] for verification: the stored bytes exactly as they
  are, so verify can recompute hash(bytes) = id without trusting this
  namespace's parsing."
  ([db] (query db "SELECT id, hex(bytes) FROM events"))
  ([db ticket-id]
   (query db "SELECT id, hex(bytes) FROM events WHERE ticket=?"
          (safe-id ticket-id))))

(defn- row->event
  "Rows are written only through append!, but a hostile or corrupted db
  can hold anything; garbage bytes fail WELL, naming the row's id."
  [[id hex]]
  (fstore/parse-event (String. ^bytes (hex->bytes hex) "UTF-8") id {:id id}))

(defn- refuse-read-only!
  "The refusal of a write to a store opened read-only."
  []
  (throw (ex-info "this store was opened read-only" {:reason :store/read-only})))

(defn- blob-dir
  "The blob directory of ticket `ticket-id` below `root`: blobs/<ticket>/."
  ^java.io.File [root ticket-id]
  (io/file root "blobs" (safe-id ticket-id)))

;; `root` is the directory holding the database, where the definitions,
;; trust inputs and blobs live; `read-only?` refuses writes to them as the
;; connection refuses writes to the database.
(defrecord SqliteStore [db root read-only?]
  p/EventStore
  (append! [_ event]
    (let [bytes (.getBytes (canonical/emit (dissoc event :event/id))
                           "UTF-8")]
      (exec! db "INSERT OR IGNORE INTO events(id,ticket,bytes) VALUES(?,?,?)"
             (safe-id (:event/id event)) (safe-id (:event/ticket event)) bytes)
      event))
  (events [_ ticket-id]
    (mapv row->event (raw-rows db ticket-id)))
  (ticket-ids [_]
    (mapv (fn [[t]]
            (try (java.util.UUID/fromString t)
                 (catch Exception e
                   (throw (ex-info "ticket column does not hold a uuid"
                                   {:reason :store/corrupt :value t}
                                   e)))))
          (query db "SELECT DISTINCT ticket FROM events")))
  (has-event? [_ ticket-id event-id]
    (boolean (seq (query db "SELECT 1 FROM events WHERE id=? AND ticket=?"
                         (safe-id event-id) (safe-id ticket-id)))))
  (event-bytes [_ _ticket-id event-id]
    (query-blob db "SELECT bytes FROM events WHERE id=?" (safe-id event-id)))
  (put-sidecar! [this ticket-id name bytes]
    (p/check-sidecar! this ticket-id name)
    (when-not (bytes? bytes)
      (throw (ex-info "stored content must be a byte array"
                      {:reason :store/malformed-bytes :value (pr-str (type bytes))})))
    ;; the primary key decides: of two writers racing on one name the
    ;; insert of exactly one lands, and the other compares what it finds
    (if (pos? (long (exec! db "INSERT OR IGNORE INTO sidecars(name,ticket,bytes) VALUES(?,?,?)"
                           name (safe-id ticket-id) bytes)))
      :stored
      (if (java.util.Arrays/equals ^bytes bytes
                                   ^bytes (query-blob db "SELECT bytes FROM sidecars WHERE name=?" name))
        :present
        (p/sidecar-exists! ticket-id name))))
  (sidecar-names [_ ticket-id]
    (mapv first (query db "SELECT name FROM sidecars WHERE ticket=?"
                       (safe-id ticket-id))))
  (read-sidecar [_ ticket-id name]
    (query-blob db "SELECT bytes FROM sidecars WHERE ticket=? AND name=?"
                (safe-id ticket-id) name))

  p/Quarantine
  (quarantine! [this ticket-id event-ids]
    (when read-only? (refuse-read-only!))
    (let [t (safe-id ticket-id)
          ids (into (sorted-set) (filter #(p/has-event? this t (safe-id %))) event-ids)
          sidecars (filterv #(contains? ids (p/sidecar-target %)) (p/sidecar-names this t))]
      (when (seq ids)
        ;; copy, then remove, in one transaction: a row leaves the event
        ;; set only together with its copy in the quarantine
        (exec-all! db (concat
                       (for [id ids]
                         ["INSERT OR IGNORE INTO quarantine(id,ticket,bytes) SELECT id,ticket,bytes FROM events WHERE id=? AND ticket=?" id t])
                       (for [n sidecars]
                         ["INSERT OR IGNORE INTO quarantine_sidecars(name,ticket,bytes) SELECT name,ticket,bytes FROM sidecars WHERE name=? AND ticket=?" n t])
                       (for [n sidecars]
                         ["DELETE FROM sidecars WHERE name=? AND ticket=?" n t])
                       (for [id ids]
                         ["DELETE FROM events WHERE id=? AND ticket=?" id t]))))
      (vec ids)))
  (quarantined-ids [_ ticket-id]
    (if (has-quarantine? db)
      (into #{} (map first) (query db "SELECT id FROM quarantine WHERE ticket=?" (safe-id ticket-id)))
      #{}))
  (quarantined-bytes [_ ticket-id event-id]
    (when (has-quarantine? db)
      (query-blob db "SELECT bytes FROM quarantine WHERE id=? AND ticket=?"
                  (safe-id event-id) (safe-id ticket-id))))

  p/Inventory
  (inventory [_]
    ;; two queries for the whole store: a connection per ticket would
    ;; cost more than the rows
    (let [add (fn [m k rows]
                (reduce (fn [m [t x]] (update-in m [t k] conj x)) m rows))
          empty-ticket {:events #{} :sidecars #{}}
          evs (query db "SELECT ticket, id FROM events")]
      (-> (zipmap (map first evs) (repeat empty-ticket))
          (add :events evs)
          (add :sidecars (query db "SELECT ticket, name FROM sidecars")))))

  p/DefinitionStore
  (put-definition! [_ hash bytes]
    (when read-only? (refuse-read-only!))
    (fstore/put-definition-file! root nil hash bytes))
  (definition-bytes [_ hash] (fstore/definition-file-bytes root hash))
  (definition-hashes [_] (fstore/definition-file-hashes root))

  p/TrustInputs
  (put-trust-input! [_ name bytes]
    (when read-only? (refuse-read-only!))
    (fstore/put-trust-file! root nil name bytes))
  (trust-input-bytes [_ name] (fstore/trust-file-bytes root name))
  (trust-input-names [_] (fstore/trust-file-names root))
  (delete-trust-input! [_ name]
    (when read-only? (refuse-read-only!))
    (fstore/delete-trust-file! root name))

  p/BlobStore
  (put-blob! [_ ticket-id hash bytes]
    (when read-only? (refuse-read-only!))
    (fstore/put-blob-file! (blob-dir root ticket-id) nil hash bytes))
  (blob-bytes [_ ticket-id hash]
    (fstore/blob-file-bytes (blob-dir root ticket-id) hash))
  (blob-hashes [_ ticket-id]
    (fstore/blob-file-hashes (blob-dir root ticket-id)))
  (delete-blob! [_ ticket-id hash]
    (when read-only? (refuse-read-only!))
    (fstore/delete-blob-file! (blob-dir root ticket-id) hash)))

(defn- root-of
  "The directory holding the database file `db-path`."
  [db-path]
  (str (.getParentFile (.getAbsoluteFile (io/file (str db-path))))))

(defn sqlite-store [db-path]
  (init! db-path)
  (->SqliteStore (str db-path) (root-of db-path) false))

(defn read-only-db
  "The database spec that opens `db-path` read-only: an SQLite URI with
  mode=ro, so the connection can neither create the file nor change it.
  java.io.File/toURI percent-encodes the path, so a `?` or `#` in a
  directory name stays part of the path."
  [db-path]
  (str (.toURI (.getAbsoluteFile (java.io.File. (str db-path)))) "?mode=ro"))

(defn read-only-store
  "A SqliteStore over an existing `db-path` that never creates a table or
  writes a row: the connection itself is read-only (read-only-db)."
  [db-path]
  (->SqliteStore (read-only-db db-path) (root-of db-path) true))

(defn sizes
  "What ticket `ticket-id` holds in `db`, as stored:
  {:events n :event-max bytes :event-total bytes
   :sidecars n :sidecar-max bytes :sidecar-total bytes}. Read before the
  rows themselves, so a caller can refuse a ticket larger than it will
  load."
  [db ticket-id]
  (let [row (fn [table]
              (let [[[n mx total]] (query db (str "SELECT count(*), coalesce(max(length(bytes)),0),"
                                                  " coalesce(sum(length(bytes)),0) FROM " table
                                                  " WHERE ticket=?")
                                          (safe-id ticket-id))]
                (mapv #(Long/parseLong (str %)) [n mx total])))
        [en emax etotal] (row "events")
        [sn smax stotal] (row "sidecars")]
    {:events en :event-max emax :event-total etotal
     :sidecars sn :sidecar-max smax :sidecar-total stotal}))
