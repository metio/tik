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

  A writable store reads through the connections the process keeps for
  its database (tik.store.sqlite-jdbc), so a server pays for opening it
  once, and writes by opening the path, which must hold a database:
  only `sqlite-store` creates one, and every other caller opens with
  `existing-store`. A read-only store opens for each statement and
  changes nothing.

  Which tickets changed is answered from ticket_heads_v1 (p/Changes):
  triggers on events and sidecars give a ticket the next number of the
  whole store with every row it gains or loses, so an append, a
  sidecar, a quarantine and any other writer of the database count
  alike, and a reader asks for the tickets numbered after the cursor it
  holds instead of reading every ticket. `ensure!` compares what
  sqlite_master holds with what is expected, once per process and
  database file, and creates and fills what is missing in one
  transaction; a read-only store, a database this process may not
  write, and one on a file system without file keys answer from the
  inventory instead.

  Definitions, trust inputs and blobs stay files below the directory
  that holds the database, laid out as the CLI reads them there:
  processes/by-hash/<hash>.edn, the trust files at the root, and
  blobs/<ticket>/<hash>, since a tickets/ directory beside tik.db would make
  the store's shape ambiguous.

  The file store remains the auditor-grade interchange format
  (sha256sum(file) = filename needs files); `tik export` materializes
  any store as one."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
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

(defn- query-generation [db sql & params]
  (apply (jdbc 'tik.store.sqlite-jdbc/query-generation) db sql params))

(defn- query-blob [db sql & params]
  (apply (jdbc 'tik.store.sqlite-jdbc/query-blob) db sql params))

(defn- exec! [db sql & params]
  (apply (jdbc 'tik.store.sqlite-jdbc/exec!) db sql params))

(defn- exec-all! [db stmts]
  ((jdbc 'tik.store.sqlite-jdbc/exec-all!) db stmts))

(defn- transact! [db mode f]
  ((jdbc 'tik.store.sqlite-jdbc/transact!) db mode f))

(def ^:private base-schema
  "[name statement] of the tables and indexes that hold a store's events,
  sidecars and quarantine. `ensure!` creates the ones a database lacks
  and leaves the others as they are."
  [["events" (str "CREATE TABLE IF NOT EXISTS events ("
                  "id TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)")]
   ["events_ticket" "CREATE INDEX IF NOT EXISTS events_ticket ON events(ticket)"]
   ;; detached endorsements inline (the file store keeps them as sidecar
   ;; files): name is the sidecar filename (<id>.sig.<fpr> / <head>.witness
   ;; .<fpr>), globally unique, so it is the key
   ["sidecars" (str "CREATE TABLE IF NOT EXISTS sidecars ("
                    "name TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)")]
   ["sidecars_ticket" "CREATE INDEX IF NOT EXISTS sidecars_ticket ON sidecars(ticket)"]
   ;; the quarantine keeps what `quarantine!` moved out of the event set,
   ;; byte for byte, in tables no read of a ticket consults
   ["quarantine" (str "CREATE TABLE IF NOT EXISTS quarantine ("
                      "id TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)")]
   ["quarantine_sidecars" (str "CREATE TABLE IF NOT EXISTS quarantine_sidecars ("
                               "name TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)")]])

(defn- heads-trigger
  "[name statement] of the trigger that numbers the ticket of a row
  `table` gains (`event` \"INSERT\") or loses (\"DELETE\")."
  [table event]
  (let [trigger (str "ticket_heads_v1_" table "_" (str/lower-case event))]
    [trigger
     (str "CREATE TRIGGER " trigger " AFTER " event " ON " table " BEGIN "
          (if (= "INSERT" event)
            (str "INSERT INTO ticket_heads_v1 VALUES (NEW.ticket,"
                 " (SELECT coalesce(max(change),0)+1 FROM ticket_heads_v1))"
                 " ON CONFLICT(ticket) DO UPDATE SET change = excluded.change;")
            (str "UPDATE ticket_heads_v1 SET change ="
                 " (SELECT max(change)+1 FROM ticket_heads_v1) WHERE ticket = OLD.ticket;"))
          " END")]))

(def ^:private heads-schema
  "[type name statement] of everything that numbers the changes of a
  database, each statement in the text SQLite keeps for it in
  sqlite_master, which is how `ensure!` tells a complete set from one
  that lacks a part or holds a different one.

  ticket_heads_v1 gives every ticket that ever held an event or a
  sidecar the number of its latest change. The four triggers take the
  next number of the whole store inside the statement that inserts or
  deletes a row of events or sidecars, whoever runs it, and a write that
  rolls back takes its number back with it. Rows are never deleted, so
  the highest number only rises. ticket_heads_v1_id holds one random id,
  drawn whenever the table is filled, which tells its numbers from those
  of an earlier filling. Another layout takes another name (_v2), so two
  versions of tik never rewrite each other's triggers."
  (into [["table" "ticket_heads_v1"
          (str "CREATE TABLE ticket_heads_v1 ("
               "ticket TEXT PRIMARY KEY, change INTEGER NOT NULL) WITHOUT ROWID")]
         ["index" "ticket_heads_v1_change"
          "CREATE UNIQUE INDEX ticket_heads_v1_change ON ticket_heads_v1(change)"]
         ["table" "ticket_heads_v1_id" "CREATE TABLE ticket_heads_v1_id (id TEXT NOT NULL)"]]
        (for [table ["events" "sidecars"]
              event ["INSERT" "DELETE"]]
          (into ["trigger"] (heads-trigger table event)))))

(defn- found
  "{name statement} of every table, index and trigger `db` holds."
  [db]
  (into {} (map (fn [[name sql]] [name sql]))
        (query db "SELECT name, sql FROM sqlite_master WHERE type IN ('table','index','trigger')")))

(defn- base? [held]
  (every? #(contains? held (first %)) base-schema))

(defn- heads? [held]
  (every? (fn [[_ name sql]] (= sql (get held name))) heads-schema))

(defn- random-id []
  (str/replace (str (random-uuid)) "-" ""))

(defn- fill-heads!
  "Create everything of `heads-schema` in `db` anew, with a number for
  every ticket the database holds a row of and a new id, dropping what
  `held` shows of an earlier set. Run inside one transaction, so no
  write falls between the numbering and the first trigger."
  [db held]
  (doseq [[type name] (reverse heads-schema)
          :when (contains? held name)]
    (exec! db (str "DROP " (str/upper-case type) " IF EXISTS " name)))
  (doseq [[_ _ sql] heads-schema]
    (exec! db sql))
  (exec! db (str "INSERT INTO ticket_heads_v1 SELECT ticket, row_number() OVER (ORDER BY ticket)"
                 " FROM (SELECT ticket FROM events UNION SELECT ticket FROM sidecars)"))
  (exec! db "INSERT INTO ticket_heads_v1_id VALUES (?)" (random-id)))

(defn- ensure!
  "Make the database at path `db` hold what tik expects, and answer
  {:base? :heads?}: whether it holds every table of `base-schema`, and
  everything of `heads-schema` in the expected text.

  One read of sqlite_master decides, and a database that holds all of
  it is not written. Otherwise one transaction, which holds the write
  lock from its start, looks again and creates what is missing; when
  any part of the heads is missing or different it drops all of them and
  fills them again (`fill-heads!`). Two processes that open at once
  therefore fill once, and a failure leaves the database as it was.
  Tables, indexes and triggers tik does not know are left alone.

  `create?` makes a missing database; without it a missing one is an
  error. A database this process may not write stays as it is, and the
  answer says what it lacks."
  [db create?]
  (let [state (fn [held] {:base? (base? held) :heads? (heads? held)})
        held (if (and create? (not (.isFile (io/file db)))) {} (found db))]
    (if (and (base? held) (heads? held))
      (state held)
      (try
        (transact! db (if create? "rwc" "rw")
                   (fn []
                     (let [held (found db)]
                       (doseq [[name sql] base-schema
                               :when (not (contains? held name))]
                         (exec! db sql))
                       (when-not (heads? held)
                         (fill-heads! db held))
                       {:base? true :heads? true})))
        (catch clojure.lang.ExceptionInfo e
          (if (and (.isFile (io/file db))
                   (re-find #"(?i)readonly|unable to open" (str (ex-message e))))
            (state held)
            (throw e)))))))

(defonce ^{:private true
           :doc "What `ensure!` answered for each database path this
  process opened, with the :generation it answered for."}
  ensured
  (atom {}))

(defn- ensured-state
  "{:base? :heads? :generation} of the database at path `db`, from
  `ensure!` run once per generation: once for a database this process
  keeps a pool for, and again when the file was replaced under its
  path. Without file keys there is no generation, and `ensure!` runs at
  every call."
  ([db] (ensured-state db false))
  ([db create?]
   (let [generation (when (.isFile (io/file db))
                      ((jdbc 'tik.store.sqlite-jdbc/generation) db))
         held (get @ensured db)]
     (if (and generation (= generation (:generation held)))
       held
       (let [state (ensure! db create?)
             state (assoc state :generation (or generation ((jdbc 'tik.store.sqlite-jdbc/generation) db)))]
         (swap! ensured assoc db state)
         state)))))

(defn close-kept!
  "Close the connections this process keeps to the database at path
  `db`. A caller that moves or deletes the file closes it first; the
  next use opens it again."
  [db]
  (swap! ensured dissoc (str db))
  ((jdbc 'tik.store.sqlite-jdbc/close-kept!) db))

(defn- read-only-spec?
  "Whether `db` is the URI of `read-only-db` and not a path."
  [db]
  (str/starts-with? (str db) "file:"))

(defn- live
  "`db`, after `ensure!` ran for the file now at its path. A read-only
  spec is answered as it is: such a database is never changed."
  [db]
  (when-not (read-only-spec? db)
    (ensured-state db))
  db)

(defn- has-quarantine?
  "Whether `db` holds the quarantine tables. A database that only a
  read-only connection has opened since tik learned to quarantine has
  none, and then holds nothing in quarantine."
  [db]
  (or (and (not (read-only-spec? db)) (:base? (ensured-state db)))
      (boolean (seq (query db "SELECT 1 FROM sqlite_master WHERE type='table' AND name='quarantine'")))))

(defn- numbered?
  "Whether the numbers of `db` answer what changed: a path whose
  database holds everything of `heads-schema` and has a generation,
  without which a token could outlive its file. A read-only spec answers
  no, as its database may lack the tables and is never given them."
  [db]
  (and (not (read-only-spec? db))
       (let [{:keys [heads? generation]} (ensured-state db)]
         (and heads? (some? generation)))))

(defn- token
  "The change token, and the cursor, of number `n` in the filling
  `table-id` as the pool of `generation` read it."
  [generation table-id n]
  (str generation "." table-id "." n))

(defn- parse-cursor
  "[generation table-id number] of the cursor `c`, or nil."
  [c]
  (when-let [[_ g id n] (and (string? c) (re-matches #"([0-9a-f]{32})\.([0-9a-f]{32})\.([0-9]{1,18})" c))]
    [g id (parse-long n)]))

(defn- changes-after
  "[generation table-id highest rows] from one statement, so from one
  state of `db`: the id of the filling, the highest number given, and
  [ticket number holds-an-event] for every ticket numbered after `n`."
  [db n]
  (let [[generation rows]
        (query-generation
         db
         (str "SELECT NULL, coalesce(max(change),0), NULL, (SELECT id FROM ticket_heads_v1_id)"
              " FROM ticket_heads_v1"
              " UNION ALL"
              " SELECT h.ticket, h.change,"
              " EXISTS (SELECT 1 FROM events e WHERE e.ticket = h.ticket), NULL"
              " FROM ticket_heads_v1 h WHERE h.change > ?")
         n)
        [[_ highest _ table-id]] (filter (comp nil? first) rows)]
    [generation table-id (parse-long highest) (filter first rows)]))

(defn- numbered-changes
  "p/changes-since of a database that numbers its changes. A cursor of
  another generation or another filling is unknown and answers whole.
  One above the highest number comes from a database that was put back
  to an earlier state under this pool, so the pool is closed and the
  whole answer carries a new generation, which no token kept from
  before matches."
  [db cursor]
  (let [[c-generation c-id c-n] (parse-cursor cursor)
        answer (fn [whole? [generation table-id highest rows]]
                 {:cursor (token generation table-id highest)
                  :whole? whole?
                  :tokens (into {} (map (fn [[t n event?]]
                                          [t (when (= "1" event?) (token generation table-id n))]))
                                rows)})
        [generation table-id highest :as since] (changes-after db (or c-n 0))]
    (cond
      (nil? c-n) (answer true since)
      (not (and (= generation c-generation) (= table-id c-id))) (answer true (changes-after db 0))
      (> (long c-n) (long highest)) (do (close-kept! db)
                                        (ensured-state db)
                                        (answer true (changes-after db 0)))
      :else (answer false since))))

(defn- numbered-token
  "p/change-token of ticket `t` of a database that numbers its changes."
  [db t]
  (let [[generation [[table-id n event?]]]
        (query-generation
         db
         (str "SELECT (SELECT id FROM ticket_heads_v1_id),"
              " (SELECT change FROM ticket_heads_v1 WHERE ticket = ?1),"
              " EXISTS (SELECT 1 FROM events WHERE ticket = ?1)")
         t)]
    (when (and n (= "1" event?))
      (token generation table-id n))))

(defn- ticket-uuid
  "The ticket id of a row whose first column is a ticket."
  [[t]]
  (try (java.util.UUID/fromString t)
       (catch Exception e
         (throw (ex-info "ticket column does not hold a uuid"
                         {:reason :store/corrupt :value t}
                         e)))))

(defn raw-rows
  "[[id hex-bytes] …] for verification: the stored bytes exactly as they
  are, so verify can recompute hash(bytes) = id without trusting this
  namespace's parsing."
  ([db] (query (live db) "SELECT id, hex(bytes) FROM events"))
  ([db ticket-id]
   (query (live db) "SELECT id, hex(bytes) FROM events WHERE ticket=?"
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
      (exec! (live db) "INSERT OR IGNORE INTO events(id,ticket,bytes) VALUES(?,?,?)"
             (safe-id (:event/id event)) (safe-id (:event/ticket event)) bytes)
      event))
  (events [_ ticket-id]
    (mapv row->event (raw-rows db ticket-id)))
  (ticket-ids [_]
    (mapv ticket-uuid (query (live db) "SELECT DISTINCT ticket FROM events")))
  (has-event? [_ ticket-id event-id]
    (boolean (seq (query (live db) "SELECT 1 FROM events WHERE id=? AND ticket=?"
                         (safe-id event-id) (safe-id ticket-id)))))
  (event-bytes [_ _ticket-id event-id]
    (query-blob (live db) "SELECT bytes FROM events WHERE id=?" (safe-id event-id)))
  (put-sidecar! [this ticket-id name bytes]
    (p/check-sidecar! this ticket-id name)
    (when-not (bytes? bytes)
      (throw (ex-info "stored content must be a byte array"
                      {:reason :store/malformed-bytes :value (pr-str (type bytes))})))
    ;; the primary key decides: of two writers racing on one name the
    ;; insert of exactly one lands, and the other compares what it finds
    (if (pos? (long (exec! (live db) "INSERT OR IGNORE INTO sidecars(name,ticket,bytes) VALUES(?,?,?)"
                           name (safe-id ticket-id) bytes)))
      :stored
      (if (java.util.Arrays/equals ^bytes bytes
                                   ^bytes (query-blob db "SELECT bytes FROM sidecars WHERE name=?" name))
        :present
        (p/sidecar-exists! ticket-id name))))
  (sidecar-names [_ ticket-id]
    (mapv first (query (live db) "SELECT name FROM sidecars WHERE ticket=?"
                       (safe-id ticket-id))))
  (read-sidecar [_ ticket-id name]
    (query-blob (live db) "SELECT bytes FROM sidecars WHERE ticket=? AND name=?"
                (safe-id ticket-id) name))

  p/TicketLookup
  (ticket-ids-with-prefix [_ prefix]
    ;; a range of the index on events(ticket): `~` sorts after every
    ;; character of a ticket id
    (let [prefix (str prefix)]
      (into [] (comp (filter #(str/starts-with? (first %) prefix)) (map ticket-uuid))
            (query (live db) "SELECT DISTINCT ticket FROM events WHERE ticket >= ? AND ticket < ?"
                   prefix (str prefix "~")))))

  p/Changes
  (changes-since [this cursor]
    (if (numbered? db)
      (numbered-changes db cursor)
      (p/inventory-changes this)))
  (change-token [this ticket-id]
    (let [t (safe-id ticket-id)]
      (if (numbered? db)
        (numbered-token db t)
        (p/names-token {:events (map first (query db "SELECT id FROM events WHERE ticket=?" t))
                        :sidecars (p/sidecar-names this t)}))))

  p/Quarantine
  (quarantine! [this ticket-id event-ids]
    (when read-only? (refuse-read-only!))
    (let [t (safe-id ticket-id)
          ids (into (sorted-set) (filter #(p/has-event? this t (safe-id %))) event-ids)
          sidecars (filterv #(contains? ids (p/sidecar-target %)) (p/sidecar-names this t))]
      (when (seq ids)
        ;; copy, then remove, in one transaction: a row leaves the event
        ;; set only together with its copy in the quarantine
        (exec-all! (live db) (concat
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
    ;; two queries for the whole store: a query per ticket would cost
    ;; more than the rows
    (let [add (fn [m k rows]
                (reduce (fn [m [t x]] (update-in m [t k] conj x)) m rows))
          empty-ticket {:events #{} :sidecars #{}}
          evs (query (live db) "SELECT ticket, id FROM events")]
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

(defn sqlite-store
  "The store of the database at `db-path`, which is created when it is
  missing: for `tik init --sqlite`, the destination of a migration and
  tests. Every other caller opens with `existing-store`."
  [db-path]
  (ensured-state (str db-path) true)
  (->SqliteStore (str db-path) (root-of db-path) false))

(defn existing-store
  "The store of the database at `db-path`, which must be there: a path
  whose database is gone refuses with a SQLite error and leaves no new,
  empty file behind."
  [db-path]
  (ensured-state (str db-path))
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
