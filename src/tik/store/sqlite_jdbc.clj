;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store.sqlite-jdbc
  "The java.sql layer for the SQLite backend, split out so tik.store.sqlite
  LOADS on every runtime — babashka has no java.sql classes at all, so an
  `(:import (java.sql …))` there breaks the whole CLI. The Xerial driver
  (declared in deps.edn, force-required into the native image by tik.main)
  provides SQLite in-process, with its bundled native library embedded in
  the binary. babashka has neither java.sql nor the driver, so
  tik.store.sqlite resolves these functions lazily and fails well when
  they cannot be loaded (bb is the dev harness; SQLite is a native
  feature).

  A database spec is the path of a database file, or the read-only URI of
  tik.store.sqlite/read-only-db.

  Reads of a path borrow from its pool. The process keeps one pool per
  canonical path, {:file-key :generation :permits :idle}: up to
  `pool-max` connections, each set to query_only and holding the
  statements it has prepared, by their SQL text. A read borrows one,
  takes all its rows and gives it back, so no thread holds two and a
  reader beyond the limit waits for a free one. A pool answers for one
  file: every borrow compares the file key of the path (device and
  inode) with the pool's, and a database that was replaced under its
  path gets a new pool with a new `generation`, the random value that
  names this process's view of one database file. A file system without
  file keys keeps nothing: a read opens for one statement, and every
  generation is new.

  Writes open by path for one statement or one transaction, with
  mode=rw: a missing database is an error and never a new empty file.
  Only `transact!` with the mode \"rwc\" creates one.

  A read-only URI opens for one statement, and nothing of it is kept.

  `close-kept!` closes a pool, and a process closes all of them when it
  exits. The only thread started here is the one the exit runs."
  (:require [clojure.java.io :as io]
            [clojure.string :as str])
  (:import (java.io File IOException)
           (java.nio.file Files LinkOption)
           (java.nio.file.attribute BasicFileAttributes)
           (java.sql Connection DriverManager PreparedStatement SQLException)
           (java.util HashMap)
           (java.util.concurrent ConcurrentLinkedQueue Semaphore)))

(set! *warn-on-reflection* true)

(def pool-max
  "How many connections of one database answer reads at once."
  8)

(defonce ^{:private true
           :doc "The pool of every database this process reads, by canonical
  path: {:file-key :generation :permits :idle}."}
  pools
  (atom {}))

(def ^:private ^:dynamic *tx*
  "nil, or inside `transact!` on this thread {:db spec :c connection}:
  every statement on that database joins the transaction."
  nil)

(defn- path?
  "Whether the spec `db` is a path, as opposed to a URI."
  [db]
  (not (str/starts-with? (str db) "file:")))

(defn- canonical
  "The canonical path of the database file `db` names."
  ^String [db]
  (.getCanonicalPath (io/file (str db))))

(defn- uri
  "The URI that opens the database file at path `db` with `mode`: \"rw\"
  for a database that must be there, \"rwc\" to create a missing one.
  java.io.File/toURI percent-encodes the path, so a `?` or `#` in a
  directory name stays part of the path."
  [db mode]
  (str (.toURI (.getAbsoluteFile (io/file (str db)))) "?mode=" mode))

(def ^:private no-options (make-array LinkOption 0))

(defn- file-key
  "What tells the file at `path` from every other file that was or will
  be at that path: the file system's key for it (device and inode where
  it has them), ::keyless where it has none, ::absent without a file."
  [^String path]
  (try (or (.fileKey (Files/readAttributes (.toPath (File. path)) BasicFileAttributes
                                           ^"[Ljava.nio.file.LinkOption;" no-options))
           ::keyless)
       (catch IOException _ ::absent)))

(defn- failure
  "The data-carrying ex-info of the SQLException `e`. A missing driver is
  a distinct missing-capability message; anything else is a db error."
  [^SQLException e]
  (if (re-find #"(?i)no suitable driver" (str (.getMessage e)))
    (ex-info (str "this store is SQLite-backed but no SQLite driver"
                  " is available on this runtime — use the native"
                  " tik binary, or a file-backed store"
                  " (`tik store migrate --to file`)")
             {:reason :store/sqlite-unavailable} e)
    (ex-info (str "SQLite error: " (.getMessage e))
             {:reason :store/error} e)))

(defn- connect
  "A new connection to the SQLite spec `spec`. Every connection of the
  process is opened here."
  ^Connection [spec]
  (DriverManager/getConnection (str "jdbc:sqlite:" spec)))

(defn- statement!
  "Run `sql`, which takes no parameter and answers no row, on `c`."
  [^Connection c ^String sql]
  (with-open [st (.createStatement c)]
    (.execute st sql)))

(defn- reader
  "A new connection that reads the database at path `db`, with its empty
  statement cache. It is opened as a writer would open it and then set
  to query_only, since a connection opened read-only would make the
  shared memory of a database in WAL mode read-only for the writers of
  this process too."
  [db]
  (let [c (connect (uri db "rw"))]
    (try
      (statement! c "PRAGMA query_only=1")
      {:c c :stmts (HashMap.)}
      (catch Throwable t
        (.close c)
        (throw t)))))

(defn- close-conn!
  "Close connection `conn` and its statements, whatever state it is in."
  [{:keys [^Connection c]}]
  (try (.close c) (catch SQLException _ nil)))

(defn- drain!
  "Close the idle connections of `pool`. A read under way finishes on
  the connection it borrowed, which closes when it comes back."
  [{:keys [^ConcurrentLinkedQueue idle]}]
  (loop []
    (when-let [conn (.poll idle)]
      (close-conn! conn)
      (recur))))

(defn close-kept!
  "Close the pool of the database at path `db`, or with no argument
  every pool. The next read opens it again, under a new generation."
  ([]
   (let [[before _] (reset-vals! pools {})]
     (run! drain! (vals before))
     nil))
  ([db]
   (let [k (canonical db)
         [before _] (swap-vals! pools dissoc k)]
     (some-> (get before k) drain!)
     nil)))

(defonce ^{:private true
           :doc "Registers, at the first pool of the process, that its exit
  closes every pool. A delay, so that an image built ahead of time
  registers the hook when it runs and never while it is built."}
  close-on-exit
  (delay (.addShutdownHook (Runtime/getRuntime) (Thread. ^Runnable close-kept! "tik-sqlite-close"))
         true))

(defn- random-id
  "A random value no other draw of this process or another repeats."
  []
  (str/replace (str (random-uuid)) "-" ""))

(defn- sweep!
  "Close every pool whose file is no longer the one at its path, so the
  pools of databases that were deleted do not keep their files open."
  []
  (doseq [[k pool] @pools
          :when (not= (:file-key pool) (file-key k))]
    (let [[before _] (swap-vals! pools #(if (identical? pool (get % k)) (dissoc % k) %))]
      (when (identical? pool (get before k))
        (drain! pool)))))

(defn- pool-of
  "The pool of the database at path `db`: the kept one while its file is
  the one at the path, else a new one with a new generation. nil on a
  file system without file keys. A path without a file has no pool."
  [db]
  (let [k (canonical db)
        fk (file-key k)
        held (get @pools k)]
    (cond
      (= ::keyless fk) nil
      (= ::absent fk) (throw (ex-info (str "SQLite error: no database at " k)
                                      {:reason :store/error}))
      (and held (= fk (:file-key held))) held
      :else
      (let [_ @close-on-exit
            _ (sweep!)
            fresh {:file-key fk
                   :generation (random-id)
                   :permits (Semaphore. (int pool-max))
                   :idle (ConcurrentLinkedQueue.)}
            [before after] (swap-vals! pools
                                       (fn [m]
                                         (let [h (get m k)]
                                           (if (and h (= fk (:file-key h))) m (assoc m k fresh)))))]
        (when (identical? fresh (get after k))
          (some-> (get before k) drain!))
        (get after k)))))

(defn generation
  "The generation of the database at path `db`: a random value that
  stays the same while this process keeps one pool for one file at that
  path, and is drawn anew for a file that replaced it, after
  `close-kept!`, and on a file system without file keys at every call."
  [db]
  (if-let [pool (pool-of db)]
    (:generation pool)
    (random-id)))

(defn- give-back!
  "Return `conn` to `pool` of the database at canonical path `k`, or
  close it when the pool is no longer the one kept."
  [k {:keys [^ConcurrentLinkedQueue idle] :as pool} conn]
  (if (identical? pool (get @pools k))
    (do (.offer idle conn)
        ;; the pool may have been closed between the look and the offer
        (when-not (identical? pool (get @pools k))
          (drain! pool)))
    (close-conn! conn)))

(defn- borrow
  "[generation (f conn)] with a connection that reads the database at
  path `db`, borrowed from its pool for the call. A connection a
  statement failed on is closed instead of kept."
  [db f]
  (if-let [{:keys [^Semaphore permits ^ConcurrentLinkedQueue idle] :as pool} (pool-of db)]
    (do
      (.acquireUninterruptibly permits)
      (try
        (let [conn (or (.poll idle) (reader db))]
          (try
            (let [r (f conn)]
              (give-back! (canonical db) pool conn)
              [(:generation pool) r])
            (catch Throwable t
              (close-conn! conn)
              (throw t))))
        (finally (.release permits))))
    (let [conn (reader db)]
      (try [(random-id) (f conn)]
           (finally (close-conn! conn))))))

(defn- reading
  "[generation (f conn)] with a connection that reads `db`: the
  transaction's inside `transact!`, one of the pool for a path, and one
  opened for the call for a read-only URI. The generation is nil where
  no pool answered."
  [db f]
  (try
    (cond
      (= (str db) (:db *tx*)) [nil (f {:c (:c *tx*)})]
      (path? db) (borrow db f)
      :else (with-open [c (connect db)]
              [nil (f {:c c})]))
    (catch SQLException e
      (throw (failure e)))))

(defn- writing
  "(f connection) with a connection that writes the database at `db`:
  the transaction's inside `transact!`, else one opened for the call
  with `mode` (`uri`). Every SQLException becomes a data-carrying
  ex-info."
  [db mode f]
  (try
    (if (= (str db) (:db *tx*))
      (f (:c *tx*))
      (with-open [c (connect (if (path? db) (uri db mode) db))]
        (f c)))
    (catch SQLException e
      (throw (failure e)))))

(defn- bind! [^PreparedStatement ps params]
  (doseq [[i v] (map-indexed vector params)]
    (if (bytes? v)
      (.setBytes ps (int (inc i)) ^bytes v)
      (.setString ps (int (inc i)) (str v)))))

(defn- with-statement
  "Call `f` with the statement `sql` of connection `conn`, its `params`
  bound: the kept one of a pooled connection, prepared at its first use,
  else one prepared for the call."
  [{:keys [^Connection c ^HashMap stmts]} ^String sql params f]
  (if stmts
    (let [^PreparedStatement ps (or (.get stmts sql)
                                    (let [ps (.prepareStatement c sql)]
                                      (.put stmts sql ps)
                                      ps))]
      (bind! ps params)
      (f ps))
    (with-open [ps (.prepareStatement c sql)]
      (bind! ps params)
      (f ps))))

(defn- rows
  "Every row `ps` answers, as vectors of string columns."
  [^PreparedStatement ps]
  (with-open [rs (.executeQuery ps)]
    (let [n (.getColumnCount (.getMetaData rs))]
      (loop [rows []]
        (if (.next rs)
          (recur (conj rows (mapv #(.getString rs (int %))
                                  (range 1 (inc n)))))
          rows)))))

(defn query-generation
  "[generation rows] of a SELECT: `query`, with the generation of the
  pool whose connection answered, so a caller ties what it read to one
  database file. The generation is nil inside `transact!` and for a
  read-only URI."
  [db sql & params]
  (reading db (fn [conn] (with-statement conn sql params rows))))

(defn query
  "Run a SELECT, returning rows as vectors of string columns — the shape
  every caller already parses (hex bytes, uuids, fixed-charset ids)."
  [db sql & params]
  (second (reading db (fn [conn] (with-statement conn sql params rows)))))

(defn query-blob
  "The first BLOB column of the first row as a byte-array, or nil — for
  raw event/sidecar bytes, which .getString would mangle."
  [db sql & params]
  (second (reading db
                   (fn [conn]
                     (with-statement conn sql params
                       (fn [^PreparedStatement ps]
                         (with-open [rs (.executeQuery ps)]
                           (when (.next rs) (.getBytes rs (int 1))))))))))

(defn exec!
  "Run one DDL/DML statement with bound params on the database at `db`,
  which must be there, and answer its update count."
  [db sql & params]
  (writing db "rw"
           (fn [^Connection c]
             (with-open [ps (.prepareStatement c ^String sql)]
               (bind! ps params)
               (.executeUpdate ps)))))

(defn transact!
  "Call `f` inside one transaction on `db`, which holds the write lock
  from its start (BEGIN IMMEDIATE): every statement `f` runs on `db`
  through this namespace, reads included, takes effect together or not
  at all. `mode` is \"rw\" for a database that must be there, the
  default, or \"rwc\" to create a missing one. A `transact!` inside one
  joins it."
  ([db f] (transact! db "rw" f))
  ([db mode f]
   (if (= (str db) (:db *tx*))
     (f)
     (writing db mode
              (fn [^Connection c]
                (statement! c "BEGIN IMMEDIATE")
                (try
                  (let [r (binding [*tx* {:db (str db) :c c}] (f))]
                    (statement! c "COMMIT")
                    r)
                  (catch Throwable t
                    (try (statement! c "ROLLBACK") (catch SQLException _ nil))
                    (throw t))))))))

(defn exec-all!
  "Run the statements `stmts`, each [sql & params], in one transaction:
  every one takes effect or none does. Answers the update counts."
  [db stmts]
  (transact! db #(mapv (fn [[sql & params]] (apply exec! db sql params)) stmts)))
