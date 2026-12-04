;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pimdir-store
  "A pimdir store (pimdir STORAGE.md, storage-v1.0.0) read the way its
  reader profile allows and nothing more: `pimdir.db` opened read-only
  with `trusted_schema` off, no lock taken on `owner.lock` or
  `objects.lock`, nothing written under the store, `local/` and
  `quarantine/` never read, and every body checked against its BLAKE3
  name before anybody parses it.

  JVM and native image only: babashka has neither java.sql nor the
  Xerial driver nor commons-codec, so tik.bridge-pimdir reaches this
  namespace lazily and says so under bb."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.pimdir :as pimdir])
  (:import (java.io File)
           (java.nio ByteBuffer)
           (java.nio.channels SeekableByteChannel)
           (java.nio.file Files LinkOption NoSuchFileException OpenOption Path StandardOpenOption)
           (java.nio.file.attribute BasicFileAttributes PosixFilePermission)
           (java.sql Connection PreparedStatement ResultSet SQLException)
           (org.apache.commons.codec.binary Base32)
           (org.apache.commons.codec.digest Blake3)
           (org.sqlite SQLiteConfig)))

(set! *warn-on-reflection* true)

(def ^:private no-follow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))

(defn blake3-name
  "The name a body is stored under: its BLAKE3 digest at the default
  32-byte length, in RFC 4648 §6 base32, lowercased and unpadded (§5)."
  ^String [^bytes body]
  (let [digest (-> (Blake3/initHash) (.update body) (.doFinalize 32))]
    (-> (.encodeAsString (Base32.) digest)
        (str/replace "=" "")
        (str/lower-case))))

;; ---------------------------------------------------------------- opening

(def ^:private shared-bits
  #{PosixFilePermission/GROUP_READ PosixFilePermission/GROUP_WRITE
    PosixFilePermission/OTHERS_READ PosixFilePermission/OTHERS_WRITE})

(defn- shared-mode?
  "Whether `p` is readable or writable by its group or by others, read
  without following a link. nil where the filesystem has no POSIX modes."
  [^Path p]
  (try
    (boolean (some shared-bits (Files/getPosixFilePermissions p no-follow)))
    (catch UnsupportedOperationException _ nil)))

(defn open-problem
  "Why the store at `root` is not opened, or nil: its directory and
  `pimdir.db` must exist as a directory and a regular file, neither a
  link, and neither readable nor writable by another user (§18)."
  [root]
  (let [dir (.toPath (io/file root))
        db (.resolve dir "pimdir.db")]
    (cond
      (not (Files/isDirectory dir no-follow))
      (str "no pimdir store at " root ": not a directory (a link is not followed)")

      (not (Files/isRegularFile db no-follow))
      (str "no pimdir store at " root ": pimdir.db is missing or not a regular file")

      (shared-mode? dir)
      (str "refusing the pimdir store at " root ": its directory is readable or writable by other users (chmod 700)")

      (shared-mode? db)
      (str "refusing the pimdir store at " root ": pimdir.db is readable or writable by other users (chmod 600)"))))

(defn open
  "A read-only connection to the store's `pimdir.db`, with a busy timeout
  so an owner's write delays a read rather than failing it (§4.1), and
  `trusted_schema` off and `query_only` on, so neither a crafted trigger
  nor a mistake of ours can run a write through it (§18). Opened
  read-only, SQLite creates no file beside the database. Throws ex-info
  with the store's problem."
  ^Connection [root]
  (when-let [p (open-problem root)]
    (throw (ex-info p {:reason :pimdir/unopenable})))
  (let [cfg (doto (SQLiteConfig.)
              (.setReadOnly true)
              (.setBusyTimeout 5000))
        url (str "jdbc:sqlite:" (io/file root "pimdir.db"))]
    (try
      (let [c (.createConnection cfg url)]
        (with-open [st (.createStatement c)]
          (.execute st "PRAGMA trusted_schema = OFF")
          (.execute st "PRAGMA query_only = ON"))
        c)
      (catch SQLException e
        (throw (ex-info (str "cannot open the pimdir store at " root ": " (.getMessage e))
                        {:reason :pimdir/unopenable} e))))))

(defn- rows
  "Run `sql` with `params` on `c` and return its rows as maps of column
  keywords, each value as JDBC hands it."
  [^Connection c ^String sql params]
  (with-open [^PreparedStatement ps (.prepareStatement c sql)]
    (doseq [[i v] (map-indexed vector params)]
      (.setObject ps (int (inc i)) v))
    (with-open [^ResultSet rs (.executeQuery ps)]
      (let [md (.getMetaData rs)
            cols (mapv #(keyword (.getColumnLabel md (int %))) (range 1 (inc (.getColumnCount md))))]
        (loop [out []]
          (if (.next rs)
            (recur (conj out (into {} (map-indexed (fn [i k] [k (.getObject rs (int (inc i)))]) cols))))
            out))))))

(defn- long-values
  "`m` with every Integer value widened to a Long, the type the pure
  judgements compare."
  [m]
  (update-vals m #(if (instance? Integer %) (long %) %)))

(defn read-meta
  "The `store_meta` row (read with `*`, the one statement §4.2 allows to,
  so a later version's columns cannot break it) and `PRAGMA
  user_version`, as [meta user-version]. A store without a `store_meta`
  table is not a pimdir store."
  [^Connection c]
  (let [user-version (some-> (first (rows c "PRAGMA user_version" [])) vals first long)
        meta (try (first (rows c "SELECT * FROM store_meta WHERE id = 1" []))
                  (catch SQLException e
                    (throw (ex-info (str "not a pimdir store: " (.getMessage e))
                                    {:reason :pimdir/not-a-store} e))))]
    [(some-> meta long-values) user-version]))

(defn data-version
  "`PRAGMA data_version` of this connection, which changes when another
  connection commits (§14.1)."
  [^Connection c]
  (long (val (ffirst (rows c "PRAGMA data_version" [])))))

(defn db-key
  "The identity of the file at `pimdir.db` now, so a watch notices a
  restore that replaced it under an open connection."
  [root]
  (try
    (.fileKey (Files/readAttributes (.toPath (io/file root "pimdir.db")) BasicFileAttributes ^"[Ljava.nio.file.LinkOption;" no-follow))
    (catch Exception _ nil)))

;; ---------------------------------------------------------------- reading

(defn- collection-problems
  "Why an explicitly configured collection cannot be read: it must
  exist, hold mail and belong to the configured account (no account:
  none)."
  [^Connection c account ids]
  (let [found (if (seq ids)
                (into {} (map (juxt :id identity))
                      (rows c (str "SELECT id, account, kind FROM collections WHERE id IN ("
                                   (str/join ", " (repeat (count ids) "?")) ")")
                            ids))
                {})]
    (vec
     (for [id ids
           :let [{:keys [kind] :as row} (get found id)]
           :when (or (nil? row) (not= "message/rfc822" kind) (not= account (:account row)))]
       (cond
         (nil? row) (str "collection " (pr-str id) " is not in the store (renamed or deleted?)")
         (not= "message/rfc822" kind) (str "collection " (pr-str id) " holds " (pr-str kind) ", not mail")
         :else (str "collection " (pr-str id) " belongs to account " (pr-str (:account row))
                    ", not " (pr-str account)))))))

(defn- account-collections
  "Every collection {:id :kind} of `account`, or of no account when it is
  nil: the only collections a pattern is matched against."
  [^Connection c account]
  (if (some? account)
    (rows c "SELECT id, kind FROM collections WHERE account = ? ORDER BY id" [account])
    (rows c "SELECT id, kind FROM collections WHERE account IS NULL ORDER BY id" [])))

(defn snapshot
  "Read, inside one read transaction (one WAL snapshot), the store's
  `store_meta`, the configured collections and the items a sweep looks
  at: live (`deleted` 0, not retained), holding a body, dated at or
  after `since` or undated (§13), stamped at most the last stamp drawn,
  in stamp order. Items of the plan's `:known` collections are read
  above its `:after`, items of its `:new` collections from the start.

  `judge` is the pure judgement of the meta row, so a refused store is
  read no further than `store_meta`; `resolve-of` turns the configured
  entries and the account's collections into {:ids :unmatched}
  (tik.pimdir/resolve-collections); `plan-of` turns the meta row and the
  resolved ids into the sweep's plan (tik.pimdir/plan). Returns {:meta
  :plan :items :unmatched}, or {:meta :refusal} or {:meta :problems}
  with no items."
  [^Connection c {:keys [account collections since]} judge resolve-of plan-of]
  (.setAutoCommit c false)
  (try
    (let [[meta user-version] (read-meta c)
          refused (if meta
                    (judge meta user-version)
                    {:reason :pimdir/not-a-store :message "not a pimdir store: store_meta holds no row"})]
      (if refused
        {:meta meta :refusal refused}
        (let [problems (collection-problems c account (pimdir/explicit-ids collections))]
          (if (seq problems)
            {:meta meta :problems problems}
            (let [{:keys [ids unmatched]} (resolve-of collections (account-collections c account))
                  {known :known fresh :new :as plan} (plan-of meta ids)
                  after (:after plan)
                  marks (fn [xs] (str/join ", " (repeat (count xs) "?")))
                  clauses (cond-> []
                            (and (seq known) after) (conj (str "(i.collection IN (" (marks known) ") AND i.changed > ?)"))
                            (seq fresh) (conj (str "i.collection IN (" (marks fresh) ")")))
                  params (cond-> []
                           (and (seq known) after) (-> (into known) (conj after))
                           (seq fresh) (into fresh))]
              {:meta meta
               :plan plan
               :unmatched unmatched
               :items (if (empty? clauses)
                        []
                        (mapv long-values
                              (rows c (str "SELECT i.collection AS collection, i.seq AS seq, i.changed AS changed,"
                                           " o.hash AS hash, o.size AS size"
                                           " FROM items i JOIN objects o ON o.id = i.object"
                                           " LEFT JOIN summary s ON s.item = i.id"
                                           " WHERE (" (str/join " OR " clauses) ")"
                                           " AND i.deleted = 0 AND i.retained_at IS NULL"
                                           " AND (s.date IS NULL OR s.date >= ?)"
                                           " AND i.changed <= ?"
                                           " ORDER BY i.changed, i.collection, i.seq")
                                    (conj params since (dec (long (:next_change meta)))))))})))))
    (finally
      (.rollback c)
      (.setAutoCommit c true))))

(defn- read-bounded
  "Up to `limit` bytes of the open channel, or nil when it holds more."
  ^bytes [^SeekableByteChannel ch limit]
  (let [buf (ByteBuffer/allocate (int (inc (long limit))))]
    (while (and (.hasRemaining buf) (not (neg? (.read ch buf)))))
    (when (<= (.position buf) (long limit))
      (java.util.Arrays/copyOf (.array buf) (.position buf)))))

(defn read-body
  "The bytes of the body named `hash` under the store at `root`, verified
  against the name, or {:problem kw :message …}:

  - :refused — the name is not 52 base32 characters, or `objects/`, the
    shard directory or the body is a link or not what it should be; no
    path is built from a bad name and no link is followed (§5);
  - :missing — no such file;
  - :too-large — the row or the file states more than `max-bytes`;
  - :mismatch — the bytes do not hash to the name, which is a missing
    body (§7): reported, nothing moved, since a reader never quarantines.

  Returns {:bytes …} when the body may be parsed."
  [root hash size max-bytes]
  (if-let [[objects shard name] (pimdir/object-segments hash)]
    (let [od (.toPath (io/file root objects))
          sd (.resolve od ^String shard)
          f (.resolve sd ^String name)]
      (cond
        (not (Files/isDirectory od no-follow))
        {:problem :refused :message "objects/ is a link or not a directory"}

        (and (Files/exists sd no-follow) (not (Files/isDirectory sd no-follow)))
        {:problem :refused :message (str "the shard directory of " hash " is a link or not a directory")}

        (and (int? size) (> (long size) (long max-bytes)))
        {:problem :too-large :message (str "body " hash " holds " size " bytes, above :max-bytes " max-bytes)}

        :else
        (try
          (let [attrs (Files/readAttributes f BasicFileAttributes ^"[Ljava.nio.file.LinkOption;" no-follow)]
            (cond
              (not (.isRegularFile attrs))
              {:problem :refused :message (str "body " hash " is a link or not a regular file")}

              (> (.size attrs) (long max-bytes))
              {:problem :too-large :message (str "body " hash " holds " (.size attrs) " bytes, above :max-bytes " max-bytes)}

              :else
              (with-open [ch (Files/newByteChannel f ^"[Ljava.nio.file.OpenOption;"
                                                  (into-array OpenOption [StandardOpenOption/READ LinkOption/NOFOLLOW_LINKS]))]
                (if-let [body (read-bounded ch max-bytes)]
                  (if (= hash (blake3-name body))
                    {:bytes body}
                    {:problem :mismatch :message (str "body " hash " does not hash to its name; treated as missing")})
                  {:problem :too-large :message (str "body " hash " grew above :max-bytes " max-bytes)}))))
          (catch NoSuchFileException _
            {:problem :missing :message (str "body " hash " is missing")})
          (catch java.nio.file.FileSystemException e
            ;; ELOOP: the body became a link between the check and the open
            {:problem :refused :message (str "body " hash " cannot be opened without following a link: " (.getMessage e))}))))
    {:problem :refused :message (str "refusing a malformed body name " (pr-str (str (when (string? hash) (subs hash 0 (min 60 (count hash)))))))}))

(defn body-file
  "The path a well-formed body name stands at, for tests and messages."
  ^File [root hash]
  (when-let [segs (pimdir/object-segments hash)]
    (apply io/file root segs)))
