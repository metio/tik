;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pimdir-fixture
  "Synthetic pimdir stores for the tests: the normative schema of
  storage-v1.0.0 (test/pimdir/0001_init.sql, vendored unchanged) loaded
  into a fresh database, written through a read-write connection the
  way an owner would, so the schema's own triggers draw every change
  stamp and count every purge. No real mail is used."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.harness :as h]
            [tik.pimdir-store :as ps])
  (:import (java.io File)
           (java.nio.file Files)
           (java.nio.file.attribute PosixFilePermissions)
           (java.sql Connection DriverManager PreparedStatement ResultSet)))

(defn chmod!
  "Set the POSIX mode of `f` from a string such as \"rw-------\"."
  [f mode]
  (Files/setPosixFilePermissions (.toPath (io/file f)) (PosixFilePermissions/fromString mode)))

(defn- connect
  "A read-write connection to the store in `dir`, as its owner has."
  ^Connection [dir]
  (DriverManager/getConnection (str "jdbc:sqlite:" (io/file dir "pimdir.db"))))

(defn exec!
  "Run the statement `sql` with `params` against the store in `dir`
  through a read-write connection, as its owner would."
  [dir sql & params]
  (with-open [c (connect dir)
              ^PreparedStatement ps (.prepareStatement c sql)]
    (with-open [st (.createStatement c)] (.execute st "PRAGMA foreign_keys = ON"))
    (doseq [[i v] (map-indexed vector params)]
      (.setObject ps (int (inc i)) v))
    (.execute ps)))

(defn query
  "The first column of the first row `sql` answers."
  [dir sql & params]
  (with-open [c (connect dir)
              ^PreparedStatement ps (.prepareStatement c sql)]
    (doseq [[i v] (map-indexed vector params)]
      (.setObject ps (int (inc i)) v))
    (with-open [^ResultSet rs (.executeQuery ps)]
      (when (.next rs) (.getObject rs 1)))))

(def default-meta
  {:format-version "storage-v1" :version 1 :user-version 1 :read-version 1 :produce-version 1
   :hash-algo "blake3" :store-id "0123456789abcdef0123456789abcdef" :incarnation 1})

(defn create-store!
  "A fresh pimdir store in `dir` (made 0700 when missing), its
  `store_meta` row from `default-meta` merged with `meta`, `pimdir.db`
  0600 and `objects/` 0700, in WAL mode. Returns `dir` as a File."
  (^File [] (create-store! (h/temp-dir! "pimdir") {}))
  (^File [dir] (create-store! dir {}))
  (^File [dir meta]
   (let [dir (io/file dir)
         m (merge default-meta meta)]
     (.mkdirs dir)
     (chmod! dir "rwx------")
     (with-open [c (connect dir)]
       (with-open [st (.createStatement c)]
         (.execute st "PRAGMA journal_mode = WAL")
         (.executeUpdate st (slurp (io/resource "pimdir/0001_init.sql")))
         (.execute st (str "PRAGMA user_version = " (long (:user-version m)))))
       (with-open [ps (.prepareStatement
                       c (str "INSERT INTO store_meta (id, format_version, version, read_version,"
                              " produce_version, store_id, incarnation, hash_algo, created_at, derivation)"
                              " VALUES (1, ?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'), 3)"))]
         (doseq [[i v] (map-indexed vector [(:format-version m) (:version m) (:read-version m)
                                            (:produce-version m) (:store-id m) (:incarnation m)
                                            (:hash-algo m)])]
           (.setObject ps (int (inc i)) v))
         (.execute ps)))
     (let [objects (io/file dir "objects")]
       (.mkdirs objects)
       (chmod! objects "rwx------"))
     (chmod! (io/file dir "pimdir.db") "rw-------")
     dir)))

(defn add-collection!
  "Declare a collection `id` of `kind` (mail by default) under `account`."
  ([dir id] (add-collection! dir id {}))
  ([dir id {:keys [account kind] :or {kind "message/rfc822"}}]
   (exec! dir "INSERT INTO collections (id, account, kind, name) VALUES (?, ?, ?, ?)"
          id account kind (last (str/split id #"/")))))

(defn write-blob!
  "Write `body` under its BLAKE3 name in objects/, as a writer would, and
  return the name."
  [dir ^bytes body]
  (let [name (ps/blake3-name body)
        f (ps/body-file dir name)]
    (.mkdirs (.getParentFile f))
    (chmod! (.getParentFile f) "rwx------")
    (io/copy body f)
    name))

(defn bytes-of
  "The bytes of `s`, one per ISO-8859-1 character."
  ^bytes [^String s] (.getBytes s "ISO-8859-1"))

(defn add-mail!
  "File the raw message `raw` (a string of ISO-8859-1 characters) in
  `collection` under `link-id`, with a body (unless :meta-only) and a
  mail summary dated `date` (nil for undated). Returns {:seq :hash
  :changed}."
  [dir collection link-id raw {:keys [date meta-only]}]
  (let [body (bytes-of raw)
        hash (write-blob! dir body)
        seq (long (query dir "SELECT next_seq FROM store_meta WHERE id = 1"))]
    (exec! dir "UPDATE store_meta SET next_seq = next_seq + 1 WHERE id = 1")
    (exec! dir "INSERT INTO objects (hash, size, refcount) VALUES (?, ?, ?)" hash (alength body) (if meta-only 0 1))
    (if meta-only
      (exec! dir "INSERT INTO items (collection, link_id, seq, object, level) VALUES (?, ?, ?, NULL, 1)"
             collection link-id seq)
      (exec! dir (str "INSERT INTO items (collection, link_id, seq, object, level)"
                      " VALUES (?, ?, ?, (SELECT id FROM objects WHERE hash = ?), 2)")
             collection link-id seq hash))
    (exec! dir "INSERT INTO summary (item, component, title, date) VALUES ((SELECT id FROM items WHERE collection = ? AND link_id = ?), 'mail', '', ?)"
           collection link-id date)
    {:seq seq :hash hash
     :changed (query dir "SELECT changed FROM items WHERE collection = ? AND link_id = ?" collection link-id)}))

(defn hydrate!
  "Give a Meta item its body, as a Full upgrade does; the update stamps it."
  [dir collection link-id hash]
  (exec! dir "UPDATE items SET object = (SELECT id FROM objects WHERE hash = ?), level = 2 WHERE collection = ? AND link_id = ?"
         hash collection link-id))

(defn last-stamp
  "The last change stamp the store in `dir` drew."
  [dir] (dec (long (query dir "SELECT next_change FROM store_meta WHERE id = 1"))))

(defn temp-store-dir
  "A fresh, empty 0700 directory for a store."
  ^File []
  (doto (h/temp-dir! "pimdir") (chmod! "rwx------")))
