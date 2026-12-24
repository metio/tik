;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.trust-memory
  "What a long-running server reads from a store's trust inputs on every
  request, kept between requests for as long as the files stay the same:
  the inputs with their bytes and digests, their common digest, and the
  composite keys `actors` registers.

  The kept value is derived state and never authoritative (ADR 0013). It
  answers only while every trust input still carries the stamp it was
  read under, `clear!` throws it away at no cost but time, and nothing is
  written to disk.

  The stamp of a file is its name, size, modification time, change time
  and inode. The change time moves on every write, chmod and rename, also
  when a writer restores the modification time, and an atomic
  replacement is a new inode. A store that keeps its trust inputs as
  files below its root (the file store, a replica over one, and the
  SQLite store, whose inputs lie beside tik.db) is remembered when the
  file system reports all of them; any other store reads its inputs on
  every call."
  (:require [clojure.java.io :as io]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.event-signature :as event-signature]
            [tik.store.file]
            [tik.store.protocol :as store]
            [tik.store.sqlite]
            [tik.sync-wire :as wire])
  (:import (java.nio.file Files LinkOption)
           (java.nio.file.attribute FileTime)
           (tik.store.file FileStore)
           (tik.store.sqlite SqliteStore)))

(set! *warn-on-reflection* true)

(defonce ^{:private true
           :doc "The kept value of each store, by canonical root:
  {root {:stamp [[name size mtime ctime inode] …] :value {…}}}."}
  memory
  (atom {}))

(defn clear!
  "Throw away the kept trust inputs of every store."
  []
  (reset! memory {}))

(defn- stamp-of
  "[name size mtime ctime inode] of the trust input `n` below `root`, the
  times as the file system reports them."
  [root n]
  (let [a (Files/readAttributes (.toPath (io/file root n)) "unix:size,lastModifiedTime,ctime,ino"
                                ^"[Ljava.nio.file.LinkOption;" (make-array LinkOption 0))]
    [n (get a "size") (get a "lastModifiedTime") (get a "ctime") (get a "ino")]))

(defn- files-below-root?
  "Whether store `s` keeps its trust inputs as files below `root`: the
  store its reads go to (`store/backing-store`, so a replica answers
  for its file store) is a file store or a SQLite store rooted there."
  [s root]
  (let [inner (store/backing-store s)]
    (and (or (instance? FileStore inner) (instance? SqliteStore inner))
         (= root (str (.getCanonicalFile (io/file (str (:root inner)))))))))

(defn- stamps
  "The stamp of every trust input in `names`, or nil when the store keeps
  its inputs where no stamp can vouch for them: a store whose inputs are
  no files below `root`, a file system without the attributes, or a file
  that left between the listing and the look at it."
  [s root names]
  (when (files-below-root? s root)
    (try (mapv #(stamp-of root %) names)
         (catch UnsupportedOperationException _ nil)
         (catch IllegalArgumentException _ nil)
         (catch java.io.IOException _ nil))))

(defn- settled?
  "Whether every file of `stamps` last changed more than `dc/racy-ms`
  before `taken-at` (epoch ms, read before the stamps). A file changed
  later than that may change again within the same timestamp tick and
  keep its stamp, so its stamp vouches for nothing yet."
  [stamps taken-at]
  (every? (fn [[_ _ ^FileTime mtime ^FileTime ctime _]]
            (< (+ (max (.toMillis mtime) (.toMillis ctime)) (long dc/racy-ms)) (long taken-at)))
          stamps))

(defn- read-trust
  "{:inputs :digest :registry} of store `s`, read now from the trust
  inputs `names`: [{name bytes digest}] sorted by name, their common
  digest (tik.sync-wire/trust-digest), and the composite keys the
  `actors` input registers by fingerprint, nil without it."
  [s names]
  (let [inputs (vec (for [n (sort names)
                          :let [b (store/trust-input-bytes s n)]
                          :when b]
                      {"name" n "bytes" b "digest" (canonical/address-of-bytes b)}))
        actors (some #(when (= "actors" (get % "name")) (get % "bytes")) inputs)]
    {:inputs inputs
     :digest (wire/trust-digest inputs)
     :registry (when actors (event-signature/registry (String. ^bytes actors "UTF-8")))}))

(defn current
  "{:inputs :digest :registry} of store `s`, the store the current context
  names: its trust inputs with bytes and digests, their common digest,
  and the composite registry of `actors`. Answered from memory while
  every input carries the stamp it was read under.

  Names and stamps are taken before the bytes are read, so a file that
  changes while it is read carries another stamp at the next call. A
  value read while an input is not `settled?` is answered once and not
  kept."
  [s]
  (let [root (str (.getCanonicalFile (io/file (core/root))))
        taken-at (System/currentTimeMillis)
        names (vec (store/trust-input-names s))
        stamp (stamps s root names)
        kept (get @memory root)]
    (if (and stamp (= stamp (:stamp kept)))
      (:value kept)
      (let [value (read-trust s names)]
        (when (and stamp (settled? stamp taken-at))
          (swap! memory assoc root {:stamp stamp :value value}))
        value))))
