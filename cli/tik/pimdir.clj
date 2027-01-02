;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pimdir
  "What `bridge pimdir` decides about a pimdir store, as pure functions
  over values it read: whether to open a store from its `store_meta`
  row (STORAGE.md §4.2, §6 step 2), whether a body's name may become a
  path (§5), which part of the change feed a sweep reads (§4.5), where
  the cursor moves after it, and whether a config may run.

  The I/O lives in tik.pimdir-store (SQLite and the blob files) and the
  sweep in tik.bridge-pimdir; this namespace touches neither, so it
  loads under babashka and is tested without a store."
  (:require [clojure.string :as str]
            [tik.mailbox :as mailbox]
            [tik.reporter :as reporter])
  (:import (java.time Instant)
           (java.time.format DateTimeParseException)))

(def own-format-version
  "The storage version this reader implements, pimdir storage-v1.0.0."
  "storage-v1")

(def own-schema-version
  "The schema version of `own-format-version`, which `read_version` is
  compared with."
  1)

(def hash-algos
  "The digests this reader can verify a body against (§5, §13)."
  #{"blake3"})

(def object-name-pattern
  "A body's name: BLAKE3-256 in RFC 4648 §6 base32, lowercased and
  unpadded, so exactly 52 characters of a-z and 2-7 (§5)."
  #"[a-z2-7]{52}")

(defn object-name?
  "Whether `s` is a well-formed body name, checked before any path is
  built from it."
  [s]
  (boolean (and (string? s) (re-matches object-name-pattern s))))

(defn object-segments
  "The path segments of a body under the store root, `objects`, the
  shard directory and the name, or nil when `name` is not well-formed:
  a name that fails the alphabet or the length never becomes a path."
  [name]
  (when (object-name? name)
    ["objects" (subs name 0 2) name]))

;; ---------------------------------------------------------------- versions

(defn- parse-format-version
  "A format version as [:none], [:draft n], [:release n] or [:unknown]:
  drafts are numbered in decimal and may carry leading zeros, a release's
  major may not (§4.2, vectors/versions.json)."
  [v]
  (cond
    (nil? v) [:none]
    (not (string? v)) [:unknown]
    :else (if-let [[_ n] (re-matches #"storage-draft-([0-9]+)" v)]
            [:draft (BigInteger. ^String n)]
            (if-let [[_ n] (re-matches #"storage-v([1-9][0-9]*)" v)]
              [:release (BigInteger. ^String n)]
              [:unknown]))))

(def ^:private rank {:none 0 :draft 1 :release 2})

(defn version-order
  "Where the format version `found` stands against `own`: :earlier,
  :same, :later, or :unknown when either is a marker the order of §4.2
  does not read."
  [found own]
  (let [[fk fv :as f] (parse-format-version found)
        [ok ov :as o] (parse-format-version own)]
    (cond
      (or (= :unknown fk) (= :unknown ok)) :unknown
      (= f o) :same
      (< (long (rank fk)) (long (rank ok))) :earlier
      (> (long (rank fk)) (long (rank ok))) :later
      (neg? (compare fv ov)) :earlier
      :else :later)))

(defn- refusal
  "A refusal of the store: why, as a keyword, and what to tell the user."
  [reason msg]
  {:reason reason :message msg})

(defn judge-meta
  "Whether this reader may open a store, judged from its `store_meta` row
  `meta` (column keywords to values, read with `*`) and its
  `PRAGMA user_version`, as §4.2 and §6 step 2 ask of a released reader.
  nil when it may; otherwise {:reason … :message …}. A refused store is
  never read further.

  A store above storage-v1 is opened when its `read_version` is at most
  1: §4.2 binds a released reader not to refuse it, since every column
  this reader names keeps its meaning until a migration raises
  `read_version`."
  [meta user-version]
  (let [fv (:format_version meta)
        order (version-order fv own-format-version)
        [kind major] (parse-format-version fv)
        version (:version meta)
        read-version (:read_version meta)]
    (cond
      (not= "pimdir" (:format meta))
      (refusal :pimdir/not-a-store
               (str "not a pimdir store: store_meta.format is " (pr-str (:format meta))))

      (nil? fv)
      (refusal :pimdir/draft
               (str "the store has no format_version, so a draft before storage-draft-08 wrote it,"
                    " which is earlier than this reader's " own-format-version
                    "; sync it with the engine that wrote it until nothing is queued,"
                    " then move its directory aside and sync a new store"))

      (= :unknown order)
      (refusal :pimdir/unknown-version
               (str "the store's format_version " (pr-str fv) " is no version this reader ("
                    own-format-version ") can order"))

      (= :draft kind)
      (refusal :pimdir/draft
               (str "the store's format_version " fv " names a draft, which is earlier than this reader's "
                    own-format-version "; sync it with the engine that wrote it until nothing is queued,"
                    " then move its directory aside and sync a new store"))

      (not (and (int? version) (= (BigInteger/valueOf (long version)) major)))
      (refusal :pimdir/corrupt
               (str "the store is corrupt: format_version " fv " but store_meta.version " (pr-str version)))

      (not= version user-version)
      (refusal :pimdir/corrupt
               (str "the store is corrupt: store_meta.version " version
                    " disagrees with PRAGMA user_version " (pr-str user-version)))

      (not (and (int? read-version) (<= (long read-version) (long own-schema-version))))
      (refusal :pimdir/later-version
               (str "the store's format_version " fv " (read_version " (pr-str read-version)
                    ") is later than this reader's " own-format-version
                    "; it needs a later tik"))

      (not (hash-algos (:hash_algo meta)))
      (refusal :pimdir/unknown-hash
               (str "the store names its bodies by " (pr-str (:hash_algo meta))
                    ", a digest this reader does not know"))

      (not (and (string? (:store_id meta)) (re-matches #"[0-9a-f]{32}" (:store_id meta))))
      (refusal :pimdir/corrupt "the store is corrupt: store_meta.store_id is not 32 hex digits")

      (not (and (int? (:incarnation meta)) (pos? (long (:incarnation meta)))))
      (refusal :pimdir/corrupt "the store is corrupt: store_meta.incarnation is not a positive integer")

      (not (and (int? (:next_change meta)) (pos? (long (:next_change meta)))
                (int? (:purges meta)) (not (neg? (long (:purges meta))))))
      (refusal :pimdir/corrupt "the store is corrupt: store_meta.next_change or purges is not a counter"))))

;; ---------------------------------------------------------------- the feed

(defn feed-position
  "The position of the change feed a `store_meta` row states: the last
  stamp drawn (`next_change` less one), `purges`, `store_id` and
  `incarnation` (§4.5)."
  [meta]
  {:store-id (:store_id meta)
   :incarnation (:incarnation meta)
   :stamp (dec (long (:next_change meta)))
   :purges (:purges meta)})

(defn pattern?
  "Whether a `:collections` entry is a prefix pattern, a string ending in
  `*`, such as \"suppliers/*\": it names every mail collection of the
  account whose id starts with what comes before the `*`."
  [entry]
  (and (string? entry) (str/ends-with? entry "*")))

(defn- pattern-prefix
  "What a collection id of `pattern` starts with."
  [pattern]
  (subs pattern 0 (dec (count pattern))))

(defn explicit-ids
  "The `:collections` entries that name one collection each, which must
  exist, hold mail and belong to the account."
  [entries]
  (vec (remove pattern? entries)))

(defn resolve-collections
  "The collections a sweep reads, from the configured `entries` and the
  `rows` {:id :kind} of every collection of the configured account: each
  explicit id as named (tik.pimdir-store checked it before), and every
  `message/rfc822` collection whose id starts with a pattern's prefix.
  Returns {:ids <sorted vector> :unmatched <patterns matching nothing>}.
  A pattern is matched again on every sweep, so a folder that appears
  later is read from then on; one that matches nothing is reported and
  is no error, since its folders may not exist yet."
  [entries rows]
  (let [mail (sort (keep #(when (= "message/rfc822" (:kind %)) (:id %)) rows))
        patterns (filter pattern? entries)
        matches (into {} (for [pat patterns
                               :let [prefix (pattern-prefix pat)]]
                           [pat (filterv #(str/starts-with? % prefix) mail)]))]
    {:ids (vec (sort (into (set (explicit-ids entries)) (mapcat val matches))))
     :unmatched (vec (sort (keep (fn [[pat ids]] (when (empty? ids) pat)) matches)))}))

(defn scope
  "What a cursor was recorded for: the pimdir root, the account, the
  configured collection entries (sorted, patterns as written) and the
  date floor. A cursor recorded for another scope says nothing about
  this one. The collections a pattern resolves to are no part of the
  scope: they are recorded beside it, as `:read`."
  [{:keys [root account collections since]}]
  {:root root :account account :collections (vec (sort collections)) :since since})

(defn plan
  "Which part of the feed a sweep reads, from the `cursor` recorded after
  the last sweep (nil when there is none), the `position` the store
  states now, the `scope` of the config and the collection ids
  `resolved` for this sweep.

  {:mode :full :reason … :new <every resolved id>} reads every item of
  the collections, which a missing cursor, another scope, another
  store_id or incarnation, or a recorded stamp above the store's own ask
  for (§4.5 \"a reset\").
  {:mode :delta :after n :known [...] :new [...]} reads the items of the
  `:known` collections stamped above n, and every item of the `:new`
  ones: collections the cursor's `:read` does not hold, such as a folder
  a pattern matched for the first time, start from `:since` like a first
  sweep. A collection that stopped resolving is simply no longer read.
  `:purged` counts the purges since the cursor: purged items and renamed
  or deleted collections leave no stamp, and since ingested mail is never
  removed from the ticket store, they ask for nothing but a report."
  [cursor position scope resolved]
  (let [full (fn [reason] {:mode :full :reason reason :known [] :new (vec resolved)})]
    (cond
      (not (map? cursor)) (full "no cursor")
      (not= scope (:scope cursor)) (full "the config's scope changed")
      (not= (:store-id position) (:store-id cursor)) (full "another store_id")
      (not= (:incarnation position) (:incarnation cursor)) (full "another incarnation (the store was restored)")
      (not (int? (:stamp cursor))) (full "the cursor holds no stamp")
      (not (vector? (:read cursor))) (full "the cursor names no collections")
      (> (long (:stamp cursor)) (long (:stamp position))) (full "the cursor's stamp is above the store's")
      :else (let [read (set (:read cursor))]
              (cond-> {:mode :delta :after (:stamp cursor)
                       :known (filterv read resolved)
                       :new (filterv (complement read) resolved)}
                (and (int? (:purges cursor)) (not= (:purges cursor) (:purges position)))
                (assoc :purged (- (long (:purges position)) (long (:purges cursor)))))))))

(defn next-cursor
  "The cursor to record after a sweep that read the feed up to
  `position` along `plan`: the sweep's own position, its scope and, as
  `:read`, the collections it read. `failed` are the items {:collection
  :changed} whose ingest failed with an error (not a refusal), and each
  is read again next sweep: a failure in a `:known` collection holds the
  stamp below the first such item, and a failure in a `:new` collection
  leaves that collection out of `:read`, so the next sweep reads it from
  `:since` again. Re-reading is harmless, since ingestion recognizes
  mail it already holds."
  [plan position scope failed]
  (let [fresh (set (:new plan))
        failed-fresh (set (keep #(when (fresh (:collection %)) (:collection %)) failed))
        failed-known (keep #(when-not (fresh (:collection %)) (:changed %)) failed)]
    (cond-> (assoc position :scope scope
                   :read (vec (sort (remove failed-fresh (concat (:known plan) (:new plan))))))
      (seq failed-known) (assoc :stamp (dec (long (apply min failed-known)))))))

;; ---------------------------------------------------------------- config

(def ^:private pimdir-keys #{:root :account :collections :since :max-bytes :poll-ms :state-dir})
(def ^:private top-keys #{:pimdir :process :default-actor :from->actor :dkim :reporter :block :max-date-age})

(def default-max-bytes
  "The largest body a sweep reads, 25 MiB: larger mail is skipped and
  reported."
  (* 25 1024 1024))

(def default-poll-ms
  "How often `--watch` asks the store whether it changed."
  2000)

(defn since-instant
  "The instant of a `:since` string, or nil when it is not RFC 3339 UTC
  at seconds precision with the Z designator, the shape of a summary's
  `date` (§13), so the two compare as strings."
  [s]
  (when (and (string? s) (re-matches #"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z" s))
    (try (Instant/parse s) (catch DateTimeParseException _ nil))))

(defn- non-blank?
  "Whether `s` is a string with a non-space character."
  [s] (and (string? s) (not (str/blank? s))))

(defn- pimdir-problems
  "What is wrong with the `:pimdir` block."
  [{:keys [root account collections since max-bytes poll-ms state-dir] :as pd}]
  (let [p ":pimdir"]
    (if-not (map? pd)
      [(str p " must be a map {:root … :collections […] :since …}")]
      (cond-> []
        (seq (remove pimdir-keys (keys pd)))
        (conj (str p " has unknown key(s) " (str/join ", " (sort (map pr-str (remove pimdir-keys (keys pd)))))))

        (not (and (non-blank? root) (.isAbsolute (java.io.File. ^String root))))
        (conj (str p " needs :root, the absolute path of the pimdir store"))

        (and (contains? pd :account) (not (non-blank? account)))
        (conj (str p " :account must be a non-empty string (leave it out for a store without accounts)"))

        (not (and (vector? collections) (seq collections) (every? non-blank? collections)))
        (conj (str p " needs :collections, a non-empty vector of collection ids such as \"work/INBOX\" or prefix patterns such as \"suppliers/*\""))

        (and (vector? collections) (some #(and (string? %) (not (re-matches #"[^*]*\*?" %))) collections))
        (conj (str p " :collections entries may hold a * only as their last character, as in \"suppliers/*\""))

        (and (vector? collections) (not= (count collections) (count (distinct collections))))
        (conj (str p " :collections names a collection twice"))

        (nil? (since-instant since))
        (conj (str p " needs :since, an instant such as \"2026-12-01T00:00:00Z\"; mail dated before it is never ingested"))

        (and (contains? pd :max-bytes) (not (and (int? max-bytes) (< 0 (long max-bytes) (* 256 1024 1024)))))
        (conj (str p " :max-bytes must be a positive integer below 256 MiB"))

        (and (contains? pd :poll-ms) (not (and (int? poll-ms) (<= 250 (long poll-ms) 3600000))))
        (conj (str p " :poll-ms must be an integer from 250 to 3600000"))

        (and (contains? pd :state-dir) (not (non-blank? state-dir)))
        (conj (str p " :state-dir must be a path"))))))

(defn problems
  "Every problem of a parsed `bridge pimdir` config, as strings; empty
  when it may run. `strict?` (the backend) asks for a default actor and a
  DKIM gate pinned to an authserv-id, as for a mailbox list."
  [cfg strict?]
  (if-not (map? cfg)
    ["a pimdir config must be a map"]
    (cond-> []
      (seq (remove top-keys (keys cfg)))
      (conj (str "unknown key(s) " (str/join ", " (sort (map pr-str (remove top-keys (keys cfg)))))))

      true (into (pimdir-problems (:pimdir cfg)))
      true (into (mailbox/routing-problems strict? "pimdir" cfg))
      true (into (reporter/config-problems "pimdir" cfg)))))

(defn settings
  "The `:pimdir` block with its defaults filled in."
  [cfg]
  (merge {:max-bytes default-max-bytes :poll-ms default-poll-ms} (:pimdir cfg)))

(defn item-label
  "How a sweep's output names an item: its collection id and public
  `seq` (§9.1), never anything from the mail."
  [{:keys [collection seq]}]
  (str collection "#" seq))
