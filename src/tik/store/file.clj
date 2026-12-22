;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store.file
  "File-backed EventStore: tickets/<uuid>/events/<event-id>.edn under a root
  directory. Each file holds exactly the canonical bytes of the hashed
  region (ADR 0007): sha256sum(file) = filename = event id. Append-only and
  content-addressed, so a git merge of two replicas only ever ADDS files —
  union merge, conflict-free by construction. Blobs live under
  tickets/<uuid>/blobs/, also named by hash.

  Every file is written whole through briko.fs/atomic-write!: staged
  beside its name, forced to disk, renamed into place and its directory
  forced, so a reader sees the old file or the new one and a crash never
  loses a write the store reported. The writing steps go through a
  briko.fs FileOps, the real one unless a test hands the store a fake.

  Packing and quarantining a ticket rewrite its directory, and they
  serialize under the ticket's lock in <root>/.locks (ADR 0063). They
  install a pack, then rename its index into place, then delete loose
  files, then delete superseded packs. Readers never take the lock and
  read in the opposite order: loose files first, the index after. A
  loose file that vanished after the listing is in the later index, and
  a pack that vanished after its index was read is read once more
  through the index that replaced it."
  (:require [briko.edn :as edn]
            [briko.fs :as bfs]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.store.lock :as lock]
            [tik.store.protocol :as p])
  (:import (java.io File)
           (java.nio.file Files NoSuchFileException)))

(defn- file-bytes
  "The raw bytes of a file, or nil if absent, also when it vanished while
  being read — no charset round-trip, so the bytes returned are exactly
  the bytes stored (ADR 0007), matching the SQLite backend's raw BLOB."
  ^bytes [^File f]
  (when (.isFile f)
    (try (Files/readAllBytes (.toPath f))
         (catch NoSuchFileException _ nil))))

(defn parse-event
  "The one byte->event parse every backend shares: stored text -> event
  map with `id` attached (the bytes are the hashed region, ADR 0007, so
  the id is never IN them). Fails WELL — a correct hash of garbage bytes
  is still garbage: depth precheck first (a 100k-deep vector overflows
  the recursive reader with an Error no guard catches), then EDN with
  the canonical readers, then the event-map shape guard. Any rejection
  is an ex-info with :reason :event/unreadable carrying `err-data`,
  which names where the caller read from (file, pack, or db row)."
  [text id err-data]
  (let [parsed (try (canonical/parse text)
                    (catch Exception e
                      (throw (ex-info "unreadable event"
                                      (assoc err-data :reason :event/unreadable)
                                      e))))]
    (when-not (map? parsed)
      (throw (ex-info "stored bytes do not hold an event map"
                      (assoc err-data :reason :event/unreadable
                             :read (pr-str parsed)))))
    (assoc parsed :event/id id)))

(defn read-event
  "One loose event file: the id IS the filename and is attached on read;
  `verify` recomputes it from the bytes. An absent file is an ex-info
  with :reason :event/missing."
  [^File f]
  (let [b (file-bytes f)]
    (when-not b
      (throw (ex-info "the event file is missing" {:reason :event/missing :file (str f)})))
    (parse-event (String. b "UTF-8")
                 (str/replace (.getName f) #"\.edn$" "")
                 {:file (str f)})))

(defn- read-loose-event
  "The event in the loose file `f`, or nil when it vanished after the
  listing that named it, which only a pack moving it does: the index a
  reader reads after its listing holds it."
  [^File f]
  (when-let [b (file-bytes f)]
    (parse-event (String. b "UTF-8")
                 (str/replace (.getName f) #"\.edn$" "")
                 {:file (str f)})))

(defn- write-atomically!
  "Write `bytes` to `dest` whole through briko.fs/atomic-write!, its
  writing steps done by the briko.fs FileOps `ops` (the real ones when
  nil). The staged file's name carries neither .edn nor .sig., so one a
  killed process leaves behind is never read as an event or a sidecar."
  [^File dest ^bytes bytes ops]
  (bfs/atomic-write! (str dest) bytes (cond-> {} ops (assoc :ops ops))))

(defn- holds-event?
  "Whether the file `f` holds the event named `id`: its bytes hash to the
  id. A torn or foreign file under the name does not."
  [^File f id]
  (and (.isFile f)
       (= id (canonical/address-of-bytes (file-bytes f)))))

(defn- check-bytes!
  "`b` when it is a byte array, else an ex-info with :store/malformed-bytes."
  ^bytes [b]
  (if (bytes? b)
    b
    (throw (ex-info "stored content must be a byte array"
                    {:reason :store/malformed-bytes :value (pr-str (type b))}))))

(defn- check-ticket-id!
  "The text of `ticket-id` when it can name a directory below the store,
  else an ex-info with :store/malformed-ticket: a ticket id is a uuid, and
  nothing with a separator or a dot reaches a path."
  ^String [ticket-id]
  (let [t (str ticket-id)]
    (if (re-matches #"[A-Za-z0-9][A-Za-z0-9-]{0,99}" t)
      t
      (throw (ex-info "not a ticket id" {:reason :store/malformed-ticket
                                         :value (pr-str ticket-id)})))))

(defn- put-addressed!
  "Write the content-addressed `bytes` named `hash` to `f`, and answer
  :stored, or :present when `f` already holds them. Bytes that do not hash
  to `hash` are refused with `reason`; a torn or foreign file under the
  name is replaced, since only one content can carry the name."
  [^File f hash b ops reason]
  (p/check-address! hash)
  (check-bytes! b)
  (when-not (= hash (canonical/address-of-bytes b))
    (throw (ex-info "the bytes do not hash to their name" {:reason reason :hash hash})))
  (if (holds-event? f hash)
    :present
    (do (.mkdirs (.getParentFile f))
        (write-atomically! f b ops)
        :stored)))

(defn- addressed-names
  "The content addresses `dir` holds as files named <address><suffix>."
  [^File dir suffix]
  (into []
        (keep (fn [^File f]
                (let [n (.getName f)]
                  (when (and (str/ends-with? n suffix) (.isFile f))
                    (let [a (subs n 0 (- (count n) (count suffix)))]
                      (when (p/address? a) a))))))
        (or (.listFiles dir) [])))

(defn definition-file
  "Where the store at `root` archives the definition `hash`:
  processes/by-hash/<hash>.edn, its canonical bytes, so sha256sum(file) =
  filename as for events (ADR 0007)."
  ^File [root hash]
  (io/file root "processes" "by-hash" (str (p/check-address! hash) ".edn")))

(defn put-definition-file!
  "p/put-definition! for the store at `root`, written through the briko.fs
  FileOps `ops`."
  [root ops hash b]
  (put-addressed! (definition-file root hash) hash b ops :definition/mismatch))

(defn definition-file-bytes
  "p/definition-bytes for the store at `root`."
  [root hash]
  (file-bytes (definition-file root hash)))

(defn definition-file-hashes
  "p/definition-hashes for the store at `root`."
  [root]
  (addressed-names (io/file root "processes" "by-hash") ".edn"))

(defn put-trust-file!
  "p/put-trust-input! for the store at `root`: the file of that name below
  the root, replaced whole."
  [root ops name b]
  (let [f (io/file root (p/check-trust-input-name! name))]
    (check-bytes! b)
    (.mkdirs (.getParentFile f))
    (write-atomically! f b ops)
    nil))

(defn trust-file-bytes
  "p/trust-input-bytes for the store at `root`."
  [root name]
  (file-bytes (io/file root (p/check-trust-input-name! name))))

(defn trust-file-names
  "p/trust-input-names for the store at `root`, sorted."
  [root]
  (sort (concat (filter #(.isFile (io/file root ^String %)) p/trust-input-files)
                (keep (fn [^File f]
                        (let [n (str "jwks/" (.getName f))]
                          (when (and (.isFile f) (p/trust-input-name? n)) n)))
                      (or (.listFiles (io/file root "jwks")) []))
                (keep (fn [^File f]
                        (let [n (str "anchors/" (.getName f))]
                          (when (and (.isFile f) (p/trust-input-name? n)) n)))
                      (or (.listFiles (io/file root "anchors")) [])))))

(defn delete-trust-file!
  "p/delete-trust-input! for the store at `root`."
  [root name]
  (Files/deleteIfExists (.toPath (io/file root (p/check-trust-input-name! name)))))

(defn blob-file
  "The file of blob `hash` in the blob directory `dir` of one ticket."
  ^File [^File dir hash]
  (io/file dir (p/check-address! hash)))

(defn put-blob-file!
  "p/put-blob! into the blob directory `dir` of one ticket."
  [^File dir ops hash b]
  (put-addressed! (blob-file dir hash) hash b ops :blob/mismatch))

(defn blob-file-bytes
  "p/blob-bytes from the blob directory `dir` of one ticket."
  [^File dir hash]
  (file-bytes (blob-file dir hash)))

(defn blob-file-hashes
  "p/blob-hashes of the blob directory `dir` of one ticket."
  [^File dir]
  (addressed-names dir ""))

(defn delete-blob-file!
  "p/delete-blob! from the blob directory `dir` of one ticket."
  [^File dir hash]
  (Files/deleteIfExists (.toPath (blob-file dir hash))))

(defn ticket-blob-dir
  "The blob directory of ticket `ticket-id` in a file store at `root`:
  tickets/<id>/blobs/, the ticket's own tree."
  ^File [root ticket-id]
  (io/file root "tickets" (check-ticket-id! ticket-id) "blobs"))

(defn- ticket-dir
  "The events directory of ticket `ticket-id` below `root`."
  ^File [root ticket-id]
  (io/file root "tickets" (str ticket-id) "events"))

(defn ticket-lock-file
  "The lock file that packing and quarantining ticket `ticket-id` of the
  file store at `root` hold: .locks/<id>.lock, outside tickets/, since
  listings, exports, verify and the derivation cache read the ticket's
  tree. Makes the .locks directory; the file stays empty and in place."
  ^File [root ticket-id]
  (let [f (io/file root ".locks" (str (check-ticket-id! ticket-id) ".lock"))]
    (.mkdirs (.getParentFile f))
    f))

(defn- pack-index-file
  "The pack index of the events directory `dir`."
  ^File [^File dir] (io/file dir "events.pack.idx"))

(defn- named-pack-file
  "Where a pack whose bytes hash to `pack-hash` (\"sha256-<hex>\") lives:
  events.<hex>.pack. The name binds the index to the one pack it
  describes, so installing a new pack never changes the bytes under an
  index already in place."
  ^File [^File dir pack-hash]
  (io/file dir (str "events." (str/replace (str pack-hash) #"^sha256-" "") ".pack")))

(defn pack-file-of
  "The pack an index describes: the content-addressed file it names, or
  events.pack, the name a pack carried before packs were content
  addressed."
  ^File [^File dir index]
  (let [named (named-pack-file dir (:pack index))]
    (if (.isFile named) named (io/file dir "events.pack"))))

(defn- pack-files
  "Every pack file in `dir`, current or stale."
  [^File dir]
  (filter (fn [^File f]
            (and (.isFile f) (re-matches #"events(\.[0-9a-f]{64})?\.pack" (.getName f))))
          (or (.listFiles dir) [])))

(defn read-pack-index
  "The pack's table of contents: {:entries [{:id :offset :length}]}.
  nil when the directory holds no pack, also when the index vanished
  while being read."
  [^File dir]
  (let [idx (pack-index-file dir)]
    (when (.isFile idx)
      (when-let [b (try (Files/readAllBytes (.toPath idx))
                        (catch NoSuchFileException _ nil)
                        (catch Exception e
                          (throw (ex-info "unreadable pack index"
                                          {:reason :pack/unreadable :file (str idx)}
                                          e))))]
        ;; through the guarded parse, so a hostile index with pathological
        ;; nesting is an ex-info here, not a reader stack overflow
        (try (canonical/parse (String. ^bytes b "UTF-8"))
             (catch Exception e
               (throw (ex-info "unreadable pack index"
                               {:reason :pack/unreadable :file (str idx)}
                               e))))))))

(defn- with-current-pack
  "(f index) over the pack index of `dir`, nil when there is none. When
  `f` finds the pack unreadable (:pack/unreadable) and the index read
  again names another pack, a repack replaced it after the read, and `f`
  runs again over the new index. Every new run follows a finished repack,
  so the reads end once the ticket's packing pauses; a failure over an
  index that did not move stands."
  [^File dir f]
  (loop [index (read-pack-index dir)]
    (let [r (try {:value (f index)}
                 (catch clojure.lang.ExceptionInfo e
                   (if (= :pack/unreadable (:reason (ex-data e)))
                     (let [again (read-pack-index dir)]
                       (if (= (:pack again) (:pack index))
                         (throw e)
                         {:again again}))
                     (throw e))))]
      (if (contains? r :value)
        (:value r)
        (recur (:again r))))))

(defn pack-slice
  "The exact hashed byte region of one packed event, checked against its
  id. An index lying about offsets, a truncated pack, or a slice whose
  bytes are some other event's fails WELL — the rejection names the
  pack, never a raw EOF or a silently swapped event."
  (^bytes [^File dir entry] (pack-slice dir (read-pack-index dir) entry))
  (^bytes [^File dir index {:keys [id offset length]}]
   (let [pf (pack-file-of dir index)
         out (try
               (let [out (byte-array (max 0 (long length)))]
                 (with-open [raf (java.io.RandomAccessFile. pf "r")]
                   (.seek raf (max 0 (long offset)))
                   (.readFully raf out))
                 out)
               (catch Exception e
                 (throw (ex-info "pack slice unreadable — index and pack disagree"
                                 {:reason :pack/unreadable :file (str pf)
                                  :id id :offset offset :length length}
                                 e))))]
     (when-not (= id (canonical/address-of-bytes out))
       (throw (ex-info "pack slice does not hash to its id — index and pack disagree"
                       {:reason :pack/unreadable :file (str pf)
                        :id id :offset offset :length length})))
     out)))

(defn- read-packed-events
  "The events the pack in `dir` holds, parsed from their slices; none without a pack."
  [^File dir]
  (with-current-pack
    dir
    (fn [{:keys [entries] :as index}]
      (if index
        (mapv (fn [{:keys [id] :as entry}]
                (parse-event (String. ^bytes (pack-slice dir index entry) "UTF-8")
                             id
                             {:file (str (pack-file-of dir index)) :id id}))
              entries)
        []))))

(defn- loose-event-files
  "The loose event files the listing of `dir` names."
  [^File dir]
  (when (.isDirectory dir)
    (filter (fn [^File f]
              (and (.isFile f)
                   (str/ends-with? (.getName f) ".edn")))
            (.listFiles dir))))

(declare pack-held!)

(defn pack!
  "Consolidate a ticket's loose event files into events.pack + index:
  the pack is the CONCATENATION of the exact per-event hashed byte
  regions, so every event's sha256 still equals its id as a slice, and
  the pack itself gets a content-addressed twin name in the index for
  cheap fingerprinting. Loose .edn files are removed after the pack is
  fully written; signature sidecars stay loose (small, and coreutils
  verification of them needs the detached files). Appends after
  packing land loose and merge on read. Idempotent: already-packed
  events are carried over, loose newcomers join the new pack. `opts`
  takes :ops, the briko.fs FileOps the files are written through, and
  :exclude, a set of event ids the new pack leaves out; when that leaves
  no event, the pack and its index are removed. Only `quarantine-files!`
  excludes, after it has kept a copy of each excluded event.

  The whole run holds the ticket's lock (`ticket-lock-file`), so two runs,
  or a run and a quarantine, never interleave. `opts` takes :wait-ms, how
  long to wait for the lock (0 when absent); a lock still held then is an
  ex-info with :reason :store/busy, and nothing is touched. A lock file
  that cannot be opened is an ex-info with :reason :store/lock-failed."
  ([root ticket-id] (pack! root ticket-id nil))
  ([root ticket-id opts]
   (let [lf (ticket-lock-file root ticket-id)]
     (lock/locked lf (or (:wait-ms opts) 0)
                  #(throw (ex-info "another pack or quarantine of this ticket holds its lock"
                                   {:reason :store/busy :ticket (str ticket-id) :lock (str lf)}))
                  #(pack-held! root ticket-id opts)))))

(defn- pack-held!
  "`pack!` for a caller that holds the ticket's lock; never locks again."
  [root ticket-id {:keys [ops exclude]}]
  (let [dir (ticket-dir root ticket-id)
        ;; under the lock only append! changes the directory, and it only
        ;; adds files: a listed file missing here was removed outside tik,
        ;; and read-event fails the pack before it writes anything
        loose-files (loose-event-files dir)
        loose (mapv read-event loose-files)
        packed (read-packed-events dir)
        events (sort-by :event/id
                        (remove #(contains? exclude (:event/id %))
                                (vals (into {}
                                            (map (juxt :event/id identity))
                                            (concat packed loose)))))]
    (when (and (empty? events) (seq exclude))
      ;; the index leaves first, so a reader sees the old index over an
      ;; intact pack or no index at all
      (.delete (pack-index-file dir))
      (doseq [^File f (pack-files dir)] (.delete f))
      (doseq [^File f loose-files] (.delete f)))
    (when (seq events)
      (let [chunks (mapv #(.getBytes ^String
                           (canonical/emit (dissoc % :event/id))
                                     "UTF-8")
                         events)
            entries (loop [es events cs chunks off 0 acc []]
                      (if (empty? es)
                        acc
                        (recur (rest es) (rest cs)
                               (+ off (alength ^bytes (first cs)))
                               (conj acc {:id (:event/id (first es))
                                          :offset off
                                          :length (alength
                                                   ^bytes (first cs))}))))
            ^bytes joined (byte-array (mapcat seq chunks))
            address (canonical/address-of-bytes joined)
            current (named-pack-file dir address)]
        ;; packing is all-or-nothing. The new pack lands under its own
        ;; content address beside the old one, so the index in place
        ;; keeps describing intact bytes until the new index replaces it
        ;; atomically; a write that does not happen throws before
        ;; anything is deleted
        (write-atomically! current joined ops)
        (write-atomically! (pack-index-file dir)
                           (.getBytes ^String (edn/write-string {:pack address :entries entries}) "UTF-8")
                           ops)
        ;; loose files and superseded packs leave only once the pack
        ;; AND its index are durable
        (doseq [^File f loose-files] (.delete f))
        (doseq [^File f (pack-files dir) :when (not= f current)] (.delete f))
        {:packed (count events) :pack address}))))

(defn- create-once!
  "Create `f` holding `b` through briko.fs/atomic-create!, which links the
  staged file into place and refuses when anything holds the name, so a
  file is never replaced. Answers true when this call created `f`, false
  when the name was taken. The file is rw-r--r--, readable like a file
  written under the usual umask; where the umask removes part of that and
  the open file cannot be reached to add it back, as on macOS, it is
  created rw-------, the narrower of the two."
  [^File f ^bytes b ops]
  (let [create (fn [mode]
                 (bfs/atomic-create! (str f) b (cond-> {:mode mode} ops (assoc :ops ops))))
        refused? (fn [e type] (= type (:type (ex-data e))))]
    (try
      (try (create "rw-r--r--")
           (catch clojure.lang.ExceptionInfo e
             (if (refused? e :briko.fs/not-posix)
               (create "rw-------")
               (throw e))))
      true
      (catch clojure.lang.ExceptionInfo e
        (if (refused? e :briko.fs/exists)
          false
          (throw e))))))

(defn quarantine-dir
  "Where the file store at `root` keeps the quarantined events of ticket
  `ticket-id`: quarantine/<id>/, outside tickets/, so no listing of the
  store's tickets and no export of its ticket files reads it."
  ^File [root ticket-id]
  (io/file root "quarantine" (check-ticket-id! ticket-id)))

(declare sidecar-file-name? file-names)

(def ^:private quarantine-wait-ms
  "How long a quarantine waits for a pack of the same ticket: one takes
  milliseconds to seconds."
  30000)

(declare quarantine-held!)

(defn- quarantine-files!
  "p/quarantine! for the file store at `root`. Each event and each of its
  sidecars is first created in the quarantine with the store's bytes and
  checked there, and only then leaves the ticket's directory: a packed
  event by a new pack without it, a loose one and every sidecar by
  deletion. A run cut short leaves copies in both places, and the next
  run finishes the move. The whole run holds the ticket's lock, so no pack
  folds a loose event back in between the copy and the deletion; it waits
  up to `quarantine-wait-ms` for the lock and then fails with
  :store/busy."
  [root ops ticket-id event-ids read-bytes]
  (let [lf (ticket-lock-file root ticket-id)]
    (lock/locked lf quarantine-wait-ms
                 #(throw (ex-info "another pack or quarantine of this ticket holds its lock"
                                  {:reason :store/busy :ticket (str ticket-id) :lock (str lf)}))
                 #(quarantine-held! root ops ticket-id event-ids read-bytes))))

(defn- quarantine-held!
  "`quarantine-files!` for a caller that holds the ticket's lock."
  [root ops ticket-id event-ids read-bytes]
  (let [dir (ticket-dir root ticket-id)
        names (file-names dir)
        packed (set (map :id (:entries (read-pack-index dir))))
        held (into packed (keep #(when (str/ends-with? % ".edn") (subs % 0 (- (count %) 4))))
                   names)
        ids (into (sorted-set) (filter held) event-ids)
        qdir (quarantine-dir root ticket-id)
        sidecars (filter #(and (sidecar-file-name? %) (contains? ids (p/sidecar-target %)))
                         names)]
    (when (seq ids)
      (.mkdirs qdir)
      (doseq [id ids
              :let [f (io/file qdir (str id ".edn"))]]
        (when-not (holds-event? f id)
          (write-atomically! f (read-bytes id) ops))
        (when-not (holds-event? f id)
          (throw (ex-info "the quarantine's copy does not hash to its id; nothing left the store"
                          {:reason :quarantine/copy-failed :ticket (str ticket-id) :id id}))))
      (doseq [n sidecars
              :let [b (file-bytes (io/file dir n))
                    f (io/file qdir n)]]
        (when-not (java.util.Arrays/equals ^bytes b ^bytes (file-bytes f))
          (write-atomically! f b ops)))
      (when (seq (filter packed ids))
        (pack-held! root ticket-id {:ops ops :exclude ids}))
      (doseq [id ids] (.delete (io/file dir (str id ".edn"))))
      (doseq [n sidecars] (.delete (io/file dir n))))
    (vec ids)))

(defn- quarantined-files
  "The ids of the events the file store at `root` holds in the quarantine
  of ticket `ticket-id`."
  [root ticket-id]
  (into #{} (keep #(when (str/ends-with? % ".edn")
                     (let [id (subs % 0 (- (count %) 4))] (when (p/address? id) id))))
        (file-names (quarantine-dir root ticket-id))))

(defn- ticket-dir?
  "Whether `f`, an entry of the tickets directory, is a directory. The one
  stat a listing makes per ticket it reports."
  [^File f]
  (.isDirectory f))

(defn- ticket-entries
  "The ticket ids below `root` whose id satisfies `keep-id?`, in listing
  order. A ticket directory's name IS its uuid identity, so only a uuid
  names a ticket; a stray non-uuid entry (.gitkeep, an editor tmp dir)
  is simply not a ticket and is skipped, never a crash. The name decides
  before the directory is stat'ed, so an id `keep-id?` refuses costs no
  stat."
  [root keep-id?]
  (let [dir (io/file root "tickets")]
    (if (.isDirectory dir)
      (into []
            (keep (fn [^File f]
                    (when-let [id (try (java.util.UUID/fromString (.getName f))
                                       (catch IllegalArgumentException _ nil))]
                      (when (and (keep-id? id) (ticket-dir? f))
                        id))))
            (.listFiles dir))
      [])))

;; A canonical uuid names at most one directory, so its lookup is one stat.
;; Every other spelling - a prefix, an id in upper case - and an id whose
;; directory is missing go to the listing, which answers them as it always has.
(defn- full-id-entry
  "[id] when `p` is a canonical uuid whose ticket directory exists below
  `root`, else nil."
  [root ^String p]
  (when (= 36 (count p))
    (when-let [id (try (java.util.UUID/fromString p)
                       (catch IllegalArgumentException _ nil))]
      (when (and (= p (str id)) (ticket-dir? (io/file root "tickets" p)))
        [id]))))

(defn- file-names
  "The names of the files in `dir`, none when it is no directory. A file
  briko.fs staged and a killed write left behind carries its target's
  name and is left out."
  [^File dir]
  (if (.isDirectory dir)
    (into [] (comp (filter #(.isFile ^File %))
                   (remove #(bfs/staged? (str %)))
                   (map #(.getName ^File %)))
          (.listFiles dir))
    []))

(defn- sidecar-file-name?
  "Whether the file name `n` in an events directory names a sidecar."
  [n]
  (or (str/includes? n ".csig.")
      (str/includes? n ".sig.")
      (str/includes? n ".pqsig.")
      (str/includes? n ".witness.")
      (str/includes? n ".pqwitness.")
      (str/includes? n ".cwitness.")))

(defn- held-events
  "The ids of the events the events directory `dir` holds, loose or
  packed, read from its listing and its pack index alone."
  [^File dir]
  (into (set (keep #(when (str/ends-with? % ".edn") (subs % 0 (- (count %) 4)))
                   (file-names dir)))
        (map :id)
        (:entries (read-pack-index dir))))

(defrecord FileStore [root ops]
  p/EventStore
  (append! [_ event]
    (let [dir (ticket-dir root (:event/ticket event))
          f (io/file dir (str (:event/id event) ".edn"))]
      (.mkdirs dir)
      ;; present means the bytes hash to the name: a torn file left by a
      ;; killed write is replaced by the next append of the same event
      (when-not (holds-event? f (:event/id event))
        ;; EXACT canonical bytes of the hashed region — the event WITHOUT
        ;; :event/id (ADR 0007). Written as UTF-8, the charset the id is
        ;; hashed over (canonical/sha256-hex), so sha256sum(file) = filename
        ;; = event id holds on any locale — verify L0 stays coreutils-checkable.
        (write-atomically! f (.getBytes (canonical/emit (dissoc event :event/id)) "UTF-8") ops))
      event))
  (events [_ ticket-id]
    (let [dir (ticket-dir root ticket-id)]
      (if (.isDirectory dir)
        ;; only *.edn holds events; .sig.* sidecars are endorsements of
        ;; the claim, never the claim (ADR 0007). Packed and loose
        ;; events merge — loose wins ties (it cannot actually differ:
        ;; same id means same bytes)
        ;; loose files before the index, the reverse of a pack's write
        ;; order: a file that vanished after the listing is in the index
        (let [loose (into [] (keep read-loose-event) (loose-event-files dir))
              loose-ids (into #{} (map :event/id) loose)]
          (into loose
                (remove #(contains? loose-ids (:event/id %))
                        (read-packed-events dir))))
        [])))
  (ticket-ids [_]
    (ticket-entries root (constantly true)))
  (has-event? [_ ticket-id event-id]
    ;; loose or packed, in this ticket's directory alone
    (let [dir (ticket-dir root ticket-id)]
      (boolean
       (or (.isFile (io/file dir (str event-id ".edn")))
           (some #(= event-id (:id %))
                 (:entries (read-pack-index dir)))))))
  (event-bytes [_ ticket-id event-id]
    ;; pack-aware, like `events`/`has-event?`: `pack!` deletes the loose
    ;; <id>.edn after folding it into events.pack, so a packed event's
    ;; bytes must come from its pack slice — else verify/sign/witness see
    ;; nil for a still-present event.
    (let [dir (ticket-dir root ticket-id)]
      (or (file-bytes (io/file dir (str event-id ".edn")))
          (with-current-pack
            dir
            (fn [index]
              (some->> (:entries index)
                       (some #(when (= event-id (:id %)) %))
                       (pack-slice dir index)))))))
  (put-sidecar! [this ticket-id name bytes]
    ;; a sidecar lives beside the event it endorses, so sha256sum(<id>.edn)
    ;; stays auditable with the .csig./.sig./.pqsig./.witness./.pqwitness./.cwitness. file
    ;; alongside. Of two writers racing on one name exactly one creates
    ;; the file (create-once!), and the other compares what it finds.
    (p/check-sidecar! this ticket-id name)
    (check-bytes! bytes)
    (let [f (io/file (ticket-dir root ticket-id) name)
          existing (fn []
                     (when (.isFile f)
                       (if (java.util.Arrays/equals ^bytes bytes (file-bytes f))
                         :present
                         (p/sidecar-exists! ticket-id name))))]
      (or (existing)
          (if (create-once! f bytes ops)
            :stored
            (existing)))))
  (sidecar-names [_ ticket-id]
    (filterv sidecar-file-name? (file-names (ticket-dir root ticket-id))))
  (read-sidecar [_ ticket-id name]
    (file-bytes (io/file (ticket-dir root ticket-id) name)))

  p/Quarantine
  (quarantine! [this ticket-id event-ids]
    (check-ticket-id! ticket-id)
    (quarantine-files! root ops ticket-id event-ids #(p/event-bytes this ticket-id %)))
  (quarantined-ids [_ ticket-id]
    (quarantined-files root ticket-id))
  (quarantined-bytes [_ ticket-id event-id]
    (p/check-address! event-id)
    (file-bytes (io/file (quarantine-dir root ticket-id) (str event-id ".edn"))))

  p/Inventory
  (inventory [_]
    (into {}
          (for [t (ticket-entries root (constantly true))
                :let [dir (ticket-dir root t)]]
            [(str t) {:events (held-events dir)
                      :sidecars (into #{} (filter sidecar-file-name?) (file-names dir))}])))

  p/DefinitionStore
  (put-definition! [_ hash bytes] (put-definition-file! root ops hash bytes))
  (definition-bytes [_ hash] (definition-file-bytes root hash))
  (definition-hashes [_] (definition-file-hashes root))

  p/TrustInputs
  (put-trust-input! [_ name bytes] (put-trust-file! root ops name bytes))
  (trust-input-bytes [_ name] (trust-file-bytes root name))
  (trust-input-names [_] (trust-file-names root))
  (delete-trust-input! [_ name] (delete-trust-file! root name))

  p/BlobStore
  (put-blob! [_ ticket-id hash bytes]
    (put-blob-file! (ticket-blob-dir root ticket-id) ops hash bytes))
  (blob-bytes [_ ticket-id hash]
    (blob-file-bytes (ticket-blob-dir root ticket-id) hash))
  (blob-hashes [_ ticket-id]
    (blob-file-hashes (ticket-blob-dir root ticket-id)))
  (delete-blob! [_ ticket-id hash]
    (delete-blob-file! (ticket-blob-dir root ticket-id) hash))

  p/TicketLookup
  ;; the id a prefix is matched against is the directory's name, so only
  ;; a directory whose name matches is stat'ed, and a full id is stat'ed
  ;; without listing the directory
  (ticket-ids-with-prefix [_ prefix]
    (let [p (str prefix)]
      (or (full-id-entry root p)
          (ticket-entries root #(str/starts-with? (str %) p))))))

(defn file-store
  "The file store at `root`. `opts` takes :ops, the briko.fs FileOps its
  files are written through (the real ones when nil)."
  ([root] (file-store root nil))
  ([root {:keys [ops]}] (->FileStore root ops)))

(def ^:private create-marker
  "The bytes every :ticket/create event holds. An EDN keyword has no
  escape syntax and the canonical readers make no keyword, so an event
  whose :event/type is :ticket/create spells it out literally."
  ":ticket/create")

(defn- loose-text
  "The text of the loose event file `f`, or nil when `f` is no regular
  file, which `events` skips as well. The file is read first and checked
  only when the read fails: across a store of 20000 event files, two stats
  per file cost as much time as reading every file."
  [^File f]
  (try (String. (Files/readAllBytes (.toPath f)) "UTF-8")
       (catch java.io.IOException e
         (when (.isFile f) (throw e)))))

(defn create-candidates
  "A superset of the :ticket/create events of ticket `ticket-id` in store
  `s`, read without parsing the rest of its log. On a file store that is
  every loose event file whose bytes hold :ticket/create, parsed, plus
  every packed event; any other store returns the whole log. A store
  that wraps a file store (p/backing-store) is read through it. Throws
  when a candidate cannot be read, as `events` does for any file it reads."
  [s ticket-id]
  (if (instance? FileStore (p/backing-store s))
    (let [dir (ticket-dir (:root (p/backing-store s)) ticket-id)]
      (if (.isDirectory dir)
        ;; loose files before the index, as `events` reads them
        (let [loose (into []
                          (keep (fn [^File f]
                                  (when (str/ends-with? (.getName f) ".edn")
                                    (when-let [text (loose-text f)]
                                      (when (str/includes? text create-marker)
                                        (parse-event text
                                                     (str/replace (.getName f) #"\.edn$" "")
                                                     {:file (str f)}))))))
                          (.listFiles dir))]
          (into (read-packed-events dir) loose))
        []))
    (p/events s ticket-id)))
