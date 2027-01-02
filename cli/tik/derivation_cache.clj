;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.derivation-cache
  "The warm derivation cache of a long-running server (ADR 0052): one
  derived record per ticket, kept in memory across requests, so a board
  or a listing re-derives only the tickets whose inputs changed.

  Derivation is a pure function of four inputs, and the cache key names
  every one of them:

  - the ticket's event set. A store without event directories (the
    SQLite store) names it by the ticket's change token (store/Changes),
    and a pass over every ticket asks the store once for the tickets
    that changed since the pass before (`changes!`). Such a token holds
    within this process only, so no record kept on disk may be keyed by
    it. A file store names it by a digest of the names in its event directory
    (event files are content-addressed, so a new event, a migration to a
    reprocessed definition, a pack or a new signature is a new name),
    with the size and modification time of the pack files, whose names
    may be reused; the names are listed again only when the directory's
    modification time says they may have changed (see `quiet-listing?`);
  - the pinned definition: its content hash, and the size and
    modification time of the archived file, so an archive edited in place
    is noticed; a ticket whose pin is not archived derives under the
    mutable named file and is never cached;
  - the store salt: the digests of actors, signatures.edn and
    pq-signers, the token of the role source (tik.role-source), and the
    token of what the store credits (the anchors and
    the reader's pin, tik.credit), which change who counts without
    touching any ticket;
  - now: a record is valid from the instant it was derived until the next
    instant at which a guard could change its verdict (see
    `tik.cli-core/horizon`).

  The record is derived state and never authoritative (ADR 0013): it is
  served only when every key part matches, `clear!` throws it away at no
  cost but time, and nothing is written to disk. Derivation credits only
  the events a composite signature or the migration anchor covers
  (ADR 0055 point 6), and every input of that verdict is in the key
  except the identity registry's delegations, so a record whose credit
  rests on one is never cached.

  A record also carries every field a tik.select predicate reads
  (`selector-only-keys`, beside :facts, :process and :current), so a
  server answers any selector from it, and under :lens what the
  single-ticket lenses print beyond the board's fields (`lens-fields`),
  so a server answers status and explain from it. The record of a
  dispatch-policy ticket, and of no other, carries the signed policy
  under :dispatch (tik.dispatch-policy/dispatch-of). The sidecar names
  behind :unsigned? are part of the event set's token."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.credit :as credit]
            [tik.dispatch-policy :as dispatch-policy]
            [tik.explain :as explain]
            [tik.lint :as lint]
            [tik.next :as next-lens]
            [tik.process :as process]
            [tik.reduce :as red]
            [tik.role-source :as membership]
            [tik.stage :as stage]
            [tik.store.protocol :as store]
            [tik.verify :as verify])
  (:import (java.io File)
           (java.nio.file Files)
           (java.time Instant)))

(def ^:dynamic *warm*
  "nil, or while a long-running server answers one request, the scope of
  that request (`request-scope`): lenses with a disk-cached fast path for
  one-shot commands read the warm records instead, and every lens of the
  request reads the same records, derived at one instant."
  nil)

(def ^:private ^:dynamic *warming*
  "True on the thread of the pass a server starts when it begins to
  listen, which must not wait for itself."
  false)

(defonce ^{:doc "Every store's warm state, by canonical store root:
  {root {:entries {ticket-id record} :definitions {path [stamp process]}
  :standing {name standing}}}.
  Keyed by root because a multi-store backend serves several stores from
  one process, and one store's records must never answer for another."}
  state
  (atom {}))

(defn clear!
  "Throw away every warm record of every store."
  []
  (reset! state {}))

(defn- root-key
  "The canonical root of the bound store, the key of its warm state."
  []
  (str (.getCanonicalFile (io/file (core/root)))))

(defn- file-digest
  "sha256 of `f`'s bytes, or \"absent\"."
  [^File f]
  (if (.isFile f)
    (canonical/sha256-hex-bytes (Files/readAllBytes (.toPath f)))
    "absent"))

(def salt-files
  "The store files every ticket's derivation or verification reads
  besides its own log and the store's role source."
  ["actors" "signatures.edn" "pq-signers"])

(defn store-salt
  "A digest of the files in `salt-files`, the token of the role source
  (tik.role-source) and the token of what the store credits (tik.credit:
  `actors`, the anchors and the reader's pin). A
  change to any of them makes every warm record of the store stale."
  []
  (canonical/sha256-hex
   (str (str/join "\n" (map #(str % " " (file-digest (io/file (core/root) %))) salt-files))
        "\nroles " (core/role-token)
        "\ncredit " (:token (core/credit-context (core/the-store))))))

(defn- stat
  "The size and modification time of `f`, for files whose name may be
  rewritten in place."
  [^File f]
  (str (.length f) "@" (.lastModified f)))

(defn event-token
  "The identity of ticket `id`'s event set. For a file store, whose event
  directories lie under `tickets-dir`, every name in the ticket's event
  directory, sorted, with the size and modification time of the pack
  files (`events.*`), whose names a repack may reuse; it is kept as the
  names themselves, since comparing them costs less than digesting
  them. A store without event directories (`tickets-dir` nil) is asked
  for its change token instead (`current-token`); this digest of the
  event ids and sidecar names read through the store answers only for a
  ticket such a store holds no event of."
  [s ^File tickets-dir id]
  (let [d (when tickets-dir (io/file tickets-dir (str id) "events"))]
    (if (and d (.isDirectory ^File d))
      (str/join "\n"
                (sort (for [^File f (.listFiles ^File d)
                            :let [n (.getName f)]]
                        (if (str/starts-with? n "events.") (str n " " (stat f)) n))))
      (canonical/sha256-hex
       (str/join "\n"
                 (concat (sort (map (comp str :event/id) (store/events s id)))
                         (sort (store/sidecar-names s id))))))))

(def racy-ms
  "How old a directory's modification time must be, at the moment its
  names are listed, before that time alone may vouch for the listing.
  It exceeds the timestamp granularity of every filesystem tik stores
  live on (two seconds on FAT, a clock tick on ext4 and btrfs)."
  2000)

(defn quiet-listing?
  "Can the modification time `mtime` of an event directory, read at
  `listed-at` (epoch ms, read before `mtime`) just before its `names`
  were listed, stand in for listing it again while it stays the same?

  Adding, removing or renaming a name sets the directory's modification
  time to the moment of the change, so an unchanged time means unchanged
  names, unless the change fell in the same timestamp tick as `mtime`.
  That can only happen to a directory changed shortly before it was
  listed, so a time younger than `racy-ms` at `listed-at` never vouches
  (git's racy-clean rule). Pack files (`events.*`) are rewritten under
  their own names, which leaves the directory's time alone, so a
  directory holding one is always listed."
  [names mtime listed-at]
  (and (pos? mtime)
       (< (+ mtime racy-ms) listed-at)
       (not-any? #(str/starts-with? % "events.") names)))

(defn- listing
  "{:token :mtime :quiet?}: ticket `id`'s `event-token`, with the
  modification time of its event directory read just before the token
  and whether that time may vouch for the token later (`quiet-listing?`).
  A store without event directories has no :mtime and is never quiet."
  [s ^File tickets-dir id]
  (let [d (when tickets-dir (io/file tickets-dir (str id) "events"))
        listed-at (System/currentTimeMillis)
        mtime (if d (.lastModified ^File d) 0)
        tok (event-token s tickets-dir id)]
    {:token tok
     :mtime mtime
     :quiet? (quiet-listing? (when (pos? mtime) (str/split-lines tok)) mtime listed-at)}))

(defn- ticket-uuid
  "The ticket id the text `t` of a store's ticket column holds."
  [t]
  (or (parse-uuid t)
      (throw (ex-info "ticket column does not hold a uuid"
                      {:reason :store/corrupt :value t}))))

(defn- changes!
  "{:cursor :tokens :ids} of store `s`, which keeps no event directories:
  the change token of every ticket it holds an event of, and those
  tickets' ids in the order of their text, brought up to date by one
  question to the store, what changed since the cursor kept from the
  question before (store/changes-since). The tickets it names are
  marked with their new tokens, those without an event any more are
  dropped, and a whole answer replaces everything kept. The result is
  stored only over the state the question started from, so of two
  passes at once neither puts an older cursor over a newer one."
  [s]
  (let [rk (root-key)]
    (loop []
      (let [held (get-in @state [rk :changes])
            {:keys [cursor whole? tokens]} (store/changes-since s (:cursor held))
            fresh (if (and held (not whole?) (empty? tokens) (= cursor (:cursor held)))
                    held
                    (let [tokens (reduce-kv (fn [m id tok] (if tok (assoc m id tok) (dissoc m id)))
                                            (if whole? {} (:tokens held))
                                            tokens)]
                      {:cursor cursor
                       :tokens tokens
                       :ids (delay (mapv ticket-uuid (sort (keys tokens))))}))
            after (swap! state (fn [st]
                                 (if (identical? held (get-in st [rk :changes]))
                                   (assoc-in st [rk :changes] fresh)
                                   st)))]
        (if (identical? fresh (get-in after [rk :changes]))
          fresh
          (recur))))))

(defn current-token
  "[listing listed?]: ticket `id`'s listing. A store without event
  directories names the ticket by its change token: the one out of
  `tokens`, read once for a pass over every ticket (`changes!`), else
  the ticket's own, asked alone. No directory vouches for such a token,
  so it is asked at every pass and never quiet; it is read here, before
  any event of the ticket, so a write in between leaves an older token
  on newer content and the next read derives again. A store with event
  directories takes the listing from the warm `entry` without touching
  its event names when its directory is quiet and its modification time
  unchanged, else lists afresh."
  [s ^File tickets-dir id entry tokens]
  (if-let [tok (when-not tickets-dir
                 (if tokens (get tokens (str id)) (store/change-token s id)))]
    [{:token tok :mtime 0 :quiet? false} false]
    (if (and (:quiet? entry)
             tickets-dir
             (= (:mtime entry) (.lastModified (io/file tickets-dir (str id) "events"))))
      [(select-keys entry [:token :mtime :quiet?]) false]
      [(listing s tickets-dir id) true])))

(defn listing-pass
  "{:ids :token-of} for one pass over the tickets of store `s`: the ids
  of its tickets, and a function of a ticket id that answers the
  identity of the ticket's event set. A store without event directories
  answers both from one question to the store (`changes!`); any other
  from store/ticket-ids and `event-token`."
  [s ^File tickets-dir]
  (if tickets-dir
    {:ids (store/ticket-ids s)
     :token-of #(event-token s tickets-dir %)}
    (let [{:keys [tokens ids]} (changes! s)]
      {:ids @ids
       :token-of #(or (get tokens (str %)) (event-token s tickets-dir %))})))

(defn- definition-stamp
  "The size and modification time of the archived definition `hash`, or
  nil when it is not archived."
  [hash]
  (when hash
    (let [f (core/by-hash-file hash)]
      (when (.isFile f) (stat f)))))

(defn- load-definition
  "The pinned definition of ticket state `ticket-state`, of which it reads
  :process-hash and, without an archived pin, :process. Parsed once per
  archived file and stamp; a ticket without an archived pin falls back to
  core/load-pinned-process unmemoized."
  [rk ticket-state]
  (let [hash (:process-hash ticket-state)
        stamp (definition-stamp hash)
        path (some-> hash core/by-hash-file str)]
    (if-not stamp
      (core/load-pinned-process ticket-state)
      (let [[cached-stamp proc] (get-in @state [rk :definitions path])]
        (if (= stamp cached-stamp)
          proc
          (let [proc (core/load-pinned-process ticket-state)]
            (swap! state assoc-in [rk :definitions path] [stamp proc])
            proc))))))

(defn- standing-stamp
  "What the standing of the named definition `nm`, whose content hashes to
  `hash`, depends on: the named file's stamp `named`, every archived file
  of the hash (the definition and the signatures beside it), out of
  `archived` by hash, and the digest of `actors`."
  [named hash archived actors]
  [named (get archived hash) actors])

(defn definition-standing
  "How every named definition of the store stands, by name: {name {:hash
  :lint-error :publishers}}, :lint-error being the message of its first
  lint error or nil and :publishers the registered actors whose
  publication signature over it verifies. With `wanted?`, called with
  {:process :hash}, only the definitions it selects.

  Linting a definition and verifying its signatures is remembered in the
  store's warm state for as long as the named file, the archived file,
  the signatures beside it and `actors` stay the same."
  ([] (definition-standing (constantly true)))
  ([wanted?]
   (let [rk (root-key)
         names (core/available-processes)
         actors (file-digest (io/file (core/root) "actors"))
         archived (update-vals (group-by #(first (str/split (.getName ^File %) #"\." 2))
                                         (.listFiles (io/file (core/root) "processes" "by-hash")))
                               (fn [fs] (vec (sort (for [^File f fs] (str (.getName f) " " (stat f)))))))
         held (get-in @state [rk :standing])
         standing (into {}
                        (for [nm names
                              :let [named (stat (core/process-file nm))
                                    {:keys [stamp] :as known} (get held nm)
                                    same? (= named (first stamp))
                                    proc (when-not same? (core/load-process nm))
                                    hash (if same? (:hash known) (process/process-hash proc))]
                              :when (wanted? {:process nm :hash hash})
                              :let [now (standing-stamp named hash archived actors)]]
                          [nm (if (= now stamp)
                                known
                                {:stamp now
                                 :hash hash
                                 :lint-error (if same?
                                               (:lint-error known)
                                               (:msg (first (filter #(= :error (:level %)) (lint/lint proc)))))
                                 :publishers (core/definition-publishers hash)})]))]
     (swap! state update-in [rk :standing] #(select-keys (merge % standing) names))
     (update-vals standing #(dissoc % :stamp)))))

(def selector-only-keys
  "The keys of a record no board or data body renders: the ones only a
  selector reads (tik.select), :lens, which only the single-ticket
  lenses read, :trail, which only a ranking reads (tik.ranking), and
  :dispatch, which only a dispatcher's answer reads (tik.dispatching)."
  #{:haystack :actors :waits-on :derived-from :disputed? :conflicted? :unsigned? :lens :trail :dispatch})

(defn lens-fields
  "What tik status and tik explain print about a ticket beyond the fields
  of a board row, from its folded `state`, its pinned `process` and the
  events the store does not credit:

    :version     the version of the pinned definition
    :facts       {path {:status :value :by :note}} for every path the
                 fold holds, whatever its status, in the fold's order;
                 links and the title override are left out, since each
                 has a field of its own
    :uncredited  the uncredited events with their reasons, [] when
                 every event is credited

  The one definition of them: the lens that folds a ticket itself and the
  warm record a server answers from both take them from here, so both
  print the same."
  [state process uncredited]
  {:version (or (:process/version process) (:process-version state))
   :facts (into {} (for [[path _] (:facts state)
                         :when (not (or (= :link (first path)) (= [:title] path)))]
                     [path (select-keys (red/fact-status state path) [:status :value :by :note])]))
   :uncredited (or uncredited [])})

(defn- derive-record
  "The full derived record of ticket `id` at `t`: what the board and the
  listing render, with no event kept. :registry? says whether the ticket
  is part of the trust base; it is read off the whole log, because
  tik.verify/registry-tickets counts a create event whether or not the
  fold keeps it. An unsettled ticket's record holds under :trail the
  history of whose turn it was (tik.next/trail), read off the fold that
  gives the reached set."
  [s t id ctx-opts]
  (let [{:keys [events log state process roles heads missing-parents credit-registry? uncredited] :as ctx}
        (core/ticket-ctx s id ctx-opts)
        {:keys [timeline sticky-ever]} (stage/evolve process events roles t)
        reached (stage/reached-set process state t roles sticky-ever)
        settled? (next-lens/settled-reached? process reached)
        current (stage/current-stages process reached)
        {:keys [facts] :as fields} (core/selector-fields s id ctx reached)
        ;; explain and the contributions read off it fail together: the
        ;; record then keeps its row fields, and its readers see
        ;; :blocks-error where they would have read :blocks
        explained (try
                    (let [blocks (vec (explain/explain process events t roles reached state))]
                      {:blocks blocks
                       :contributions (next-lens/contributions id process events t roles reached blocks)})
                    (catch Exception e
                      {:blocks-error (or (ex-message e) (str e))}))
        blocks (:blocks explained [])]
    {:record (cond-> (merge
                       fields
                       {:id id
                        :title (core/display-title state)
                        :process-id (or (:process/id process) (:process state))
                        :process-hash (:process-hash state)
                        :current (set current)
                        :reached (set reached)
                        :settled? settled?
                        :parked? (contains? (set current) :parked)
                        :depth (if (seq current)
                                 (apply min (map #(count (stage/ancestor-closure process %)) current))
                                 -1)
                        :repo (red/fact-value state [:repo])
                        :describe (some facts [[:description] [:summary] [:statement]])
                        :blocks blocks
                        :roles (membership/without-authenticated roles)
                        :acts-next (if (:blocks-error explained)
                                     (core/acts-next-or-unknown process events t roles reached state)
                                     (core/acts-next-or-unknown process events t roles reached state blocks))
                        :links (vec (core/link-facts state))
                        :heads (vec (sort (map str heads)))
                        :registry? (boolean (some verify/identity-registry-create? log))
                        :lens (lens-fields state process uncredited)
                        :last-event-ms (reduce (fn [acc e] (max acc (inst-ms (:event/at e)))) 0 events)})
               (not settled?) (assoc :trail (next-lens/trail process timeline reached))
               (dispatch-policy/policy-ticket? process) (assoc :dispatch (dispatch-policy/dispatch-of state))
               (:contributions explained) (assoc :contributions (:contributions explained))
               (:blocks-error explained) (assoc :blocks-error (:blocks-error explained))
               (seq missing-parents) (assoc :missing-parents missing-parents))
     :until (core/horizon process events t)
     :uncacheable? (boolean (or credit-registry? (:blocks-error explained)))}))

(defn unexplained
  "Why a derived `record` holds no explain blocks and no contributions,
  or nil when it holds them: the message of a ticket that does not
  derive (:error) or of one whose explain alone failed (:blocks-error).
  A reader of :blocks or :contributions asks this first, so such a
  record is never read as a ticket without work."
  [record]
  (or (:error record) (:blocks-error record)))

(defn- fresh?
  "Does the warm `entry` answer for ticket token `tok`, salt `salt`,
  definition stamp `stamp` and instant `t`?"
  [entry tok salt stamp ^Instant t]
  (and entry
       (some? stamp)
       (= tok (:token entry))
       (= salt (:salt entry))
       (= stamp (:stamp entry))
       (not (.isBefore t ^Instant (:from entry)))
       (let [^Instant until (:until entry)]
         (or (nil? until) (.isBefore t until)))))

(defn- error-record
  "A ticket that cannot derive, as a visible record: aggregate views show
  it and keep going (core/error-row's shape plus :id)."
  [id e]
  (assoc (core/error-row id e) :id id :current #{:error} :reached #{} :facts {} :blocks []))

(defn- probe
  "{:hit [record tag-line]} when the warm entry of ticket `id` answers
  for `t` within one pass (see `pass`), else {:miss listing}: the cheap
  half of a record, which reads no event."
  [s ^Instant t id {:keys [rk tickets-dir salt stamp-of tokens]}]
  (let [entry (get-in @state [rk :entries id])
        [{tok :token :as lst} listed?] (current-token s tickets-dir id entry tokens)]
    (if (fresh? entry tok salt (stamp-of (:process-hash (:record entry))) t)
      (do (when (and listed? (not= (select-keys entry [:mtime :quiet?]) (dissoc lst :token)))
            ;; the same names, listed at a later time that may vouch
            ;; for them from now on
            (swap! state update-in [rk :entries id] #(if (= tok (:token %)) (merge % lst) %)))
          {:hit [(:record entry) (:tag-line entry)]})
      {:miss lst})))

(defn- derive-entry
  "[record tag-line]: ticket `id` derived at `t` from its `listing`, and
  cached. A record that cannot derive is an error record and is never
  cached, so a transient failure does not outlive the request; neither
  is a record whose definition is not archived, since the mutable named
  file can change unseen, nor one whose credit rests on a delegation."
  [s ^Instant t id {tok :token :as listing} {:keys [rk salt ctx-opts stamp-of]}]
  (let [uncached (str id " uncached " t)]
    (try
      (let [{:keys [record until uncacheable?]} (derive-record s t id @ctx-opts)
            stamp (when-not uncacheable? (stamp-of (:process-hash record)))]
        (if stamp
          (let [line (str id " " (canonical/sha256-hex tok) " " stamp " " t " " until)
                e (merge listing {:salt salt :stamp stamp :from t :until until
                                  :record record :tag-line line})]
            (swap! state assoc-in [rk :entries id] e)
            [record (if (fresh? e tok salt stamp t) line uncached)])
          [record uncached]))
      (catch Exception e
        [(error-record id e) uncached]))))

(defn- record*
  "[record tag-line]: the warm record of ticket `id` at `t` within one
  pass, and the line the entity tag digests for it."
  [s t id p]
  (let [{:keys [hit miss]} (probe s t id p)]
    (or hit (derive-entry s t id miss p))))

(def ^:private probe-chunk
  "Tickets probed per task: enough that a pass over thousands of warm
  tickets spawns tens of tasks rather than one per ticket."
  64)

(defn- probe-pass
  "What the probes and derivations of one pass over a store's tickets
  share: the store's key in `state`, its tickets directory (nil when it
  keeps none), its salt, a delay of the ticket-ctx options (the
  definition memo and the role source, read only when a record has to
  be derived; a source that is refused is left for each ticket to
  report, as ticket-ctx would), and the definition stamps, read once per
  definition. It answers for warm entries as it stands; a derivation
  needs the delegations read afresh first (`pass`). A pass over every
  ticket of a store without event directories adds :tokens, its change
  tokens (`records`); without them a probe asks the store for the one
  ticket's."
  []
  (let [rk (root-key)
        stamps (atom {})]
    {:rk rk
     :tickets-dir (when (nil? (core/db-path)) (io/file (core/root) "tickets"))
     :salt (store-salt)
     :ctx-opts (delay
                 (merge {:load-process #(load-definition rk %)}
                        (try {:role-source (core/role-source)}
                             (catch clojure.lang.ExceptionInfo _ {}))))
     :stamp-of (fn [hash]
                 (if (contains? @stamps hash)
                   (get @stamps hash)
                   (get (swap! stamps assoc hash (definition-stamp hash)) hash)))}))

(defn- pass
  "`probe-pass` for a pass that may derive: a delegation lives on the
  identity registry, which no salt file stamps, so the delegations are
  read afresh before the salt is taken and before any record is derived."
  []
  (credit/refresh-delegations!)
  (probe-pass))

(defn record
  "The derived record of ticket `id` of store `s` at `t`, from the warm
  cache when every input still matches."
  [s t id]
  (first (record* s t id (pass))))

(defn records
  "The derived record of every ticket of store `s` at `t`, in
  store/ticket-ids order, plus :tag, a digest of every input those
  records were derived from: the salt, each ticket's token and
  definition stamp, and each record's validity. Two calls with the same
  tag answered the same records, so it serves as an HTTP entity tag; a
  record that is not cached digests `t` and so never repeats a tag.
  Records of tickets that left the store are dropped from the cache."
  [s t]
  (when-let [warming (when-not *warming* (get-in @state [(root-key) :warming]))]
    ;; a pass started at server start derives the same records; waiting
    ;; for it turns this pass into cache hits instead of a second
    ;; derivation of every ticket competing for the same cores
    (deref warming))
  (let [{:keys [rk salt tickets-dir] :as p} (pass)
        changes (when-not tickets-dir (changes! s))
        p (assoc p :tokens (:tokens changes))
        ids (if changes @(:ids changes) (vec (store/ticket-ids s)))
        ;; tickets probe and derive independently; pmap's futures
        ;; carry the bound store context to their threads. Probing is a
        ;; stat per ticket, or a lookup in the change tokens read above,
        ;; so it runs in chunks; only the misses pay for a derivation,
        ;; each on its own task
        probes (into [] cat (pmap (fn [chunk] (mapv #(probe s t % p) chunk))
                                  (partition-all probe-chunk ids)))
        derived (into {} (pmap (fn [[id {:keys [miss]}]] [id (derive-entry s t id miss p)])
                               (remove (comp :hit second) (map vector ids probes))))
        pairs (mapv (fn [id {:keys [hit]}] (or hit (get derived id))) ids probes)]
    (swap! state update-in [rk :entries] #(select-keys % ids))
    {:rows (mapv first pairs)
     :tag (canonical/sha256-hex (str salt "\n" (str/join "\n" (map second pairs))))}))

(defn request-scope
  "A fresh scope for one request, to bind to *warm*."
  []
  (atom {}))

(defn warm-records
  "`records` of store `s`, derived once per request and store: the first
  call of a request derives at `t`, later ones answer the same rows and
  tag, so every lens of one response agrees. Outside a request scope it
  is `records`."
  [s t]
  (if-let [scope *warm*]
    (let [rk (root-key)]
      (or (get @scope rk)
          (get (swap! scope #(if (contains? % rk) % (assoc % rk (records s t)))) rk)))
    (records s t)))

(defn- scoped
  "The value under `k` in the request scope `scope`, computed by `f` when
  the scope holds none; every later reader of the request gets the value
  the first one stored."
  [scope k f]
  (let [held (get @scope k ::none)]
    (if (= ::none held)
      (let [v (f)]
        (get (swap! scope #(if (contains? % k) % (assoc % k v))) k))
      held)))

(defn record-of
  "The derived record of ticket `id` of store `s` at `t`, for a lens that
  shows a few tickets rather than the store. It never waits for the pass
  a starting server runs, and looks at no other ticket.

  Inside a request scope the record is kept for the rest of the request,
  so every part of one answer reads the same record; a request that
  already holds the records of the whole store (`warm-records`) answers
  from those. The store's salt is computed once per request. A warm
  entry that no longer answers for the ticket's events, the salt, its
  definition or `t` is derived again before it is answered, after the
  delegations were read afresh, once per request. Outside a request
  scope it is `record`."
  [s t id]
  (if-let [scope *warm*]
    (let [rk (root-key)]
      (scoped scope [rk :record id]
              (fn []
                (if-let [all (get @scope rk)]
                  (get (scoped scope [rk :by-id] #(into {} (map (juxt :id identity)) (:rows all))) id)
                  (let [p (scoped scope [rk :pass] probe-pass)
                        {:keys [hit miss]} (probe s t id p)]
                    (first (or hit
                               (do (scoped scope [rk :delegations]
                                           #(do (credit/refresh-delegations!) true))
                                   (derive-entry s t id miss p)))))))))
    (record s t id)))

(defn open-records
  "{:open :settled}: the records of the tickets of store `s` that are not
  settled at `t`, and the ids of the settled ones. A ticket that does not
  derive is open and shows its error. Inside a request scope both come
  from the request's `warm-records`; a one-shot command derives only the
  tickets whose row in the disk cache is not settled."
  [s t]
  (if *warm*
    (let [{settled true open false} (group-by (comp boolean :settled?) (:rows (warm-records s t)))]
      {:open (vec open) :settled (mapv :id settled)})
    (let [settled? #(:settled? (core/ticket-row s t %))
          {settled true open false} (group-by (comp boolean settled?) (store/ticket-ids s))
          p (pass)]
      {:open (into [] (map first) (pmap #(record* s t % p) open))
       :settled (vec settled)})))

(defn definition-of
  "The pinned definition a derived `record` was derived under, parsed
  once per archived file and stamp."
  [record]
  (load-definition (root-key) (select-keys record [:process-hash :process])))

(defn warm-in-background!
  "Derive every ticket of the bound store on another thread, so the first
  request after a server starts finds its records warm. The thread
  carries the caller's store context. A failure is dropped: the next
  request derives again and reports it."
  []
  (let [rk (root-key)
        done (promise)]
    (swap! state assoc-in [rk :warming] done)
    (future
      (try (binding [*warm* nil *warming* true]
             (records (core/the-store) (core/now)))
           (catch Throwable _ nil)
           (finally
             (swap! state update rk dissoc :warming)
             (deliver done true))))))
