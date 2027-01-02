;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store.protocol
  "The storage seam. Anything that can store immutable, content-addressed
  event blobs and reconcile sets is a valid backend: EDN files in git
  (Phase 0), SQLite (all-in-one container), PostgreSQL, XTDB.

  Sync between any two stores is git-style have/want set reconciliation over
  event ids — the server is just a well-connected replica.

  Beside the events, a store holds three kinds of input that derivation and
  verification read: the process definitions tickets pin, the trust inputs
  signatures are checked against, and the blobs artifacts name. Each has a
  protocol of its own, so a backend without a filesystem per store can hold
  them as well as one with."
  (:require [clojure.string :as str]
            [tik.canonical :as canonical]))

(defprotocol EventStore
  (append! [store event]
    "Persist an event. Idempotent: appending an already-present event id is
    a no-op (union semantics).")
  (events [store ticket-id]
    "All events for a ticket, unordered (the reducer orders).")
  (ticket-ids [store]
    "All known ticket ids.")
  (has-event? [store ticket-id event-id]
    "Whether ticket `ticket-id` holds the event `event-id` — the primitive
    of have/want reconciliation. Every caller in a sync knows the ticket,
    and naming it lets a backend answer from that ticket alone.")
  (event-bytes [store ticket-id event-id]
    "The EXACT stored bytes of one event (the hashed region), for
    signature verification, or nil if absent. Bytes, not a parsed event —
    signatures endorse bytes.")
  (put-sidecar! [store ticket-id name bytes]
    "Persist a detached sidecar (an ssh-keygen signature or witness) under
    `name` for `ticket-id`, and answer :stored, or :present when the same
    bytes already stand under `name`. Add-only: other bytes under a name
    already taken are refused with :sidecar/exists, so no writer replaces
    another's endorsement. A name outside the sidecar grammar
    (`sidecar-target`) is refused with :sidecar/malformed-name, and one
    whose event the ticket does not hold with :sidecar/no-event (`check-sidecar!`).
    Sidecars are endorsements OF stored bytes, never events themselves
    (ADR 0007) — where they live is the backend's business: files beside
    the event, or a table row.")
  (sidecar-names [store ticket-id]
    "All sidecar names stored for `ticket-id` (callers filter by the
    `<id>.sig.`/`<head>.witness.` prefix they care about).")
  (read-sidecar [store ticket-id name]
    "The bytes of one sidecar, or nil if absent."))

(defprotocol TicketLookup
  (ticket-ids-with-prefix [store prefix]
    "The ids of `ticket-ids` whose text starts with the string `prefix`,
    in `ticket-ids` order. A backend that can tell from an id alone that
    it cannot match skips confirming that ticket, so naming one ticket
    costs less than listing every ticket."))

;; Any EventStore answers from its full listing; a backend with a
;; cheaper answer implements the protocol itself.
(extend-protocol TicketLookup
  Object
  (ticket-ids-with-prefix [store prefix]
    (let [p (str prefix)]
      (filterv #(str/starts-with? (str %) p) (ticket-ids store)))))

(defprotocol Inventory
  (inventory [store]
    "What the store holds, by ticket: {<ticket id as a string> {:events
    #{event id} :sidecars #{sidecar name}}}. It names what a copy of the
    store must hold without reading an event, so comparing two stores
    costs a listing of each rather than a parse of every event."))

;; Any EventStore answers from its reads; a backend that can list without
;; parsing implements the protocol itself.
(extend-protocol Inventory
  #?(:clj Object :cljs default)
  (inventory [store]
    (into {}
          (for [t (ticket-ids store)]
            [(str t) {:events (into #{} (map :event/id) (events store t))
                      :sidecars (set (sidecar-names store t))}]))))

(defprotocol Changes
  (changes-since [store cursor]
    "{:cursor c :whole? bool :tokens {<ticket id as a string> token}}:
    what changed in the store after `cursor`, the :cursor of an earlier
    answer, from one read of the store that parses no event.

    :tokens names the tickets whose events or sidecars changed since,
    whichever way: an event appended, a sidecar stored, a row moved into
    the quarantine or deleted. The token of a ticket is a string that is
    the same exactly while its events and sidecars are; a ticket that
    holds no event any more has the token nil. With a nil cursor, or one
    the store does not know, :whole? is true and :tokens names every
    ticket the store holds, so the caller drops what it kept. :cursor is
    nil for a store that numbers nothing and answers whole every time.

    Tokens and cursors hold within one process only. Another process
    answers others for the same store, so nothing kept on disk may be
    keyed by them.")
  (change-token [store ticket-id]
    "The token `changes-since` answers for `ticket-id`, read for that
    ticket alone; nil for a ticket that holds no event."))

(defn names-token
  "The token of a ticket for a store that numbers no change: a digest
  of the sorted names in `held`, its {:events :sidecars} of `inventory`,
  and nil for a ticket without an event."
  [{:keys [events sidecars]}]
  (when (seq events)
    (canonical/sha256-hex (str (str/join "\n" (sort events)) "\n\n"
                               (str/join "\n" (sort sidecars))))))

(defn inventory-changes
  "`changes-since` of a store that numbers no change, from its
  `inventory`: whole at every call, each ticket named by `names-token`."
  [store]
  {:cursor nil
   :whole? true
   :tokens (into {} (map (fn [[t held]] [t (names-token held)])) (inventory store))})

;; A backend that numbers its changes implements the protocol; any other
;; store answers from its inventory.
(extend-protocol Changes
  #?(:clj Object :cljs default)
  (changes-since [store _cursor] (inventory-changes store))
  (change-token [store ticket-id]
    (names-token (get (inventory store) (str ticket-id)))))

(defprotocol Backing
  (backing-store [store]
    "The store whose files this one reads: itself, unless it is a
    wrapper (a replica's store over its file store) that delegates its
    reads to another. A reader that takes a shortcut through one
    backend's files asks for the store underneath."))

(extend-protocol Backing
  nil
  (backing-store [_] nil)
  #?(:clj Object :cljs default)
  (backing-store [store] store))

(defprotocol Quarantine
  (quarantine! [store ticket-id event-ids]
    "Move the events `event-ids` of ticket `ticket-id` and their sidecars
    out of the store's event set into its quarantine, where they are kept
    with their exact bytes: nothing is deleted, and a read of the ticket
    no longer returns them. Answers the ids moved. An id the ticket does
    not hold is left out.")
  (quarantined-ids [store ticket-id]
    "The ids of the events of ticket `ticket-id` the store holds in
    quarantine.")
  (quarantined-bytes [store ticket-id event-id]
    "The exact bytes of a quarantined event, or nil."))

;; A store without a quarantine holds nothing in one; quarantine! on it
;; refuses, so a caller never believes it moved what stays in the set.
(extend-protocol Quarantine
  #?(:clj Object :cljs default)
  (quarantine! [_ _ _]
    (throw (ex-info "this store keeps no quarantine" {:reason :store/no-quarantine})))
  (quarantined-ids [_ _] #{})
  (quarantined-bytes [_ _ _] nil))

(defprotocol DefinitionStore
  (put-definition! [store hash bytes]
    "Archive the canonical bytes of the process definition whose content
    hash is `hash`, and answer :stored or :present. Content-addressed:
    bytes that do not hash to `hash` are refused with :definition/mismatch,
    a malformed hash with :store/malformed-address.")
  (definition-bytes [store hash]
    "The archived bytes of the definition `hash`, or nil when none is
    archived.")
  (definition-hashes [store]
    "The hashes of every archived definition."))

(defprotocol TrustInputs
  (put-trust-input! [store name bytes]
    "Replace the trust input `name` with `bytes`. Trust inputs are the
    files the maintainer edits (the actors registry, the pq-signers, the
    issuer keys), so a write replaces; a client pins them by digest. A
    name outside `trust-input-name?` is refused with
    :trust/malformed-name.")
  (trust-input-bytes [store name]
    "The bytes of the trust input `name`, or nil when the store has none.")
  (trust-input-names [store]
    "The names of every trust input the store holds.")
  (delete-trust-input! [store name]
    "Remove the trust input `name`, so the store holds exactly the trust
    inputs a client pinned. Answers true when one was removed. A name
    outside `trust-input-name?` is refused with :trust/malformed-name."))

(defprotocol BlobStore
  (put-blob! [store ticket-id hash bytes]
    "Store the blob `hash` of ticket `ticket-id` and answer :stored or
    :present. Content-addressed: bytes that do not hash to `hash` are
    refused with :blob/mismatch, a malformed hash with
    :store/malformed-address.")
  (blob-bytes [store ticket-id hash]
    "The bytes of one blob, or nil when the store does not hold it — a
    blob may be deleted (ADR 0017), and its absence is reported, never an
    error.")
  (blob-hashes [store ticket-id]
    "The hashes of every blob ticket `ticket-id` holds.")
  (delete-blob! [store ticket-id hash]
    "Remove one blob, the only deletion a store performs on a ticket's
    record (ADR 0017).
    Answers true when a blob was removed."))

(def ^:private address-re #"sha256-[0-9a-f]{64}")

(defn address?
  "Whether `s` is a content address, sha256-<64 lowercase hex>: the name
  of every event, definition and blob."
  [s]
  (and (string? s) (boolean (re-matches address-re s))))

(defn check-address!
  "`s` when it is a content address, else an ex-info with
  :store/malformed-address. Every name a backend turns into a path or a
  key passes here first, so no name reaches storage that could escape it."
  [s]
  (if (address? s)
    s
    (throw (ex-info "not a content address" {:reason :store/malformed-address
                                             :value (pr-str s)}))))

(def ^:private sidecar-re
  #"(sha256-[0-9a-f]{64})\.(csig|sig|pqsig|witness|pqwitness|cwitness)\.[0-9A-Za-z_-]{1,100}")

(defn sidecar-target
  "The id of the event the sidecar `name` endorses, or nil when `name` is
  not a sidecar name: <event id>.<csig|sig|pqsig|witness|pqwitness|cwitness>.<fingerprint>."
  [name]
  (when (string? name)
    (second (re-matches sidecar-re name))))

(defn check-sidecar!
  "The checks every backend runs before it stores a sidecar: `name` is a
  sidecar name, and the event it endorses is one `store` holds for
  `ticket-id`, so a sidecar always lies beside bytes it can be verified
  against. Whether the signature verifies is the admission's question,
  which knows the trust inputs; the store only refuses what can never
  verify."
  [store ticket-id name]
  (let [target (sidecar-target name)]
    (when-not target
      (throw (ex-info "not a sidecar name" {:reason :sidecar/malformed-name
                                            :name (pr-str name)})))
    (when-not (has-event? store ticket-id target)
      (throw (ex-info "the sidecar names an event the ticket does not hold"
                      {:reason :sidecar/no-event :ticket (str ticket-id)
                       :name name :event target})))
    target))

(defn sidecar-exists!
  "The refusal of a sidecar whose name holds other bytes."
  [ticket-id name]
  (throw (ex-info "a different sidecar already stands under this name"
                  {:reason :sidecar/exists :ticket (str ticket-id) :name name})))

(def trust-input-files
  "The trust inputs that live as single files at the store root."
  #{"actors" "pq-signers" "signatures.edn" "oidc.edn" "roles.edn" "role-register" "definitions.edn"})

(def anchor-name-re
  "A migration anchor or its composite signature under anchors/: the
  anchor's instant as java.time.Instant prints it, then `.edn` or
  `.csig.<64 lowercase hex>`, the names tik.migration-anchor gives them."
  #"anchors/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?Z(?:\.edn|\.csig\.[0-9a-f]{64})")

(defn trust-input-name?
  "Whether `name` names a trust input: one of `trust-input-files`, an
  issuer's pinned key set jwks/<slug>.json, its slug as
  tik.identity-trust/issuer-slug makes it, or a migration anchor or its
  signature under anchors/, which derivation credit reads beside the
  actors file."
  [name]
  (and (string? name)
       (or (contains? trust-input-files name)
           (boolean (re-matches #"jwks/[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.json" name))
           (boolean (re-matches anchor-name-re name)))))

(defn check-trust-input-name!
  "`name` when it names a trust input, else an ex-info with
  :trust/malformed-name."
  [name]
  (if (trust-input-name? name)
    name
    (throw (ex-info "not a trust input" {:reason :trust/malformed-name
                                         :name (pr-str name)}))))
