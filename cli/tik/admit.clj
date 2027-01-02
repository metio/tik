;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.admit
  "The admission gate of ADR 0050 part 3: what a store checks before it
  stores an event. Every path that adds an event to a store runs it: a
  local write (tik.cli-core/append!*, which the server's pipelines and
  bridges write through as well), the server's sync API before storing a
  submit, `tik import` of a bundle, which the git export takes the
  remote's files in through, and a replica's pull. One implementation
  thus decides what enters a store, and a store never holds an event a
  replica of it refuses: steps 1 to 3 judge the event and its sidecars
  alone and run in every replica, while steps 4 and 5 judge the
  connection that submits it and run only where somebody submits.

  Each event of a batch is judged on its own, in this order, and refused
  on the first failure:

    1. bytes      they parse, re-emit canonically to the same bytes, hash
                  under the format version this build implements to the
                  id they were submitted under, read as a schema-valid
                  event, and name the ticket they were submitted for;
    2. parents    every parent is in the store or admitted earlier in the
                  batch, a non-root event has parents, a ticket has
                  one root (ADR 0004), and neither the event nor a
                  parent is in the store's quarantine;
    3. signatures a composite signature (ADR 0055) verifies as the
                  event's actor when the batch is a write, or a trusted
                  delegation the store already holds names the event's
                  SHA-512 digest (ADR 0068), and so does
                  every signature the store's policy (signatures.edn,
                  ADR 0036) requires;
    4. actor      the event's actor is the actor the connection proved;
    5. policy     the store's write policy (write-policy.edn) admits the
                  event for that actor, and its definitions.edn admits
                  the definition a create or migrate pins (ADR 0054).

  Events of a role register (ADR 0039) pass a check of their own between
  steps 3 and 4, in a write only: an event the register would not count is
  refused, since the log would keep it and nobody would read it. A submit
  creates a register only together with its genesis, and never beside the
  register the store uses. Which register a store uses is decided by a pin
  or a pointer and never here, so a register somebody else creates first
  is admitted and changes nothing.

  A sidecar is admitted only when its event is in the store or admitted,
  its name is `<event id>.<kind>.<fingerprint>`, it verifies over the
  event's bytes for a key the event's actor holds (a witness mark over
  the event as a head, for a dedicated witness key; ADR 0055 point 9),
  its name carries that key's fingerprint, and no other bytes are stored
  under its name. A caller copying what another store already holds may
  also admit a classical sidecar nobody can verify any more, because a
  migration anchor credits its event or a verifying composite signature
  stands beside it (`:covered-classical?`); a connection never can, so
  nobody stores bytes the store cannot check.

  The write policy is store policy (ADR 0011): it decides who may append
  at all, never which appended events count. Without a write-policy.edn
  every actor is open, which is what a local store has always been.

  Admission judges and never writes: `admit` returns verdicts, and the
  caller stores what was admitted. `inadmissible` judges what a store
  already holds the way a replica that holds none of it would, for
  `tik verify`, the server's start and `tik quarantine`."
  (:require [clojure.java.io :as io]
            [clojure.set :as set]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.credit :as credit]
            [tik.delegation-trust :as delegation-trust]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.explain :as explain]
            [tik.next :as next-lens]
            [tik.pin-policy :as pin]
            [tik.pqsig :as pqsig]
            [tik.reduce :as red]
            [tik.register :as register]
            [tik.register-trust :as register-trust]
            [tik.role-source :as membership]
            [tik.sigpolicy :as sigpolicy]
            [tik.sign :as sign]
            [tik.stage :as stage]
            [tik.store.protocol :as store]
            [tik.verify :as verify]
            [tik.witness-mark :as witness-mark])
  (:import (java.io File)))

;; ------------------------------------------------------------ pin policy

(defn registers-actors?
  "Whether the actors file of the store at `root` registers anybody: a
  line that is neither blank nor a comment. Publication is a signature by
  a registered actor, so a store without one can publish nothing."
  [root]
  (let [f (io/file (str root) "actors")]
    (boolean (and (.isFile f)
                  (some #(let [l (str/trim %)] (and (seq l) (not (str/starts-with? l "#"))))
                        (str/split-lines (slurp f)))))))

(defn definition-publishers
  "The registered actors whose tik-process signature over the archived
  definition `hash` of the store at `root` verifies
  (tik.verify/definition-signatures); empty when it is unarchived or
  unsigned."
  [root hash]
  (let [f (io/file (str root) "processes" "by-hash" (str hash ".edn"))
        signers (io/file (str root) "actors")]
    (if (and (.isFile f) (.isFile signers))
      (into (sorted-set)
            (keep :publisher)
            (verify/definition-signatures (.getParentFile f) hash signers))
      (sorted-set))))

(defn pin-policy
  "The definitions.edn of the store at `root`, parsed (ADR 0054), or nil."
  [root]
  (let [f (io/file (str root) "definitions.edn")]
    (when (.isFile f) (pin/parse (slurp f)))))

(defn pin-refusal
  "Why `actor` may not write an event pinning the definition `hash` in
  the store at `root`, with the store's requirement raised to `floor` (nil
  or a tik.pin-policy requirement), as {:reason :message}, or nil. The
  role register's definition is tik's own rules, which nobody in the store
  authored or could publish, so every actor may pin it."
  [root hash actor floor]
  (when-not (= register/definition-hash hash)
   (pin/refusal {:policy (pin-policy root)
                :actors? (registers-actors? root)
                :floor floor
                :hash hash
                :actor actor
                :publishers (if (string? hash) (definition-publishers root hash) #{})})))

(defn- pin-of
  "The definition hash event `e` pins: its process hash for a create, its
  target for a migrate, nil for every other type."
  [e]
  (case (:event/type e)
    :ticket/create (get-in e [:event/body :ticket/process-hash])
    :process/migrate (get-in e [:event/body :process/hash])
    nil))

;; ------------------------------------------------------------ write policy

(def ^:private classes #{:open :gated})

(def ^:private fact-types #{:fact/assert :fact/retract :fact/dispute})

(def ^:private event-types
  #{:ticket/create :fact/assert :fact/retract :fact/dispute
    :artifact/attach :attestation/add :process/migrate})

(defn- pattern-problem
  "Why `p` is not a write pattern ([type] or [fact-type path-prefix]), or
  nil."
  [p]
  (cond
    (not (and (vector? p) (<= 1 (count p) 2)))
    (str (pr-str p) " is not [type] or [type path-prefix]")
    (not (event-types (first p)))
    (str (pr-str (first p)) " is not an event type")
    (and (= 2 (count p)) (not (fact-types (first p))))
    (str (pr-str p) ": only fact events take a path prefix")
    (and (= 2 (count p)) (not (and (vector? (second p)) (seq (second p)))))
    (str (pr-str p) ": the path prefix is a non-empty vector")))

(defn- actor-problem
  "Why `v` is not an actor's entry in a write policy, or nil."
  [v]
  (cond
    (classes v) nil
    (not (map? v)) (str (pr-str v) " is not :open, :gated or {:writes [...]}")
    (not= #{:writes} (set (keys v))) (str (pr-str v) " has keys other than :writes")
    (not (and (vector? (:writes v)) (seq (:writes v))))
    (str (pr-str v) ": :writes is a non-empty vector of patterns")
    :else (some pattern-problem (:writes v))))

(defn parse-write-policy
  "The write policy in `text`, the content of a store's write-policy.edn:

    {:default :gated
     :actors {\"seb\"    :open
              \"github\" {:writes [[:fact/assert [:pr]]]}
              \"claude\" {:writes [[:ticket/create] [:fact/assert [:pr]]]}}}

  An open actor may append any event it signed. A gated actor may append
  a fact assertion or an attestation only when the frontier, derived from
  the store at the moment of the request, admits it for that actor, as
  `tik agent set` and `tik agent attest` do. A pipeline actor, one with
  `:writes`, may append the events its patterns match without the
  frontier, and is gated for everything else, so a probe runner that also
  works tickets needs one actor. `[type]` matches every event of a type,
  `[fact-type path-prefix]` the fact events whose path starts with the
  prefix. An actor the policy does not name is of class `:default`,
  `:gated` unless the policy says otherwise.

  nil `text` is no policy and reads as nil. A policy that does not read
  as this shape is {::malformed \"why\"}: it decides who may write, so
  falling back to no policy would open the store exactly where a typo
  is most expensive."
  [text]
  (when (some? text)
    (let [form (try (canonical/parse (str text))
                    (catch Exception e {::unreadable (ex-message e)}))
          bad (fn [why] {::malformed (str "write-policy.edn: " why)})]
      (cond
        (::unreadable form) (bad (str "does not read as EDN: " (::unreadable form)))
        (not (map? form)) (bad "is a map {:default … :actors {…}}")
        (seq (remove #{:default :actors} (keys form)))
        (bad (str "has keys tik does not know: "
                  (str/join ", " (sort (map pr-str (remove #{:default :actors} (keys form)))))))
        (and (contains? form :default) (not (classes (:default form))))
        (bad ":default is :open or :gated")
        (not (map? (:actors form {}))) (bad ":actors maps actor names to entries")
        (some (complement string?) (keys (:actors form {})))
        (bad ":actors is keyed by actor name strings")
        :else
        (if-let [why (some (fn [[a v]] (when-let [p (actor-problem v)] (str a ": " p)))
                           (sort-by key (:actors form {})))]
          (bad why)
          {:default (:default form :gated) :actors (:actors form {})})))))

(defn write-policy-malformed
  "Why the parsed write policy is malformed, or nil."
  [policy]
  (::malformed policy))

(defn read-write-policy
  "The write-policy.edn of the store at `root`, parsed, or nil when the
  store has none."
  [root]
  (let [f (io/file (str root) "write-policy.edn")]
    (when (.isFile f) (parse-write-policy (slurp f)))))

(defn actor-class
  "The class of `actor` under `policy`: :open, :gated or {:writes […]}.
  Every actor is open without a policy."
  [policy actor]
  (if (nil? policy)
    :open
    (get (:actors policy) actor (:default policy))))

(defn- writes?
  "Whether write pattern `p` matches event `e`."
  [p e]
  (and (= (first p) (:event/type e))
       (or (= 1 (count p))
           (let [path (get-in e [:event/body :fact/path])
                 prefix (second p)]
             (and (sequential? path)
                  (<= (count prefix) (count path))
                  (= prefix (vec (take (count prefix) path))))))))

(defn gated-action
  "The action of the gated surface event `e` takes: [:set path] for a
  fact assertion, [:attest claim] for an attestation, nil for every other
  type, which the gated surface never offers."
  [e]
  (case (:event/type e)
    :fact/assert [:set (get-in e [:event/body :fact/path])]
    :attestation/add [:attest (get-in e [:event/body :claim])]
    nil))

(defn- frontier-admits?
  "Whether the frontier derived from `events` admits event `e` for its
  actor: the same contributions and `next-lens/admissible?` the inbox and
  `tik agent` read. `batch` are those of `events` this batch admitted: no
  signature of theirs is stored yet, so a role reserved for humans takes
  them as its members'."
  [{:keys [load-process roles-for now]} events batch e]
  (when-let [action (gated-action e)]
    (let [proc (load-process (red/ticket-state events))
          roles (membership/assume-authenticated (roles-for proc {:id (:event/ticket e) :events events}) batch [])
          reached (stage/effective-reached proc events (now) roles)
          {:keys [actions]} (next-lens/contributions
                             (:event/ticket e) proc events (now) roles reached
                             (explain/explain proc events (now) roles reached))]
      (boolean (some #(and (= action (:action %))
                           (next-lens/admissible? % (:event/actor e)))
                     actions)))))

;; ------------------------------------------------------------ the batch

(def ^:private sidecar-name
  #"^(sha256-[0-9a-f]{64})\.(csig|sig|witness|pqsig|pqwitness|cwitness)\.([0-9a-f]+)$")

(defn- refusal [step reason detail]
  {:verdict :refused :step step :reason reason :detail detail})

(defn- judge-bytes
  "Step 1 for one submitted event: {:event e} or a refusal."
  [{:keys [ticket id bytes]}]
  (let [text (when (bytes? bytes) (String. ^bytes bytes "UTF-8"))
        e (when text (try (canonical/parse text) (catch Exception _ nil)))]
    (cond
      (not (map? e))
      (refusal 1 :bytes/unreadable "the bytes do not read as a canonical EDN map")
      (not= text (try (canonical/emit e) (catch Exception _ nil)))
      (refusal 1 :bytes/not-canonical "the bytes are not the canonical form of what they say")
      (not= id (canonical/address-of-bytes bytes))
      (refusal 1 :bytes/id-mismatch
               (str "the bytes hash to " (canonical/address-of-bytes bytes)
                    " under format version " canonical/format-version))
      (not (event/valid? (assoc e :event/id id)))
      (refusal 1 :bytes/schema "the bytes are not a schema-valid event")
      (and ticket (not= ticket (:event/ticket e)))
      (refusal 1 :bytes/wrong-ticket (str "the event belongs to ticket " (:event/ticket e)))
      :else {:event (assoc e :event/id id)})))

(defn- judge-parents
  "Step 2 for event `e` against the ticket's known events: nil or a
  refusal."
  [e {:keys [ids create? quarantined]} refused]
  (let [parents (:event/parents e)
        root? (= :ticket/create (:event/type e))]
    (cond
      (contains? quarantined (:event/id e))
      (refusal 2 :parents/quarantined "the store holds this event in its quarantine")
      (some quarantined parents)
      (refusal 2 :parents/quarantined
               (str "parent " (first (filter quarantined (sort parents))) " is in the store's quarantine"))
      (and root? (seq parents))
      (refusal 2 :parents/on-root "a :ticket/create is the root and has no parents")
      (and (not root?) (empty? parents))
      (refusal 2 :parents/none "an event other than :ticket/create names the heads it saw")
      (and root? create?)
      (refusal 2 :parents/second-root "the ticket already has its :ticket/create")
      (some refused parents)
      (refusal 2 :parents/refused
               (str "parent " (first (filter refused (sort parents))) " was refused"))
      (not-every? ids parents)
      (refusal 2 :parents/missing
               (str "parent " (first (remove ids (sort parents))) " is not in the store")))))

(defn- pq-registry
  "The parsed pq-signers of the store at `root`, nil when it has none,
  or ::unreadable."
  [root]
  (let [f (io/file (str root) "pq-signers")]
    (when (.isFile f)
      (try (pqsig/parse-registry (slurp f))
           (catch Exception _ ::unreadable)))))

(defn- composite-verifies?
  "Whether a composite signature of event `e` (stored bytes `ev-bytes`)
  verifies as its actor, among those `:composites` of the ctx finds."
  [{:keys [trust composites]} e ev-bytes]
  (boolean (some (fn [[name sig]]
                   (not= :failed (:verdict (verify/composite-verdict (force trust) e ev-bytes name sig))))
                 (when composites (composites e)))))

(defn- judge-sidecar
  "Whether the sidecar `name` with `sig` over event `e` (stored bytes
  `ev-bytes`) verifies: {:algorithm a} for an authorship signature by the
  event's actor, {:witness who} for a countersignature, {:covered
  :anchor|:composite} for a classical one that stands unverified because
  the ctx allows it (`:covered-classical?`), or a refusal."
  [{:keys [root trust pq anchors covered-classical?] :as ctx} e ^bytes ev-bytes name ^bytes sig]
  (let [[_ _ kind fpr] (re-matches sidecar-name name)
        anchored? (and covered-classical? (contains? #{"sig" "witness"} kind)
                       (credit/classical-cover (force anchors) e name sig))
        unverified #(refusal 3 :sidecar/unverified %)]
    (case (if anchored? "anchored" kind)
      "anchored" {:covered :anchor}

      "csig"
      (let [{:keys [verdict reason]} (verify/composite-verdict (force trust) e ev-bytes name sig)]
        (if (= :failed verdict)
          (cond-> (unverified (str "does not verify as " (:event/actor e) ": the composite signature "
                                   (event-signature/verdict-text reason "is unreadable")))
            (= :unknown-key reason) (assoc :key :unregistered))
          {:algorithm :composite}))

      "sig"
      (let [{:keys [verdict]} (verify/signature-verdict (force trust) e ev-bytes sig)]
        (cond
          (and covered-classical? (not (#{:verified :delegated} verdict))
               (credit/supersedable? (force (:known-keys (verify/registry-view (force trust)))) name sig)
               (composite-verifies? ctx e ev-bytes))
          {:covered :composite}
          (not (#{:verified :delegated} verdict))
          (unverified (str "does not verify as " (:event/actor e)))
          (and (= :verified verdict) (not= fpr (sign/signature-fingerprint sig)))
          (unverified (str "its name does not carry the signing key's fingerprint "
                           (sign/signature-fingerprint sig)))
          :else {:algorithm :ssh-ed25519}))

      "cwitness"
      (let [{:keys [verdict witness]}
            (witness-mark/judge (or (:composite (force trust)) {})
                                {:name name :target (:event/id e)
                                 :expect {:witness/ticket (:event/ticket e)
                                          :witness/head (:event/id e)}
                                 :mark-bytes sig})]
        (if (= :verified verdict)
          {:witness witness}
          (unverified (str "the witness mark " (witness-mark/verdict-text verdict)))))

      "witness"
      (let [actors (io/file (str root) "actors")
            who (when (.isFile actors)
                  (first (sign/find-principals-bytes actors ev-bytes sig sign/namespace-witness)))]
        (cond
          (not (and who (true? (sign/verify-bytes actors ev-bytes sig who sign/namespace-witness))))
          (unverified "no registered key countersigned these bytes")
          (not= fpr (sign/signature-fingerprint sig))
          (unverified (str "its name does not carry the signing key's fingerprint "
                           (sign/signature-fingerprint sig)))
          :else {:witness who}))

      "pqsig"
      (if (and (sequential? pq) (pqsig/check-event pq {:actor (:event/actor e) :fpr fpr :signature sig
                                                :event-bytes ev-bytes
                                                :namespace sign/namespace-event}))
        {:algorithm :ml-dsa-65}
        (unverified (str "does not verify as " (:event/actor e) " under pq-signers")))

      "pqwitness"
      (if-let [who (and (sequential? pq) (pqsig/check-witness pq {:fpr fpr :signature sig
                                                           :event-bytes ev-bytes}))]
        {:witness who}
        (unverified "no key pq-signers allows to witness countersigned these bytes")))))

(defn- event-bytes-of
  "The canonical stored bytes of event `e`."
  ^bytes [e]
  (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8"))

(defn- register-refusals
  "What of a batch's events on the register ticket `tid` the gate refuses,
  by event id. `stored` are the events the store holds, `submitted` the
  batch's and `sidecars` its signatures. The register is folded over both,
  so an edit may build on another one of its batch."
  [{:keys [store own-write? register-used]} tid stored submitted sidecars]
  (let [events (into (vec stored) submitted)
        sigs (register-trust/signatures
              store tid events nil
              {:bytes (into {} (map (juxt :event/id event-bytes-of)) submitted)
               :sidecars (into {} (for [{:keys [name bytes]} sidecars :when (bytes? bytes)] [(str name) bytes]))})
        fold (register/fold (merge sigs {:ticket tid :events events}))
        {:keys [credited reasons]} (register-trust/credits events fold (:verified sigs))]
    (into {}
          (keep (fn [{id :event/id :as e}]
                  (let [create? (register/register-create? e)
                        used (when (and create? register-used) (register-used))]
                    (cond
                      (and used (not= used tid))
                      [id (refusal 3 :register/in-use
                                   (str "the store uses the role register " used " and takes no other"))]
                      ;; a local write stores one event at a time, so its
                      ;; create event stands alone until the genesis follows
                      (and create? own-write?) nil
                      (not (contains? credited id))
                      [id (refusal 3 :register/uncredited
                                   (str "the role register would not count this event ("
                                        (name (get reasons id)) ")"
                                        (when create? "; send its genesis, signed by every root, with it")))]))))
          submitted)))

(defn admit
  "The verdict on every event and sidecar of `batch`:

    {:events   [{:ticket :id :verdict :admitted|:present|:refused
                 :step :reason :detail} …]
     :sidecars [{:ticket :name :verdict … } …]}

  in the batch's order. `batch` is {:events [{:ticket :id :bytes}]
  :sidecars [{:ticket :name :bytes}]}; :ticket is the ticket uuid an
  entry was submitted under, or nil to take an event's own. Events are
  judged parents first, whatever the batch's order, and a refused
  event refuses its descendants.

  `ctx` keys:
    :root          the store root (actors, pq-signers, signatures.edn and
                   write-policy.edn are read from it)
    :store         the EventStore the batch would enter
    :trust         `tik.verify/trust` of that store, or a delay of it, which
                   is forced only when a signature sidecar is judged; its
                   registry part is read only for a verdict `actors` alone
                   does not decide
    :actor         the actor the connection proved, or nil when nobody
                   connected (a local import), which skips step 4
    :write?        true when the batch is a write into the store (a
                   submit, a push to the sync API, an import), which
                   step 3 admits only with a composite signature by the
                   event's actor (ADR 0055 point 3) or named by a trusted
                   delegation the store already holds (ADR 0068); a replica pulling
                   what its server already holds writes nothing new
    :store-only    true for a write that no connection submits, such as a
                   local write or a replica's pull: steps 1 to 3 alone,
                   the steps every replica of the store runs
    :policy-signatures
                   false for a local write, whose signatures.edn
                   requirements the writer checks itself and whose
                   classical signature `tik sign` adds after it; checked
                   otherwise
    :anchors       the store's crediting migration anchors
                   (tik.credit/anchors), or a delay of them, which is
                   forced only when a verdict needs one; without them no
                   event is anchored. An event they list verified for its
                   own actor counts as :ssh-ed25519 signed for
                   signatures.edn: the anchor says so, whatever sidecars
                   the batch carries
    :own-write?    true for a write of this process into its own store,
                   which judges register events like a submit does, one
                   event at a time
    :register-used thunk -> the ticket of the role register the store uses,
                   or nil; asked only for the create event of another one
    :covered-classical?
                   true for a caller that copies what another store
                   already holds (a replica's pull, a check store, an
                   import, a judgement of stored history), which admits a
                   classical sidecar that an anchor or a verifying
                   composite signature stands for without verifying it;
                   false by default, for a connection and a local write
    :load-process  state -> the definition a ticket derives under
    :roles-for     definition, {:id :events} of the ticket -> the roles a
                   derivation under it runs with
    :now           thunk -> the gate's Instant
    :credit        (store ticket-id events) -> the events the store credits
                   (tik.credit), which the frontier of step 5 derives
                   over; every event when absent. Asked only for a write
                   the frontier decides, a gated actor's"
  [{:keys [root store actor write? own-write? store-only policy-signatures] :as ctx} {:keys [events sidecars]}]
  (let [sig-policy (verify/store-policy root)
        write-policy (read-write-policy root)
        ;; a pin is judged once, when it is written: judging stored history
        ;; again under a later definitions.edn would refuse tickets that
        ;; were admissible when written
        pin-refused (memoize (fn [hash actor] (pin-refusal root hash actor nil)))
        ctx (assoc ctx :pq (pq-registry root))
        known (atom {})
        known-of (fn [tid]
                   (or (get @known tid)
                       (let [evs (vec (store/events store tid))
                             k {:ids (into #{} (map :event/id) evs)
                                :events evs
                                ;; the frontier reads what derivation reads:
                                ;; the stored events the store credits, and
                                ;; what this batch admitted
                                :credited (if-let [credit (:credit ctx)]
                                            (delay (vec (credit store tid evs)))
                                            evs)
                                :admitted []
                                :create? (boolean (some #(= :ticket/create (:event/type %)) evs))
                                :sidecars (set (store/sidecar-names store tid))
                                :quarantined (set (store/quarantined-ids (store/backing-store store) tid))}]
                         (swap! known assoc tid k)
                         k)))
        ;; step 1, and present, before anything is ordered
        first-pass (mapv (fn [entry]
                           (let [r (judge-bytes entry)]
                             (if-let [e (:event r)]
                               (if (contains? (:ids (known-of (:event/ticket e))) (:id entry))
                                 {:verdict :present :event e}
                                 {:event e})
                               r)))
                         events)
        ;; an identity binding is signed by the key it grants, so its
        ;; signature verifies only with the binding counted: the batch's
        ;; registry events whose bytes pass join the trust base, as they
        ;; do in `tik verify` once stored, and a binding counts only when
        ;; its token verifies
        registry-tickets (into #{}
                               (comp (keep :event)
                                     (filter verify/identity-registry-create?)
                                     (map :event/ticket))
                               first-pass)
        batch-registry (into []
                             (comp (keep :event)
                                   (filter #(or (contains? registry-tickets (:event/ticket %))
                                                (some verify/identity-registry-create?
                                                      (:events (known-of (:event/ticket %)))))))
                             first-pass)
        ctx (cond-> ctx
              (seq batch-registry)
              (assoc :trust (let [base (:trust ctx)]
                              (delay (verify/trust
                                      root store
                                      (delay (let [stored (:registry-events (verify/registry-view (force base)))]
                                               (into (vec stored)
                                                     (remove (comp (set (map :event/id stored)) :event/id))
                                                     batch-registry))))))))
        batch-sidecars (group-by (fn [{:keys [name]}]
                                   (second (re-matches sidecar-name (str name))))
                                 sidecars)
        ctx (assoc ctx :composites
                   (fn [e]
                     (let [tid (:event/ticket e)]
                       (concat (for [n (event-signature/sidecar-names (:sidecars (known-of tid)) (:event/id e))]
                                 [n (store/read-sidecar store tid n)])
                               (for [{:keys [name bytes]} (get batch-sidecars (:event/id e))
                                     :when (and (bytes? bytes) (event-signature/sidecar? name))]
                                 [name bytes])))))
        verdicts (atom (into {} (keep-indexed (fn [i r] (when (:verdict r) [i r]))) first-pass))
        ;; an event refused at step 1 refuses its descendants like any other
        refused (atom (into #{} (keep-indexed (fn [i r] (when (= :refused (:verdict r)) (:id (nth events i))))) first-pass))
        pending (atom (into (sorted-map)
                            (keep-indexed (fn [i r] (when-not (:verdict r) [i (:event r)])))
                            first-pass))
        decide! (fn [i e verdict]
                  (swap! pending dissoc i)
                  (swap! verdicts assoc i verdict)
                  (case (:verdict verdict)
                    :admitted
                    (swap! known update (:event/ticket e)
                           (fn [k] (-> k
                                       (update :ids conj (:event/id e))
                                       (update :events conj e)
                                       (update :admitted conj e)
                                       (update :create? #(or % (= :ticket/create (:event/type e)))))))
                    :refused (swap! refused conj (:event/id e))
                    nil))
        register-refused
        (if-not (or write? own-write?)
          (constantly nil)
          (let [by-ticket (group-by :event/ticket (keep :event first-pass))
                refusals (memoize
                          (fn [tid]
                            (let [stored (:events (known-of tid))
                                  ids (into #{} (map :event/id) stored)
                                  submitted (into [] (comp (remove (comp ids :event/id)) (distinct)) (get by-ticket tid))]
                              (when (some register/register-create? (concat stored submitted))
                                (register-refusals ctx tid stored submitted
                                                   (mapcat #(get batch-sidecars (:event/id %)) submitted))))))]
            (fn [e] (get (refusals (:event/ticket e)) (:event/id e)))))
        judge-rest
        (fn [e]
          (let [k (known-of (:event/ticket e))
                ev-bytes (event-bytes-of e)
                mine (get batch-sidecars (:event/id e))
                algorithms (into #{}
                                 (keep (fn [{:keys [name bytes]}]
                                         (when (and (bytes? bytes)
                                                    (re-find #"\.(csig|sig|pqsig)\." (str name)))
                                           (:algorithm (judge-sidecar ctx e ev-bytes name bytes)))))
                                 mine)
                policy-missing (when-not (false? policy-signatures)
                                 (set/difference (sigpolicy/required sig-policy (:event/at e))
                                                 algorithms))
                policy-missing (cond-> policy-missing
                                 (and (contains? policy-missing :ssh-ed25519)
                                      (credit/classical-anchor (force (:anchors ctx)) e))
                                 (disj :ssh-ed25519))
                class (actor-class write-policy (:event/actor e))]
            (cond
              (sigpolicy/malformed sig-policy)
              (refusal 3 :signature/policy-malformed (sigpolicy/malformed sig-policy))
              ;; a delegation is judged from the store's bytes and sidecars,
              ;; so one that only this batch carries names nothing yet: no
              ;; event's verdict rests on an entry the gate may still refuse
              (and write? (not (contains? algorithms :composite))
                   (not (delegation-trust/credit-bytes (:manifests (verify/registry-view (force (:trust ctx)))) e ev-bytes)))
              (refusal 3 :signature/missing
                       (str "every event needs a composite signature by " (:event/actor e)
                            " that verifies (ADR 0055)"
                            (when (= :fact/assert (:event/type e))
                              (str ", and no stored delegation names its digest;"
                                   " send the delegation first"))))
              (seq policy-missing)
              (refusal 3 :signature/missing
                       (str "signatures.edn requires a " (str/join " and " (map name (sort policy-missing)))
                            " signature by " (:event/actor e) " that verifies"))
              (register-refused e)
              (register-refused e)
              (and actor (not= actor (:event/actor e)))
              (refusal 4 :actor/not-authenticated
                       (str "the event is by " (:event/actor e) ", the connection proved " actor))
              store-only
              {:verdict :admitted}
              (write-policy-malformed write-policy)
              (refusal 5 :policy/malformed (write-policy-malformed write-policy))
              ;; before the class: the pin binds open and pipeline actors too
              (and (#{:ticket/create :process/migrate} (:event/type e))
                   (pin-refused (pin-of e) (:event/actor e)))
              (let [{:keys [reason message]} (pin-refused (pin-of e) (:event/actor e))]
                (refusal 5 reason message))
              (or (= :open class)
                  (and (map? class) (some #(writes? % e) (:writes class)))
                  (frontier-admits? ctx (into (force (:credited k)) (:admitted k)) (:admitted k) e))
              {:verdict :admitted}
              :else
              (refusal 5 :policy/not-admitted
                       (str (:event/actor e) " is gated, and the frontier does not admit "
                            (pr-str (or (gated-action e) (:event/type e))))))))]
    ;; parents first: an event is judged once each of its parents is
    ;; decided, in (at, id) order among those ready, so the verdicts do
    ;; not depend on the batch's order
    (let [waiting (fn [e] (count (remove (:ids (known-of (:event/ticket e))) (:event/parents e))))
          children (reduce (fn [m [i e]]
                             (reduce #(update %1 %2 (fnil conj []) i) m (:event/parents e)))
                           {} @pending)
          ready-key (fn [i e] [(:event/at e) (:event/id e) i])]
      (loop [unresolved (into {} (map (fn [[i e]] [i (waiting e)])) @pending)
             ready (into (sorted-set) (keep (fn [[i e]] (when (zero? (waiting e)) (ready-key i e))))
                         @pending)]
        (if-let [[_ _ i :as k] (first ready)]
          (let [e (get @pending i)
                k* (known-of (:event/ticket e))]
            (decide! i e (cond
                           (contains? (:ids k*) (:event/id e)) {:verdict :present}
                           :else (or (judge-parents e k* @refused) (judge-rest e))))
            (let [kids (get children (:event/id e))
                  unresolved (reduce #(update %1 %2 dec) unresolved kids)]
              (recur unresolved
                     (into (disj ready k)
                           (keep #(when (and (zero? (get unresolved %)) (contains? @pending %))
                                    (ready-key % (get @pending %))))
                           kids))))
          ;; what is left waits on a parent nothing supplies
          (doseq [[i e] @pending]
            (decide! i e (judge-parents e (known-of (:event/ticket e)) @refused))))))
    (let [admitted (into {} (keep (fn [[i v]]
                                    (when (= :admitted (:verdict v))
                                      (let [e (:event (nth first-pass i))]
                                        [(:event/id e) e]))))
                         @verdicts)
          stored-event (fn [tid id]
                         (or (get admitted id)
                             (when (contains? (:ids (known-of tid)) id)
                               (some #(when (= id (:event/id %)) %) (:events (known-of tid))))))
          seen (atom #{})]
      {:events
       (vec (map-indexed
             (fn [i entry]
               (let [v (get @verdicts i)
                     e (:event (nth first-pass i))]
                 (merge {:ticket (or (:event/ticket e) (:ticket entry)) :id (:id entry)}
                        (dissoc v :event))))
             events))
       :sidecars
       (mapv (fn [{:keys [name bytes] :as sc}]
               (let [[_ target] (re-matches sidecar-name (str name))
                     tid (or (:ticket sc) (:event/ticket (get admitted target)))
                     e (when (and target tid) (stored-event tid target))
                     existing (when (and e (contains? (:sidecars (known-of tid)) name))
                                (store/read-sidecar store tid name))
                     base {:ticket tid :name name}]
                 (merge base
                        (cond
                          (not target)
                          (refusal 3 :sidecar/malformed-name
                                   "a sidecar is named <event id>.<csig|sig|witness|pqsig|pqwitness|cwitness>.<fingerprint>")
                          (not (bytes? bytes))
                          (refusal 3 :sidecar/unreadable "the sidecar has no bytes")
                          (nil? e)
                          (refusal 3 :sidecar/no-event
                                   (str "its event " target " is neither stored nor admitted"))
                          (contains? @seen [tid name])
                          (refusal 3 :sidecar/duplicate "the batch carries this name twice")
                          existing
                          (if (java.util.Arrays/equals ^bytes existing ^bytes bytes)
                            {:verdict :present}
                            (refusal 3 :sidecar/exists
                                     "other bytes are stored under this name, and a sidecar is never replaced"))
                          :else
                          (let [r (judge-sidecar ctx e (event-bytes-of e) name bytes)]
                            (swap! seen conj [tid name])
                            (if (= :refused (:verdict r)) r {:verdict :admitted}))))))
             sidecars)})))

(defn refused
  "The refused entries of an `admit` result, events then sidecars."
  [result]
  (into (filterv #(= :refused (:verdict %)) (:events result))
        (filter #(= :refused (:verdict %)))
        (:sidecars result)))

;; ------------------------------------------------------------ reading a batch

(defn register-events?
  "Whether the directory `dir` holds the events of an evidence bundle's
  role register (register/tickets/<uuid>/events). They say who was in
  which role in the store the bundle came from, and another store's
  register is none of an importing store's tickets."
  [^File dir]
  (= "register" (some-> dir .getParentFile .getParentFile .getParentFile .getName)))

(defn read-batch
  "The batch under directory `dir`, laid out as a file store or an
  evidence bundle: every `events/` directory below it, each event file
  `<id>.edn` with the bytes it holds and every other file there as a
  sidecar. An entry's ticket is the uuid its `events/` directory sits in,
  or nil when that directory is not named by one. A bundle's role register
  is left out. Nothing is believed here; `admit` judges it."
  [^File dir]
  (let [evdirs (filter #(and (.isDirectory ^File %) (= "events" (.getName ^File %))
                             (not (register-events? %)))
                       (file-seq dir))
        files (for [^File d evdirs
                    ^File f (sort-by #(.getName ^File %) (.listFiles d))
                    :when (.isFile f)]
                {:file f
                 :ticket (parse-uuid (str (some-> d .getParentFile .getName)))
                 :bytes (java.nio.file.Files/readAllBytes (.toPath f))})
        event? #(str/ends-with? (.getName ^File (:file %)) ".edn")]
    {:events (mapv (fn [{:keys [^File file] :as m}]
                     (-> (dissoc m :file)
                         (assoc :id (str/replace (.getName file) #"\.edn$" ""))))
                   (filter event? files))
     :sidecars (mapv (fn [{:keys [^File file] :as m}]
                       (-> (dissoc m :file) (assoc :name (.getName file))))
                     (remove event? files))}))

(defn admitted-events
  "The events `result` admitted from `batch`, in the batch's order, as
  the store appends them."
  [batch result]
  (into []
        (keep (fn [[entry verdict]]
                (when (= :admitted (:verdict verdict))
                  (assoc (canonical/parse (String. ^bytes (:bytes entry) "UTF-8"))
                         :event/id (:id entry)))))
        (map vector (:events batch) (:events result))))

(defn admitted-sidecars
  "The sidecars `result` admitted from `batch`, each {:ticket :name
  :bytes} with the ticket it was admitted under."
  [batch result]
  (into []
        (keep (fn [[entry verdict]]
                (when (= :admitted (:verdict verdict))
                  (assoc entry :ticket (:ticket verdict)))))
        (map vector (:sidecars batch) (:sidecars result))))

;; ------------------------------------------------------------ what a store holds

(defn ticket-batch
  "Every event and sidecar the store `s` holds for ticket `t`, with their
  stored bytes, as a batch `admit` judges."
  [s t]
  {:events (vec (for [e (store/events s t)
                      :let [id (:event/id e)]]
                  {:ticket t :id id :bytes (store/event-bytes s t id)}))
   :sidecars (vec (for [n (sort (store/sidecar-names s t))]
                    {:ticket t :name n :bytes (store/read-sidecar s t n)}))})

(def ^:private nothing
  "A store that holds nothing and takes nothing: what a replica holds of
  a ticket before its first pull."
  (reify store/EventStore
    (append! [_ _] (throw (ex-info "the empty view takes no writes" {:reason :store/read-only})))
    (events [_ _] [])
    (ticket-ids [_] [])
    (has-event? [_ _ _] false)
    (event-bytes [_ _ _] nil)
    (put-sidecar! [_ _ _ _] (throw (ex-info "the empty view takes no writes" {:reason :store/read-only})))
    (sidecar-names [_ _] [])
    (read-sidecar [_ _ _] nil)))

(defn judge-alone
  "`admit` over `batch` as a replica that holds nothing of its tickets
  judges it: steps 1 to 3, against an empty store. `ctx` carries the
  store's `:anchors`, which its replicas hold too."
  [ctx batch]
  (admit (assoc ctx :store nothing :store-only true :actor nil :write? nil
                :covered-classical? true)
         batch))

(defn inadmissible
  "The refusals a replica holding nothing would give the store's own log
  of each ticket in `tickets`: steps 1 to 3 over every event and sidecar
  the store of `ctx` holds for it, parents first in (at, id) order, as
  `refused` answers them ({:ticket :id :step :reason :detail}, or :name
  for a sidecar). Empty when the store holds only what every replica
  admits. Of two roots of one ticket the later in (at, id) order is the
  one refused, with every event that descends from it. A composite
  signature by a key the store's `actors` does not register is left out:
  registering it is the repair, not a quarantine, and the verify ladder's
  signature rung names it."
  [{:keys [store] :as ctx} tickets]
  (into []
        (comp (mapcat (fn [t] (refused (judge-alone ctx (ticket-batch store t)))))
              (remove #(and (:name %) (= :unregistered (:key %)))))
        tickets))

(defn ladder-items
  "The verify-ladder items of the admission check for ticket `id`: whether
  the store of `ctx` holds of it only what a replica holding none of it
  admits (steps 1 to 3). A store that holds more was written past the
  gate, and every replica refuses those events while the store serves
  them. `ctx` is that of `inadmissible`."
  [ctx id]
  (let [found (inadmissible ctx [id])
        short #(subs % 0 (min 19 (count %)))]
    (into [{:kind :section :level :admission :text "admission (steps 1 to 3, what every replica admits)"}]
          (if (empty? found)
            [{:kind :check :level :admission :ok? true :check :admission
              :text "every event and sidecar is admissible"}]
            (for [{eid :id :keys [name step reason detail]} found]
              (cond-> {:kind :check :level :admission :ok? false :check :admission
                       :text (str (if eid (str (short eid) "…") name)
                                  " is held, and a replica refuses it: step " step " " reason ": "
                                  detail " (the maintainer repairs it: tik quarantine " id ")")}
                eid (assoc :event eid)))))))
