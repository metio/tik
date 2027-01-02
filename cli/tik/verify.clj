;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.verify
  "The per-ticket verify ladder as data: L0 integrity, L1 authenticity
  (rung 1 `actors`, rung 2 identity bindings, ADR 0037 delegations,
  post-quantum sidecars and the signatures.edn policy), L3 witness
  countersignatures and L2 reproducibility. `tik verify` renders these
  items line by line and tik.api returns them, so the CLI and the library
  judge a ticket by one implementation.

  Nothing here writes, and nothing reads the process-wide store root: the
  caller passes the root, the store and the clocks, so a library caller
  can hand in a read-only store."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.credit :as credit]
            [tik.dag :as dag]
            [tik.delegation-trust :as delegation-trust]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.key-source :as key-source]
            [tik.object-signature :as object-signature]
            [tik.identity-trust :as identity-trust]
            [tik.pqsig :as pqsig]
            [tik.process :as process]
            [tik.reduce :as red]
            [tik.register-audit :as register-audit]
            [tik.render :refer [shash]]
            [tik.sigpolicy :as sigpolicy]
            [tik.sign :as sign]
            [tik.stage :as stage]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.store.sqlite :as sqlite]
            [tik.witness-mark :as witness-mark])
  (:import (java.io File)
           (java.time Instant)))

(defn sidecar-names-for
  "Sidecar names of one `kind` (\"sig\", \"witness\", \"pqsig\",
  \"pqwitness\") for `target-id`."
  [s ticket-id target-id kind]
  (filterv #(str/starts-with? % (str target-id "." kind "."))
           (store/sidecar-names s ticket-id)))

(defn store-policy
  "The signatures.edn of the store at `root`, parsed (ADR 0036 point 4),
  or nil."
  [root]
  (let [f (io/file root "signatures.edn")]
    (when (.isFile f) (sigpolicy/parse (slurp f)))))

(defn identity-registry-create?
  "Whether event `e` creates a ticket pinned to the identity-registry
  process, which makes its ticket part of the trust base."
  [e]
  (and (= :ticket/create (:event/type e))
       (let [p (get-in e [:event/body :ticket/process])]
         (and (or (keyword? p) (string? p))
              (= "identity-registry" (name p))))))

(defn registry-standing
  "What ticket `id` of store `s` is to the trust base, read off its create
  events: [:registry [id events]] for an identity-registry ticket with its
  whole log, [:plain] for a ticket of another process, and nil for one
  that cannot be read or holds no create event yet."
  [s id]
  (try (let [candidates (fstore/create-candidates s id)]
         (condp some candidates
           identity-registry-create? [:registry [id (store/events s id)]]
           #(= :ticket/create (:event/type %)) [:plain]
           nil))
       (catch Exception _ nil)))

(defn registry-ticket
  "[id events] when ticket `id` of store `s` is an identity-registry
  ticket whose log can be read, else nil (see `registry-tickets`)."
  [s id]
  (let [[kind found] (registry-standing s id)]
    (when (= :registry kind) found)))

(defn registry-tickets
  "Every identity-registry ticket in store `s` with its whole log, as
  [id events] pairs in the store's ticket order.

  The registry is DERIVED, not configured: a ticket pinned to the
  :identity-registry process is one, so a store cannot have a trust base
  that some config file forgot to mention, and adding a second registry
  needs no setting. A ticket that cannot be read is skipped rather than
  fatal: a corrupt unrelated ticket must not make every signature
  unverifiable.

  A registry left out grants nothing, and that is more than a loss of
  keys: a key it binds to a second actor keeps counting for the first
  (tik.identity-trust/composite-view), and a fact only it credits is
  missing from the frontier, where a :not guard over that fact then
  holds. Only a registry nobody can read may therefore be missing.

  Only the create event names the process, so a ticket's whole log is
  read once one of its `fstore/create-candidates` is an identity-registry
  create. The candidates are a superset of the create events, which keeps
  the selection exact: a missed registry would drop its passkey
  revocations as well as its grants."
  [s]
  (into []
        (keep #(registry-ticket s %))
        (store/ticket-ids s)))

(defn registry-events
  "Every event of every identity-registry ticket in store `s`
  (`registry-tickets`)."
  [s]
  (into [] (mapcat second) (registry-tickets s)))

(defn composite-registry
  "The composite keys the `actors` file of the store at `root` registers,
  by fingerprint (tik.event-signature/registry), or nil without the file."
  [root]
  (key-source/composite-keys root nil))

(defn trust
  "The part of the ladder that is the same for every ticket of a store:
  {:composite registrations :registry delay}. :composite holds the
  composite keys `actors` registers, read now. :registry holds what rests
  on the identity registry, which only `registry-view` reads, so a verdict
  that `actors` alone decides costs no read of the registry.
  `registry-events` are the registry tickets' events, or a delay of them.

  A caller that verifies many tickets builds it once and passes it to
  `ticket-ladder` as :trust; it is a function of `actors`, `oidc.edn`,
  `jwks/` and the registry tickets' events and sidecars, and of nothing
  else, so it stays valid for as long as those stay the same."
  [root s registry-events]
  {:composite (composite-registry root)
   :registry
   (delay
     (let [evs (force registry-events)
           delegations (delegation-trust/assess root s evs)]
       {:registry-events evs
        :signers-at (identity-trust/signer-view root evs)
        :composite-bound-at (identity-trust/composite-view root evs)
        :delegations delegations
        :manifests (delegation-trust/manifest-index delegations)
        :known-keys (delay (let [f (io/file root "actors")]
                             (str/join "\n" (cons (if (.isFile f) (slurp f) "")
                                                  (map :public-key (identity-trust/verified-bindings
                                                                    root evs))))))}))})

(defn registry-view
  "What the identity registry adds to `trust`, read on the first call:

    :registry-events     the events of the registry tickets
    :signers-at          the SSHSIG signer view `actors` and the verified
                         bindings grant at an instant
    :composite-bound-at  the composite keys a verified binding grants at
                         an instant
    :delegations         every delegation with its verdict
    :manifests           the trusted manifest delegations by the digest of
                         each event they name
    :known-keys          a delay of the text of `actors` and of every key
                         a verified binding names, whatever its window"
  [trust]
  (force (:registry trust)))

(defn signature-verdict
  "How one classical sidecar `sig` over event `e`, whose stored bytes are
  `ev-bytes`, stands against `trust` (as `trust` returns it):
  {:verdict :verified} when a key `actors` or a live identity binding
  grants the event's actor at its claimed instant made it,
  {:verdict :delegated :delegation d} when only the trusted delegation
  `d` (ADR 0037) covers it, {:verdict :unchecked} when nothing could
  judge it, and {:verdict :failed} otherwise."
  [trust e ^bytes ev-bytes ^bytes sig]
  (let [{:keys [signers-at delegations]} (registry-view trust)
        verdict (when (and ev-bytes sig signers-at)
                  (when-let [signers (signers-at (:event/at e))]
                    (sign/verify-text signers ev-bytes sig (:event/actor e)
                                      sign/namespace-event)))
        direct (true? verdict)
        delegated (when (and (not direct) ev-bytes sig)
                    (delegation-trust/credit delegations e ev-bytes sig))]
    (cond direct {:verdict :verified}
          delegated {:verdict :delegated :delegation delegated}
          (nil? verdict) {:verdict :unchecked}
          :else {:verdict :failed})))

(defn line
  "The text `tik verify` prints for one ladder item."
  [{:keys [kind ok? text]}]
  (case kind
    :section text
    :check (str (if ok? "  ok    " "  FAIL  ") text)
    :note (str "  note  " text)
    :skip (str "  skip  " text)))

(defn failures
  "The failing checks among `items`."
  [items]
  (filterv #(and (= :check (:kind %)) (not (:ok? %))) items))

(defn definition-signature-files
  "The publication signature files of the archived definition `hash` in
  `dir`, composite `.csig.` and SSHSIG `.sig.` alike, sorted by name."
  [dir hash]
  (->> (.listFiles (io/file dir))
       (filter (fn [^File f]
                 (and (.isFile f)
                      (or (str/starts-with? (.getName f) (str hash ".csig."))
                          (str/starts-with? (.getName f) (str hash ".sig."))))))
       (sort-by (fn [^File f] (.getName f)))))

(defn definition-signatures
  "Every publication signature over the archived definition `hash` in the
  directory `dir`, judged against the `actors` file `actors`:
  [{:file :kind :publisher :ok? :reason}]. A composite `.csig.` sidecar
  (ADR 0055) counts when `actors` registers the key it names with
  `tik-process` and the signature verifies under it; an SSHSIG `.sig.`
  sidecar counts when a principal `actors` registers made it in the
  `tik-process` namespace, which stays readable until the stores have
  migrated."
  [dir hash actors]
  (let [f (io/file dir (str hash ".edn"))
        text (when (.isFile (io/file actors)) (slurp actors))
        registry (when text (event-signature/registry text))
        message (when (.isFile f) (java.nio.file.Files/readAllBytes (.toPath ^File f)))]
    (vec
     (for [^File sig (definition-signature-files dir hash)
           :let [n (.getName sig)]]
       (if (str/starts-with? n (str hash ".csig."))
         (let [{:keys [verdict actor]}
               (object-signature/judge (or registry {}) object-signature/process-context
                                       {:fingerprint (object-signature/sidecar-fingerprint
                                                      hash event-signature/kind n)
                                        :message message
                                        :signature (java.nio.file.Files/readAllBytes (.toPath ^File sig))})]
           {:file sig :kind :composite :publisher (when (= :verified verdict) actor)
            :ok? (= :verified verdict) :reason verdict})
         (let [who (when (and text message)
                     (first (sign/find-principals actors f sig sign/namespace-process)))
               ok? (boolean (and who (sign/verify actors f sig who sign/namespace-process)))]
           {:file sig :kind :sshsig :publisher (when ok? who) :ok? ok?
            :reason (if ok? :verified :bad-signature)}))))))

(defn definition-items
  "The checks of one archived definition, processes/by-hash/<stem>.edn:
  its bytes hash to its name (ADR 0007 applied to governance), and every
  publication signature (`definition-signatures`) verifies as an actor
  `actors` registers. An unsigned definition is a note."
  [root stem]
  (let [dir (io/file root "processes" "by-hash")
        f (io/file dir (str stem ".edn"))
        sigs (definition-signatures dir stem (io/file root "actors"))]
    (into [{:kind :check :level :l3 :check :definition-hash :definition stem
            :ok? (= stem (canonical/address-of-text (slurp f)))
            :text (str (shash stem) "… definition bytes hash to filename")}]
          (if (empty? sigs)
            [{:kind :note :level :l3 :note :unsigned-definition :definition stem
              :text (str (shash stem) "… unsigned definition (tik process sign)")}]
            (for [{:keys [kind publisher ok? reason]} sigs]
              {:kind :check :level :l3 :check :definition-publication :definition stem
               :ok? ok?
               :publisher publisher
               :signature kind
               :text (str (shash stem) "… published by "
                          (cond
                            (and ok? (= :composite kind)) (str publisher " with a composite key")
                            ok? publisher
                            (= :composite kind)
                            (str "<nobody>: the composite signature "
                                 (object-signature/verdict-text reason))
                            :else "<unregistered key>"))})))))

(defn- l0-sqlite [db id check]
  ;; the raw BLOB must be the exact hashed region — checked against
  ;; storage, not against this process's parsing (ADR 0020)
  (doseq [[eid hex] (sqlite/raw-rows db id)
          :let [raw (try (String. ^bytes (sqlite/hex->bytes hex) "UTF-8")
                         (catch Exception ex
                           (check false :unreadable eid
                                  (str (shash eid) "… row bytes unreadable: "
                                       (ex-message ex)))
                           nil))
                e (when raw
                    (try (assoc (canonical/parse raw) :event/id eid)
                         (catch Exception ex
                           (check false :unreadable eid
                                  (str (shash eid) "… row unreadable: "
                                       (ex-message ex)))
                           nil)))]
          :when e]
    (check (= eid (canonical/address-of-text raw)) :hash eid
           (str (shash eid) "… hash(stored bytes) = id"))
    (check (= raw (canonical/emit (dissoc e :event/id))) :canonical eid
           (str (shash eid) "… bytes are exactly the hashed region"))
    (check (event/valid? e) :schema eid (str (shash eid) "… schema-valid"))))

(defn- l0-files [root id check]
  (let [dir (io/file root "tickets" (str id) "events")
        files (filter (fn [^File f]
                        (and (.isFile f)
                             (str/ends-with? (.getName f) ".edn")))
                      (.listFiles dir))]
    (when-let [{:keys [entries pack] :as index} (fstore/read-pack-index dir)]
      (let [pack-bytes (java.nio.file.Files/readAllBytes
                        (.toPath (fstore/pack-file-of dir index)))]
        (check (= pack (canonical/address-of-bytes pack-bytes)) :pack nil
               (str "pack " (shash pack)
                    "… bytes hash to the index's pack address"))
        (doseq [{:keys [id] :as entry} entries
                :let [slice (try (fstore/pack-slice dir index entry)
                                 (catch clojure.lang.ExceptionInfo _ nil))]]
          (check (and slice (= id (canonical/address-of-bytes slice))) :hash id
                 (str (shash id) "… packed slice hashes to id")))))
    (doseq [^File f files
            :let [stem (str/replace (.getName f) #"\.edn$" "")
                  e (try (fstore/read-event f)
                         (catch Exception ex
                           (check false :unreadable stem
                                  (str stem " unreadable: " (ex-message ex)))
                           nil))]
            :when e
            :let [bytes-on-disk (slurp f)]]
      (check (= bytes-on-disk (canonical/emit (dissoc e :event/id))) :canonical stem
             (str stem " bytes are exactly the canonical hashed region"))
      (check (= stem (event/event-id e)) :hash stem
             (str stem " sha256(bytes) = filename = id"))
      (check (event/valid? e) :schema stem (str stem " schema-valid")))))

(defn composite-verdict
  "How the composite sidecar `name` with signature `sig` over event `e`,
  whose stored bytes are `ev-bytes`, stands against `trust` (as `trust`
  returns it): {:verdict :verified} when `actors` grants the named key
  `tik-event` for the event's actor and it verifies, {:verdict :verified
  :bound true} when a verified identity binding live at the event's
  claimed instant binds the named key to the event's actor and it
  verifies, {:verdict :delegated :delegation d} when only the trusted
  delegation `d` covers it, and otherwise {:verdict :failed :reason r}
  with the verdict of tik.event-signature/judge against `actors` as `r`
  (:unreadable without bytes). A key `actors` registers is judged by its
  line there alone, so a binding never widens what that line grants. The
  identity registry is read only when that line does not verify the
  signature."
  [{:keys [composite] :as trust} e ^bytes ev-bytes name ^bytes sig]
  (let [claim {:actor (:event/actor e)
               :event-id (:event/id e)
               :event-bytes ev-bytes
               :name name
               :signature sig}
        {:keys [verdict]} (if (and ev-bytes sig)
                            (event-signature/judge (or composite {}) claim)
                            {:verdict :unreadable})]
    (case verdict
      :verified {:verdict :verified}
      :unreadable {:verdict :failed :reason :unreadable}
      (let [{:keys [composite-bound-at delegations]} (registry-view trust)
            bound (when (and (= :unknown-key verdict) composite-bound-at)
                    (= :verified (:verdict (event-signature/judge
                                            (composite-bound-at (:event/at e)) claim))))
            delegated (when-not bound
                        (delegation-trust/credit-composite delegations e ev-bytes sig))]
        (cond bound {:verdict :verified :bound true}
              delegated {:verdict :delegated :delegation delegated}
              :else {:verdict :failed :reason verdict})))))

(defn- composite-items
  "The checks of event `e`'s composite signature sidecars `names`
  (ADR 0055): each verifies as `e`'s own actor through the composite keys
  of `actors`, or through a trusted delegation that covers `e` and names
  a composite key. Returns whether one of them did."
  [{:keys [store id]} trust e names check]
  (let [ev-bytes (store/event-bytes store id (:event/id e))
        verified? (volatile! false)]
    (doseq [name names]
      (let [sig (store/read-sidecar store id name)
            {:keys [verdict reason delegation]} (composite-verdict trust e ev-bytes name sig)]
        (when (not= :failed verdict) (vreset! verified? true))
        (check (not= :failed verdict) :signature (:event/id e)
               (str (shash (:event/id e)) "… signed by " (:event/actor e)
                    (case verdict
                      :delegated (str " (delegated by " (shash (:event delegation)) "…) with a composite key")
                      :verified " with a composite key"
                      (str ": the composite signature "
                           (event-signature/verdict-text reason "is unreadable"))))
               {:actor (:event/actor e)
                :sidecar name
                :scheme :composite
                :verdict verdict
                :reason reason
                :delegation (:event delegation)})))
    @verified?))

(defn- crediting-anchors
  "The migration anchors that credit under the credit context of `ctx`,
  none without one. An anchor lists every event of the store it migrated,
  so a caller asks only when a verdict needs it."
  [ctx]
  (when-let [c (:credit ctx)] (credit/anchors c)))

(defn- classical-item
  "The check of one classical `.sig.` sidecar `name` of event `e`, as
  [ok? text extra]. A sidecar a crediting anchor stands for is not
  verified (ADR 0055 point 8); any other is judged by `trust`, and one by
  a key the store names nowhere (:known-keys) still passes when
  `composite?` says a composite signature by the event's own actor
  verifies, since derivation credits that signature alone."
  [{:keys [store id] :as ctx} trust e name composite?]
  (let [sig (store/read-sidecar store id name)
        actor (:event/actor e)
        prefix (str (shash (:event/id e)) "… ")
        item (fn [ok? verdict text & [extra]]
               [ok? (str prefix text) (merge {:actor actor :sidecar name :verdict verdict} extra)])]
    (if-let [{:keys [digest]} (credit/classical-cover (crediting-anchors ctx) e name sig)]
      (item true :anchored
            (str "signed by " actor " (classical, credited by the migration anchor "
                 (subs digest 0 16) "…, not read)")
            {:anchor digest})
      (let [{:keys [verdict delegation]}
            (signature-verdict trust e (store/event-bytes store id (:event/id e)) sig)
            counts? (contains? #{:verified :delegated} verdict)]
        (if (and (not counts?) composite?
                 (credit/supersedable? (force (:known-keys (registry-view trust))) name sig))
          (item true :superseded
                (str "classical signature not judged: its composite signature by " actor " verifies"))
          (item counts? verdict
                (str "signed by " actor
                     (when delegation
                       (str " (delegated by " (shash (:event delegation)) "…)")))
                {:delegation (:event delegation)}))))))

(defn- l1-signatures
  "Rung 1 (the curated actors registry) plus rung 2: keys a verified
  identity binding grants, each only for events claimed inside the window
  of the token that bound it. A composite `.csig.` sidecar (ADR 0055)
  verifies through the composite keys of `actors` or a delegation; an
  SSHSIG `.sig.` sidecar as `classical-item` judges it. An event without
  either passes when a trusted manifest delegation of its actor names its
  digest (ADR 0068), and is otherwise counted as unsigned. Returns the ids
  of the events an SSHSIG signature by their own actor verified, or that
  a crediting anchor lists so, for the signature policy of ADR 0036."
  [{:keys [root store id registry-events] :as ctx} evs item! check]
  (let [classical-ok (atom #{})
        ;; ADR 0037: a key outside the registry still counts for a
        ;; verdict a trusted delegation covers, and for nothing else
        trust* (or (:trust ctx) (trust root store registry-events))
        {:keys [signers-at delegations manifests]} (registry-view trust*)]
    (doseq [d delegations
            :when (not (:trusted? d))]
      (item! {:kind :note :level :l1 :note :delegation-untrusted
              :text (str "delegation " (shash (:event d)) "… by " (:actor d)
                         " credits nothing: " (:why d))}))
    (if-not signers-at
      (item! {:kind :skip :level :l1 :note :no-actors
              :text "no actors registry (tik actor add <name> <key.pub>)"})
      (let [unsigned (atom 0)
            all-names (store/sidecar-names store id)]
        (doseq [e (red/ordered evs)
                :let [names (sidecar-names-for store id (:event/id e) "sig")
                      cnames (event-signature/sidecar-names all-names (:event/id e))]]
          (when (and (empty? names) (empty? cnames))
            (if-let [d (delegation-trust/credit-bytes
                        manifests e (store/event-bytes store id (:event/id e)))]
              (check true :signature (:event/id e)
                     (str (shash (:event/id e)) "… by " (:event/actor e) ", named by delegation "
                          (shash (:event d)) "… by digest")
                     {:actor (:event/actor e) :scheme :manifest
                      :verdict :delegated :delegation (:event d)})
              (swap! unsigned inc)))
          (let [composite? (when (seq cnames)
                             (composite-items ctx trust* e cnames check))]
            (doseq [name names
                    :let [[ok? text extra] (classical-item ctx trust* e name composite?)]]
              (when (#{:verified :delegated :anchored} (:verdict extra))
                (swap! classical-ok conj (:event/id e)))
              (check ok? :signature (:event/id e) text extra))))
        (when (pos? @unsigned)
          (item! {:kind :note :level :l1 :note :unsigned :count @unsigned
                  :text (str @unsigned " event(s) unsigned"
                             " (authenticity unclaimed, not failed)")}))))
    @classical-ok))

(defn- l1-post-quantum
  "ADR 0036: every post-quantum sidecar present is checked against
  pq-signers, a countersignature seals its ancestry, and the store policy
  says which events must carry which signatures."
  [{:keys [root store id] :as ctx} evs classical-ok item! check]
  (let [pq-ok (atom #{})
        pq-file (io/file root "pq-signers")
        pq-sidecars (for [e (red/ordered evs)
                          name (sidecar-names-for store id (:event/id e) "pqsig")]
                      [e name])
        witnesses (for [e (red/ordered evs)
                        name (sidecar-names-for store id (:event/id e) "pqwitness")]
                    [e name])
        registry (when (and (or (seq pq-sidecars) (seq witnesses)) (.exists pq-file))
                   (try (pqsig/parse-registry (slurp pq-file))
                        (catch clojure.lang.ExceptionInfo ex
                          (check false :pq-registry nil (ex-message ex))
                          nil)))
        anchors (atom #{})
        policy (store-policy root)]
    (when (seq pq-sidecars)
      (if-not (.exists pq-file)
        (item! {:kind :skip :level :l1 :note :no-pq-signers
                :text (str (count pq-sidecars) " post-quantum signature(s),"
                           " no pq-signers registry")})
        (when registry
          (doseq [[e name] pq-sidecars
                  :let [holds? (pqsig/check-event
                                registry
                                {:actor (:event/actor e)
                                 :fpr (pqsig/sidecar-fpr name)
                                 :signature (store/read-sidecar store id name)
                                 :event-bytes (store/event-bytes store id (:event/id e))
                                 :namespace sign/namespace-event})]]
            (when holds? (swap! pq-ok conj (:event/id e)))
            (check holds? :pq-signature (:event/id e)
                   (str (shash (:event/id e)) "… post-quantum signed by "
                        (:event/actor e))
                   {:actor (:event/actor e) :sidecar name})))))
    ;; ADR 0036 point 7: an ML-DSA-65 countersignature over an event
    ;; seals its whole ancestry
    (doseq [[e name] witnesses
            :let [who (when registry
                        (pqsig/check-witness
                         registry
                         {:fpr (pqsig/sidecar-fpr name)
                          :signature (store/read-sidecar store id name)
                          :event-bytes (store/event-bytes store id (:event/id e))}))]]
      (when who (swap! anchors conj (:event/id e)))
      (check (some? who) :pq-witness (:event/id e)
             (str (shash (:event/id e)) "… post-quantum witnessed"
                  (if who (str " by " who " (whole ancestry)")
                      " by a key pq-signers does not allow to witness"))
             {:sidecar name :witness who}))
    (when policy
      (item! {:kind :section :level :l1-policy :text "L1 signature policy (signatures.edn)"})
      (let [verified (into {} (for [e evs
                                    :let [i (:event/id e)]]
                                [i (cond-> #{}
                                     (or (classical-ok i)
                                         (credit/classical-anchor (crediting-anchors ctx) e))
                                     (conj :ssh-ed25519)
                                     (@pq-ok i) (conj :ml-dsa-65))]))
            rows (sigpolicy/judge policy evs {:verified verified :anchors @anchors})
            failed (remove :ok? rows)]
        (doseq [{:keys [msg]} failed] (check false :policy nil msg))
        (when (empty? failed)
          (check true :policy nil (str "every event meets signatures.edn ("
                                       (count evs) " checked)")))))))

(defn- l3-witnesses [{:keys [root store id] :as ctx} evs item! check]
  (let [signers (io/file root "actors")
        by-id (into {} (map (juxt :event/id identity)) evs)
        registry (or (composite-registry root) {})
        heads (dag/heads evs)
        marks (for [head heads
                    name (sidecar-names-for store id head witness-mark/kind)]
                [head name])
        witnessed (for [head heads
                        name (sidecar-names-for store id head "witness")]
                    [head name])]
    (when (and (empty? marks) (empty? witnessed))
      (item! {:kind :note :level :l3 :note :no-witness
              :text "no countersigned heads (tik witness <id>)"}))
    (doseq [[head name] marks
            :let [{:keys [verdict witness at]}
                  (witness-mark/judge registry
                                      {:name name :target head
                                       :expect {:witness/ticket id :witness/head head}
                                       :mark-bytes (store/read-sidecar store id name)})]]
      (check (= :verified verdict)
             :witness head
             (str (shash head) "… witnessed by "
                  (if (= :verified verdict)
                    (str witness " at " at " with a composite key")
                    (str "nobody: the mark " (witness-mark/verdict-text verdict))))
             {:sidecar name :witness witness :at at :reason verdict}))
    ;; SSHSIG countersignatures stay readable until every store has
    ;; migrated (ADR 0055 point 8)
    (doseq [[head name] witnessed
            :let [sig (store/read-sidecar store id name)
                  cover (credit/classical-cover (crediting-anchors ctx) (by-id head) name sig)]]
      (if cover
        (item! {:kind :note :level :l3 :note :witness-not-read :event head :sidecar name
                :anchor (:digest cover)
                :text (str (shash head) "… carries a classical countersignature that is not read"
                           " and witnesses nobody: the migration anchor "
                           (subs (:digest cover) 0 16) "… credits the event")})
        (let [ev-bytes (store/event-bytes store id head)
              who (and (.exists signers) ev-bytes sig
                       (first (sign/find-principals-bytes
                               signers ev-bytes sig
                               sign/namespace-witness)))]
          (check (boolean (and who (sign/verify-bytes signers ev-bytes sig who
                                                      sign/namespace-witness)))
                 :witness head
                 (str (shash head) "… witnessed by "
                      (or who "<unregistered key>")
                      " (whole ancestry)")
                 {:sidecar name :witness who}))))))

(defn- credit-items
  "What derivation credits of the ticket's events `evs` under the credit
  context `cctx` (tik.credit, read without the verdict cache), as notes:
  how many events count, and each that contributes nothing with its
  reason. Returns the credited events."
  [{:keys [store id]} cctx evs item!]
  (let [{:keys [credited uncredited]} (credit/judge cctx store id evs)]
    (doseq [p (credit/anchor-problems cctx)]
      (item! {:kind :note :level :l1 :note :anchor-credits-nothing
              :text (credit/anchor-problem-text p)}))
    (item! {:kind :note :level :l1 :note :credited :count (count credited)
            :text (str (count credited) " of " (count evs) " event(s) credited"
                       (when (seq (credit/anchors cctx))
                         " (by a composite signature or the migration anchor)"))})
    (doseq [u uncredited]
      (item! (merge {:kind :note :level :l1 :note :uncredited :event (:event u)
                     :text (str (credit/describe #(str (shash %) "…") u)
                                " — it contributes nothing to the derivation")}
                    (select-keys u [:reason :signatures]))))
    credited))

(defn- l2-reproducibility [{:keys [id load-process roles-for now]} evs check]
  (let [state (red/ticket-state evs)
        proc (load-process state)]
    (check (or (nil? (:process-hash state))
               (= (:process-hash state) (process/process-hash proc)))
           :pinned-definition nil
           "pinned process hash resolves to its definition")
    ;; an audit reports and continues — a derivation that raises is a
    ;; FAIL line for THIS ticket, never an aborted audit
    (try
      (let [roles (roles-for proc {:id id :events evs})
            reached (stage/effective-reached proc evs (now) roles)]
        (doseq [{:keys [event] :as fact} (register-audit/unpinned-facts proc roles evs)]
          (check false :pinned-key event (register-audit/unpinned-text fact)))
        (check true :derivation nil
               (str "derived: " (str/join ", " (map str (sort-by str reached))))
               {:reached (vec (sort-by str reached))}))
      (catch Exception e
        (check false :derivation nil (str "derivation raises: " (ex-message e)))))))

(defn ticket-ladder
  "The verify ladder for ticket `id` as a vector of items, in the order
  `tik verify <id>` prints them. Each item has :kind (:section, :check,
  :note or :skip), :level and :text; a check also has :ok?, :check (what
  it judged) and, where it is about one event, :event.

  `ctx` keys:
    :root            the store root (actors, pq-signers, signatures.edn,
                     oidc.edn and jwks/ are read from it)
    :store           the EventStore
    :db              the SQLite database the store reads, or nil for a
                     file store
    :id              the ticket uuid
    :registry-events the store's identity-registry events
    :trust           the result of `trust` for this store, used instead of
                     :registry-events when given
    :load-process    state -> the definition the ticket derives under
    :roles-for       definition, {:id :events} of the ticket -> the roles a
                     derivation under it runs with
    :now             thunk -> the verifier's Instant
    :credit          the credit context (tik.credit/context, built with
                     :cache? false so no verdict cache is read), or nil;
                     with it, L1 names every event derivation does not
                     credit, L2 derives over the credited events alone, and
                     a classical signature its anchors credit is not read"
  [{:keys [root store db id now] :as ctx}]
  (let [items (transient [])
        item! (fn [m] (conj! items m))
        level (atom :l0)
        check (fn
                ([ok? what event text] (item! (cond-> {:kind :check :level @level
                                                       :ok? (boolean ok?) :check what
                                                       :text text}
                                                event (assoc :event event))))
                ([ok? what event text extra]
                 (item! (merge (cond-> {:kind :check :level @level
                                        :ok? (boolean ok?) :check what :text text}
                                 event (assoc :event event))
                               extra))))
        section! (fn [lv text] (reset! level lv) (item! {:kind :section :level lv :text text}))]
    (section! :l0 "L0 integrity")
    (if db
      (l0-sqlite db id check)
      (l0-files root id check))
    ;; the audit reports and continues even when the event SET cannot be
    ;; assembled — L0 above already named the offending file or row
    (when-let [evs (try (store/events store id)
                        (catch Exception e
                          (check false :events nil (str "events unreadable: "
                                                        (ex-message e)))
                          nil))]
      (check (empty? (dag/missing-parents evs)) :parents nil "all parents present")
      (check (= 1 (count (dag/roots evs))) :root nil "exactly one root (:ticket/create)")
      ;; A claimed time ahead of the verifier's clock is ADMISSIBLE
      ;; (ADR 0011 — the log holds every well-formed claim) and
      ;; consequential: :at is the reduction sort key AND the instant
      ;; guards evaluate at, so such an event sorts last until its time
      ;; arrives and satisfies :elapsed-since on the spot — permanently
      ;; where the stage it gates is sticky. Noted, never failed.
      (let [t (now)
            ahead (filterv #(let [a (:event/at %)]
                              (and (instance? Instant a)
                                   (.isAfter ^Instant a ^Instant t)))
                           evs)]
        (when (seq ahead)
          (item! {:kind :note :level :l0 :note :ahead :count (count ahead)
                  :text (str (count ahead) " event(s) claim a time ahead"
                             " of this clock (latest "
                             (:event/at (last (sort-by :event/at ahead)))
                             ") — these sort last and satisfy elapsed-since early")})))
      (section! :l1 "L1 authenticity")
      (let [classical-ok (l1-signatures ctx evs item! check)]
        (l1-post-quantum ctx evs classical-ok item! check))
      (let [credited (if-let [cctx (:credit ctx)]
                       (credit-items ctx cctx evs item!)
                       evs)]
        (section! :l3 "L3 provenance (witness countersignatures)")
        (l3-witnesses ctx evs item! check)
        (section! :l2 "L2 reproducibility")
        ;; a ticket whose create event is uncredited pins no definition
        (if (some #(= :ticket/create (:event/type %)) credited)
          (l2-reproducibility ctx credited check)
          (item! {:kind :note :level :l2 :note :derives-nothing
                  :text "derives nothing: its create event is not credited"}))))
    (persistent! items)))
