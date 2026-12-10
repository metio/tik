;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-store
  "The role register as a store holds it (ADR 0039): where the register
  ticket is, which of its signatures verify, the reader's pin, and the
  folded register tik.register answers.

  The register ticket is found through the `role-register` file in the
  store root, which names its id, or through the reader's pin, from which
  the id follows. Neither is trusted for more than finding the ticket:
  the ticket's id must be the name UUID of its genesis's roots, the
  genesis must be signed by every root, and a pin that names other roots
  refuses the register. `tik verify` scans every ticket and fails a store
  holding a register the file does not name, or more than one.

  Signatures are checked against the keys the register itself names,
  never against `actors` or `pq-signers`, so a line appended to either
  creates no authority."
  (:require [briko.edn :as bedn]
            [briko.sshsig :as sshsig]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.pqsig :as pqsig]
            [tik.process :as process]
            [tik.register :as reg]
            [tik.sign :as sign]
            [tik.sigpolicy :as sigpolicy]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.util Base64)))

;; ------------------------------------------------------------ the pointer

(defn marker-file
  "The file in the store root naming the register ticket."
  ^File [root]
  (io/file (str root) "role-register"))

(defn marker-id
  "The register ticket id the store's `role-register` file names, nil when
  there is none. A file that does not hold exactly one uuid throws, since
  a store that tried to name a register must not quietly fall back to
  the unsigned file."
  [root]
  (let [f (marker-file root)]
    (when (.exists f)
      (let [text (str/trim (slurp f :encoding "UTF-8"))]
        (or (parse-uuid text)
            (throw (ex-info (str "malformed " f ": expected one ticket id")
                            {:reason :register/malformed-marker :file (str f)})))))))

;; ---------------------------------------------------------------- the pin

(defn pins-file
  "The reader's register pins, outside every store:
  $XDG_CONFIG_HOME/tik/register-pins.edn, or ~/.config/tik/... ."
  ^File []
  ;; the reader's own configuration, not a store variable: one file holds
  ;; the pins of every store this user reads
  (let [base (or (not-empty (System/getenv "XDG_CONFIG_HOME"))
                 (str (System/getProperty "user.home") "/.config"))]
    (io/file base "tik" "register-pins.edn")))

(defn- store-key [root]
  (str (.getCanonicalFile (io/file (str root)))))

(defn read-pins
  "store root -> pinned root fingerprints. An unreadable file throws: a
  pin the reader cannot read must not read as no pin."
  []
  (let [f (pins-file)]
    (if (.exists f)
      (let [m (try (canonical/parse (slurp f :encoding "UTF-8"))
                   (catch Exception e
                     (throw (ex-info (str "malformed " f ": " (ex-message e))
                                     {:reason :register/malformed-pins :file (str f)}))))]
        (when-not (and (map? m) (every? string? (keys m))
                       (every? #(and (vector? %) (every? string? %)) (vals m)))
          (throw (ex-info (str "malformed " f ": expected {\"<store root>\" [\"SHA256:…\" …]}")
                          {:reason :register/malformed-pins :file (str f)})))
        m)
      {})))

(defn pin-for
  "The root fingerprints the reader pinned for the store at `root`, or nil."
  [root]
  (get (read-pins) (store-key root)))

(defn write-pin!
  "Record `fprs` as the pin for the store at `root`."
  [root fprs]
  (let [f (pins-file)]
    (io/make-parents f)
    (spit f (bedn/write-pretty (assoc (read-pins) (store-key root) (vec (sort fprs)))
                               {:width 72 :sort-keys? true})
          :encoding "UTF-8")
    f))

;; ------------------------------------------------------------- the scan

(defn register-tickets
  "Every ticket in `s` whose create event names the role-register process,
  as [id events]. The full scan `tik verify` runs; derivation finds the
  register through the pointer instead."
  [s]
  (into []
        (keep (fn [id]
                (try (when (some reg/register-create? (fstore/create-candidates s id))
                       [id (store/events s id)])
                     (catch Exception _ nil))))
        (store/ticket-ids s)))

;; ------------------------------------------------------------ signatures

(defn- candidate-entries
  "Every well-formed authority entry any authorities assertion in
  `events` names, counted or not: the keys a signature may be checked
  against. Which of them counted is the fold's question."
  [events]
  (into #{}
        (comp (filter #(and (= :fact/assert (:event/type %))
                            (= reg/path-authorities (get-in % [:event/body :fact/path]))))
              (mapcat #(let [v (get-in % [:event/body :fact/value])] (when (vector? v) v)))
              (filter reg/authority-entry?))
        events))

(defn- ssh-verifies?
  "Whether `sig` verifies `bytes` as a tik-event signature by the single
  key `key-line`."
  [key-line ^bytes bytes ^bytes sig]
  (true? (sign/verify-text (str "register namespaces=\"tik-event\" " key-line "\n")
                           bytes sig "register" sign/namespace-event)))

(defn signatures
  "The signatures on register `events` of ticket `id` in `s`, checked
  against the keys the register names: {:verified #{[event-id fpr]}
  :touched #{…} :pq-verified #{[event-id pq-fpr]}}. A security-key
  signature verifies only when its key reported user presence (briko.sshsig
  refuses an untouched one), so every verified security-key pair is also
  touched."
  [s id events]
  (let [entries (candidate-entries events)
        by-fpr (group-by #(reg/sidecar-fingerprint (:key %)) entries)
        pq-by-fpr (into {} (keep #(when-let [k (:pq-key %)] [(reg/pq-fingerprint k) k])) entries)
        names (store/sidecar-names s id)
        ids (set (map :event/id events))]
    (reduce
     (fn [acc name]
       (let [[_ eid kind fpr] (re-matches #"(.+)\.(sig|pqsig)\.([0-9a-f]+)" name)]
         (if-not (contains? ids eid)
           acc
           (case kind
             "sig"
             (if-let [cands (get by-fpr fpr)]
               (let [bytes (store/event-bytes s id eid)
                     sig (store/read-sidecar s id name)
                     ok (some #(when (and bytes sig (ssh-verifies? (:key %) bytes sig)) %) cands)]
                 (cond-> acc
                   ok (update :verified conj [eid fpr])
                   (and ok (str/starts-with? (:key ok) "sk-")) (update :touched conj [eid fpr])))
               acc)
             "pqsig"
             (if-let [k (get pq-by-fpr fpr)]
               (let [bytes (store/event-bytes s id eid)
                     sig (store/read-sidecar s id name)]
                 (if (and bytes sig (pqsig/verify-event (.decode (Base64/getDecoder) ^String k)
                                                        sig bytes))
                   (update acc :pq-verified conj [eid fpr])
                   acc))
               acc)
             acc))))
     {:verified #{} :touched #{} :pq-verified #{}}
     names)))

(defn pq-required
  "The predicate of instants at which `policy` demands an ML-DSA-65
  signature. A malformed policy demands it always, so a broken file
  cannot relax the register."
  [policy]
  (cond
    (nil? policy) (constantly false)
    (sigpolicy/malformed policy) (constantly true)
    :else #(contains? (sigpolicy/required policy %) :ml-dsa-65)))

(defn fold-ticket
  "The folded register of ticket `id` with `events` in `s` at `at`."
  [s id events policy at]
  (reg/fold (merge {:ticket id :events events :at at
                    :pq-required? (pq-required policy)}
                   (signatures s id events))))

;; ---------------------------------------------------------- the register

(defn read-register
  "The store's register at `at`, or nil when the store has none: the fold
  plus :ticket, :pin (the reader's pinned roots, or nil) and :pinned (true
  when the roots match the pin, false when they differ, nil without one).

  The ticket is the one the `role-register` file names, else the one the
  reader's pin names. A pointer to a ticket that does not exist, or whose
  roots differ from the pin, throws: those are a broken register, and
  falling back to `roles.edn` would hand authority to whoever broke it."
  [{:keys [root store policy at pin]}]
  (let [named (marker-id root)
        pin (or pin (pin-for root))
        id (or named (when (seq pin) (reg/register-id pin)))]
    (when id
      (let [events (store/events store id)]
        (when (empty? events)
          (throw (ex-info (str "the role register " id " has no events"
                               (if named " - the role-register file names a ticket this store does not hold"
                                   " - the pinned register is not in this store"))
                          {:reason :register/missing :ticket id})))
        (let [folded (fold-ticket store id events policy at)
              pinned (when (seq pin) (= (vec (sort pin)) (:roots folded)))]
          (when (false? pinned)
            (throw (ex-info (str "the role register's roots " (str/join "," (:roots folded))
                                 " differ from the pin " (str/join "," (sort pin)))
                            {:reason :register/pin-mismatch :ticket id})))
          (assoc folded :ticket id :pin pin :pinned pinned :events events))))))

(defn- sidecar-key-line
  "The OpenSSH public key line the armored SSHSIG `sig` carries, or nil."
  [^bytes sig]
  (when-let [{:keys [public-key]} (some-> (String. sig "UTF-8") sshsig/unarmor sshsig/parse)]
    (when-let [type (sshsig/signer-key-type sig)]
      (str type " " (.encodeToString (Base64/getEncoder) ^bytes public-key)))))

(defn humans-roles
  "The roles definition `proc` itself declares `:admits :humans`: a fact
  discharges a [:signed-by] guard of such a role only from an event
  signed by a key the register pins for its actor (ADR 0039 point 6).
  Roles other definitions declare that way do not count: a definition
  opts its own tickets in."
  [proc]
  (into #{}
        (keep (fn [[r v]] (when (and (map? v) (= :humans (:admits v))) r)))
        (let [roles (when (map? proc) (:process/roles proc))]
          (if (map? roles) roles {}))))

(defn authenticated-events
  "The ids of the fact assertions among `events` of ticket `id` in `s`
  that carry a signature verifying under a key `humans` (actor ->
  fingerprints, from [:register :humans]) pins for the event's actor.
  The key is read from the signature itself and accepted only when its
  fingerprint is pinned, so neither `actors` nor any other file can add
  a key."
  [s id events humans]
  (let [sidecars (group-by #(first (str/split % #"\.sig\." 2))
                           (filter #(str/includes? % ".sig.") (store/sidecar-names s id)))]
    (into #{}
          (keep (fn [{:event/keys [actor type] :as e}]
                  (let [eid (:event/id e)
                        pins (set (get humans actor))]
                    (when (and (= :fact/assert type) (seq pins) (seq (get sidecars eid)))
                      (when-let [bytes (store/event-bytes s id eid)]
                        (when (some (fn [n]
                                      (let [sig (store/read-sidecar s id n)
                                            line (some-> sig sidecar-key-line)]
                                        (and line
                                             (contains? pins (reg/root-fingerprint line))
                                             (ssh-verifies? line bytes sig))))
                                    (get sidecars eid))
                          eid))))))
          events)))

(defn roles-for
  "The role memberships a derivation of definition `proc` runs against,
  under the role source `src`: {:register <read-register> :kinds <role
  kinds>} applies the register with humans-only roles stripped of agents
  (tik.register/effective-roles), {:file <roles.edn>} overrides the
  definition's roles with the unsigned file (tik.process/resolve-roles),
  and nil leaves the definition's declared members standing.

  Under a register, every role `proc` declares `:admits :humans` carries
  :authenticated, the events of `ticket` ({:store :id :events}) a human's
  pinned key signed. Without a ticket that set is empty, so a lens that
  does not say which ticket it derives credits no such fact."
  ([proc src] (roles-for proc src nil))
  ([proc src ticket]
   (let [pinned (or (when (map? proc) (:process/roles proc)) {})]
     (if-let [r (:register src)]
       (let [roles (reg/effective-roles pinned r (:kinds src))
             gated (humans-roles proc)]
         (if (empty? gated)
           roles
           (let [auth (if-let [{:keys [store id events]} ticket]
                        (authenticated-events store id events (:humans r))
                        #{})]
             (reduce #(assoc-in %1 [%2 :authenticated] auth) roles gated))))
       (process/resolve-roles pinned (:file src))))))
