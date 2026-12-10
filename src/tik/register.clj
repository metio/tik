;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register
  "The role register as a signed log (ADR 0039): who is in which role, who
  may change that, and which actors are human, folded from the events of
  one well-known ticket pinned to the built-in `role-register` process.

  Everything here is pure. The caller reads the register ticket's events,
  checks every signature sidecar on them against the keys the register
  names, and hands over what verified as `[event-id fingerprint]` pairs;
  this namespace decides which edits those signatures make count.

  The rules, each with its reason:

  - The genesis is the first `[:register :authorities]` assertion. It names
    the authorities by public key and counts only when every key it names
    signed it, so nobody can root a register in a key that did not agree.
    The register ticket's id is the name UUID of the genesis's sorted root
    fingerprints, so a register with other roots is another ticket.
  - Every later edit of `[:register :authorities]`, `[:register :humans]`
    or `[:role <role> :members]` counts only when signed by an authority
    in force among the edit's own ancestors, under that authority's actor
    name. The keys come from the register alone: the store's `actors` file
    is never consulted, so a line appended there creates no authority.
  - An authority entry with `:touch true` counts only through a signature
    whose security key reported user presence.
  - After a signature policy's `:from` (ADR 0036), an edit also needs an
    ML-DSA-65 signature by the authority's `:pq-key`.
  - A removal revokes causally: an edit signed by a key counts only when
    it is an ancestor of every counted authority change that removes the
    key. An edit made on a fork the removal did not see counts for
    nothing, however it is dated.
  - Concurrent values of one path resolve to their intersection, so a
    concurrent pair never grants what one authority withheld.

  `fold` answers the authorities, humans and roles at an instant, with the
  edits that counted and why the others did not."
  (:require [clojure.set :as set]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.identity :as identity]
            [tik.process :as process]
            [tik.reduce :as red])
  (:import (java.security MessageDigest)
           (java.time Instant)
           (java.util Base64)))

;; ------------------------------------------------------------ the process

(def process-name
  "The name of the built-in process a register ticket pins."
  "role-register")

(def definition
  "The built-in `role-register` definition. A register ticket pins exactly
  this definition's hash: the register's rules are this namespace, so a
  store cannot swap in a definition of its own under the same name, and
  the definition needs no publication signature (ADR 0054) because nobody
  in the store authored it."
  {:process/id :role-register
   :process/version 1
   :process/guard-vocab 1
   :lint {:runbooks :off}
   :process/stages [{:stage/id :register :guards []}]})

(def definition-hash
  "The content hash a register ticket pins."
  (process/process-hash definition))

(defn register-create?
  "Whether `e` creates a ticket pinned to the role-register process, by
  name. A store holding more than one such ticket fails `tik verify`."
  [e]
  (and (= :ticket/create (:event/type e))
       (let [p (get-in e [:event/body :ticket/process])]
         (and (or (keyword? p) (string? p))
              (= process-name (name p))))))

;; ------------------------------------------------------------ fingerprints

(defn- key-blob
  "The wire bytes of an OpenSSH public key line, or nil."
  ^bytes [line]
  (when (identity/public-key-line? line)
    (try (.decode (Base64/getDecoder) ^String (second (str/split line #" ")))
         (catch IllegalArgumentException _ nil))))

(defn- sha256 ^bytes [^bytes b]
  (.digest (MessageDigest/getInstance "SHA-256") b))

(defn sidecar-fingerprint
  "The fingerprint a signature sidecar of `key-line` carries in its name
  (`<event-id>.sig.<fpr>`): the first 16 hex characters of SHA-256 over
  the key blob, as tik.sign/fingerprint computes it. nil for a line that
  is not one OpenSSH public key."
  [key-line]
  (when-let [blob (key-blob key-line)]
    (subs (canonical/sha256-hex-bytes blob) 0 16)))

(defn root-fingerprint
  "The fingerprint a reader compares and pins for a root key: OpenSSH's
  own `SHA256:<base64>` form, which `ssh-keygen -lf <key>` prints, so the
  maintainer checks it against the key without tik. nil for a line that
  is not one OpenSSH public key."
  [key-line]
  (when-let [blob (key-blob key-line)]
    (str "SHA256:" (str/replace (.encodeToString (Base64/getEncoder) (sha256 blob))
                                #"=+$" ""))))

(defn pq-fingerprint
  "The hex SHA-256 of an ML-DSA-65 public key given as base64 DER, the
  fingerprint its `.pqsig.` sidecar carries (tik.pqsig/fingerprint). nil
  when the value is not base64."
  [pq-key]
  (when (string? pq-key)
    (try (canonical/sha256-hex-bytes (.decode (Base64/getDecoder) ^String pq-key))
         (catch IllegalArgumentException _ nil))))

(defn- name-uuid
  "A UUIDv8 from SHA-256 over `s` (tik.forge/name-uuid's shape)."
  [s]
  (let [hex (canonical/sha256-hex s)
        msb (Long/parseUnsignedLong (subs hex 0 16) 16)
        lsb (Long/parseUnsignedLong (subs hex 16 32) 16)]
    (java.util.UUID. (bit-or (bit-and msb (bit-not 0xF000)) 0x8000)
                     (bit-or (bit-and lsb 0x3FFFFFFFFFFFFFFF) Long/MIN_VALUE))))

(defn register-id
  "The register ticket's id for root fingerprints `fprs`: the name UUID of
  their sorted, de-duplicated list. Order and repetition do not change it,
  so `tik register init` with the same keys always names the same ticket."
  [fprs]
  (name-uuid (str "tik/role-register " (str/join "," (sort (distinct fprs))))))

;; ------------------------------------------------------------ value shapes

(def path-authorities [:register :authorities])
(def path-humans [:register :humans])

(defn role-path
  "The fact path holding `role`'s members."
  [role]
  [:role role :members])

(defn- role-of
  "The role a register fact path names, or nil when the path is no role."
  [path]
  (when (and (vector? path) (= 3 (count path)) (= :role (nth path 0))
             (keyword? (nth path 1)) (= :members (nth path 2)))
    (nth path 1)))

(defn register-path?
  "Whether `path` is one the register's rules govern."
  [path]
  (boolean (or (= path path-authorities) (= path path-humans) (role-of path))))

(defn authority-entry?
  "Whether `x` is one authority entry: an actor name, one OpenSSH public
  key, and optionally a base64 ML-DSA-65 key and a boolean :touch. Unknown
  keys are refused, because an entry the reader half understands could
  mean more to its author than to the verifier."
  [x]
  (and (map? x)
       (every? #{:actor :key :pq-key :touch} (keys x))
       (identity/principal? (:actor x))
       (some? (sidecar-fingerprint (:key x)))
       (or (not (contains? x :pq-key)) (some? (pq-fingerprint (:pq-key x))))
       (or (not (contains? x :touch)) (boolean? (:touch x)))))

(defn authorities-value?
  "Whether `v` is a valid `[:register :authorities]` value: a non-empty
  vector of entries with distinct keys."
  [v]
  (and (vector? v) (seq v) (every? authority-entry? v)
       (apply distinct? (map (comp sidecar-fingerprint :key) v))))

(defn humans-value?
  "Whether `v` is a valid `[:register :humans]` value: actor name -> a
  vector of key fingerprint strings."
  [v]
  (and (map? v)
       (every? (fn [[k fprs]] (and (identity/principal? k) (vector? fprs)
                                   (every? (every-pred string? (complement str/blank?)) fprs)))
               v)))

(defn members-value?
  "Whether `v` is a valid role membership: a sorted vector of distinct
  actor names."
  [v]
  (and (vector? v) (every? identity/principal? v)
       (= v (vec (sort (distinct v))))))

(defn- valid-value? [path v]
  (cond (= path path-authorities) (authorities-value? v)
        (= path path-humans) (humans-value? v)
        (role-of path) (members-value? v)
        :else false))

(defn roots
  "The root fingerprints an authorities value names, sorted."
  [authorities]
  (vec (sort (distinct (keep (comp root-fingerprint :key) authorities)))))

;; ---------------------------------------------------------------- the DAG

(defn- ancestor-index
  "event id -> the set of its strict ancestors' ids, within `events`. A
  parent outside the set contributes nothing."
  [events]
  (let [by-id (into {} (map (juxt :event/id identity)) events)]
    (reduce (fn [acc e]
              (let [ps (filter by-id (:event/parents e))]
                (assoc acc (:event/id e)
                       (into (set ps) (mapcat acc) ps))))
            {}
            ;; parents first: an event's ancestors are folded before it
            (loop [order [] seen #{} pending (vec (red/order events))]
              (if (empty? pending)
                order
                (let [ready (filter #(every? (fn [p] (or (seen p) (not (by-id p))))
                                             (:event/parents %))
                                    pending)]
                  (if (empty? ready)
                    ;; a cycle cannot be hashed into existence; whatever is
                    ;; left has no well-founded ancestry and is dropped
                    order
                    (let [ids (set (map :event/id ready))]
                      (recur (into order ready) (into seen ids)
                             (vec (remove #(ids (:event/id %)) pending)))))))))))

(defn- at-or-before
  "The events claimed at or before `at` whose every ancestor also is, so a
  backdated edit on top of a later one does not slip in alone. nil `at`
  keeps everything."
  [events ^Instant at]
  (if (nil? at)
    events
    (let [by-id (into {} (map (juxt :event/id identity)) events)
          ok? (memoize (fn ok? [id]
                         (let [e (by-id id)]
                           (boolean (and e (not (.isAfter ^Instant (:event/at e) at))
                                         (every? #(or (not (by-id %)) (ok? %))
                                                 (:event/parents e)))))))]
      (filterv #(ok? (:event/id %)) events))))

(defn- maximal
  "The edits in `edits` that are no ancestor of another one there."
  [ancestry edits]
  (let [ids (set (map :event/id edits))]
    (filterv (fn [e] (not-any? #(contains? (ancestry %) (:event/id e)) ids)) edits)))

;; ---------------------------------------------------------- intersections

(defn- intersect-authorities
  "The entries every value names identically."
  [vs]
  (let [sets (map set vs)]
    (vec (sort-by :key (apply set/intersection sets)))))

(defn- intersect-humans
  "Actors every value names, each with the fingerprints every value pins."
  [vs]
  (let [actors (apply set/intersection (map (comp set keys) vs))]
    (into {} (for [a actors]
               [a (vec (sort (apply set/intersection (map #(set (get % a)) vs))))]))))

(defn- intersect-members [vs]
  (vec (sort (apply set/intersection (map set vs)))))

(defn- resolve-value
  "The value of `path` among the counted edits `edits`: the single
  maximal one's, or the intersection of concurrent maximal ones."
  [path ancestry edits]
  (let [mx (maximal ancestry edits)
        vs (map #(get-in % [:event/body :fact/value]) mx)]
    (cond
      (empty? mx) nil
      (= 1 (count (distinct vs))) (first vs)
      (= path path-authorities) (intersect-authorities vs)
      (= path path-humans) (intersect-humans vs)
      :else (intersect-members vs))))

;; ------------------------------------------------------------- crediting

(defn- edit? [e]
  (and (= :fact/assert (:event/type e))
       (register-path? (get-in e [:event/body :fact/path]))))

(defn- signed-as?
  "Whether `entry`'s signatures on edit `e` satisfy the rules: its ssh key
  verified (with a touch where the entry demands one) and, when the
  policy requires post-quantum signatures at the edit's instant, its
  ML-DSA-65 key verified too."
  [{:keys [verified touched pq-verified pq-required?]} e entry]
  (let [id (:event/id e)
        fpr (sidecar-fingerprint (:key entry))
        pq (pq-fingerprint (:pq-key entry))]
    (and (contains? verified [id fpr])
         (or (not (:touch entry)) (contains? touched [id fpr]))
         (or (not (pq-required? (:event/at e)))
             (and pq (contains? pq-verified [id pq]))))))

(defn- signing-entry
  "The authority in `auth` under `e`'s actor whose signatures make `e`
  count, or nil."
  [sigs e auth]
  (some #(when (and (= (:event/actor e) (:actor %)) (signed-as? sigs e %)) %) auth))

(defn- genesis-candidates
  "Authorities assertions with no authorities assertion among their
  ancestors."
  [ancestry edits]
  (let [auth-edits (filter #(= path-authorities (get-in % [:event/body :fact/path])) edits)
        ids (set (map :event/id auth-edits))]
    (filterv (fn [e] (empty? (set/intersection ids (ancestry (:event/id e))))) auth-edits)))

(defn- genesis-ok?
  "Whether candidate `e` is a genesis this ticket can be rooted in: a
  valid value, roots hashing to the ticket's id, an actor among the
  authorities, and a signature by every key it names."
  [sigs ticket e]
  (let [v (get-in e [:event/body :fact/value])]
    (and (authorities-value? v)
         (= ticket (register-id (roots v)))
         (some #(= (:event/actor e) (:actor %)) v)
         (every? #(signed-as? sigs e %) v))))

(defn- credit-pass
  "One topological pass: which edits count, given the edits already
  `revoked`. Returns {:credited {id entry} :auth {id authority-set}}."
  [{:keys [ancestry order genesis]} sigs revoked]
  (reduce
   (fn [{:keys [credited] :as acc} e]
     (let [id (:event/id e)
           path (get-in e [:event/body :fact/path])
           auth-edits (filter #(and (contains? credited (:event/id %))
                                    (= path-authorities (get-in % [:event/body :fact/path])))
                              (map (:by-id acc) (ancestry id)))
           auth (resolve-value path-authorities ancestry auth-edits)
           entry (cond
                   (= id (:event/id genesis)) (first (filter #(= (:event/actor e) (:actor %))
                                                             (get-in e [:event/body :fact/value])))
                   (or (nil? genesis)
                       (contains? revoked id)
                       (not (contains? (ancestry id) (:event/id genesis)))
                       (not (valid-value? path (get-in e [:event/body :fact/value]))))
                   nil
                   :else (signing-entry sigs e auth))]
       (cond-> (assoc-in acc [:auth id] auth)
         entry (assoc-in [:credited id] entry))))
   {:credited {} :auth {} :by-id (into {} (map (juxt :event/id identity)) order)}
   order))

(defn- removals
  "key -> the counted authority changes that removed it."
  [{:keys [order]} {:keys [credited auth]}]
  (reduce (fn [acc e]
            (let [id (:event/id e)]
              (if (and (contains? credited id)
                       (= path-authorities (get-in e [:event/body :fact/path])))
                (let [before (set (map :key (get auth id)))
                      after (set (map :key (get-in e [:event/body :fact/value])))]
                  (reduce #(update %1 %2 (fnil conj []) id) acc (set/difference before after)))
                acc)))
          {} order))

(defn- revoked-by
  "The counted edits whose signing key a counted change removed without
  having seen them."
  [{:keys [ancestry]} {:keys [credited] :as pass}]
  (let [removed (removals {:order (vals (:by-id pass))} pass)]
    (into #{}
          (keep (fn [[id entry]]
                  (when (some (fn [r] (and (not= r id) (not (contains? (ancestry r) id))))
                              (get removed (:key entry)))
                    id)))
          credited)))

(defn- credit
  "The fixpoint of crediting and causal revocation. Revocation only ever
  grows, so it terminates within one pass per edit; a revocation that a
  later pass would no longer justify stays, which errs towards counting
  less."
  [ctx sigs]
  (loop [revoked #{} n 0]
    (let [pass (credit-pass ctx sigs revoked)
          more (into revoked (revoked-by ctx pass))]
      (if (or (= more revoked) (> n (count (:order ctx))))
        (assoc pass :revoked revoked)
        (recur more (inc n))))))

(defn- reason
  "Why edit `e` did not count, for verify's report."
  [{:keys [ancestry genesis]} sigs {:keys [auth revoked]} e]
  (let [id (:event/id e)
        path (get-in e [:event/body :fact/path])
        claimed (filter #(= (:event/actor e) (:actor %)) (get auth id))]
    (cond
      (nil? genesis) :register/no-genesis
      (contains? revoked id) :register/revoked
      (not (contains? (ancestry id) (:event/id genesis))) :register/before-genesis
      (not (valid-value? path (get-in e [:event/body :fact/value]))) :register/malformed-value
      (empty? claimed) :register/not-an-authority
      (some #(and (contains? (:verified sigs) [id (sidecar-fingerprint (:key %))])
                  (:touch %)
                  (not (contains? (:touched sigs) [id (sidecar-fingerprint (:key %))])))
            claimed) :register/untouched
      (some #(contains? (:verified sigs) [id (sidecar-fingerprint (:key %))]) claimed)
      :register/post-quantum-missing
      :else :register/bad-signature)))

(defn fold
  "The register a derivation at `at` runs against.

  `opts`:
    :ticket       the register ticket's id
    :events       its events
    :verified     set of [event-id sidecar-fpr]: SSHSIG sidecars that
                  verify over the event's bytes against the key with that
                  fingerprint, in the tik-event namespace
    :touched      the subset whose security key reported user presence
    :pq-verified  set of [event-id pq-fpr]: ML-DSA-65 sidecars that verify
    :pq-required? (fn [instant]) -> whether the signature policy demands
                  a post-quantum signature for an event claimed then
    :at           the instant (nil: every event)

  Returns {:genesis id-or-nil :roots [fpr] :authorities [entry]
  :humans {actor [fpr]} :roles {role {:members [actor]}} :credited #{id}
  :uncredited [{:event id :actor a :path p :reason kw}]
  :problems [{:reason kw ...}]}."
  [{:keys [ticket events verified touched pq-verified pq-required? at]}]
  (let [events (at-or-before (red/dedupe-events events) at)
        ancestry (ancestor-index events)
        order (filterv #(contains? ancestry (:event/id %)) (red/order events))
        edits (filterv edit? order)
        sigs {:verified (set verified) :touched (set touched)
              :pq-verified (set pq-verified) :pq-required? (or pq-required? (constantly false))}
        candidates (genesis-candidates ancestry edits)
        good (filterv #(genesis-ok? sigs ticket %) candidates)
        genesis (when (= 1 (count (distinct (map #(get-in % [:event/body :fact/value]) good))))
                  (first (sort-by (juxt :event/at :event/id) good)))
        ctx {:ancestry ancestry :order edits :genesis genesis}
        pass (credit ctx sigs)
        credited (:credited pass)
        counted (filterv #(contains? credited (:event/id %)) edits)
        value-of (fn [path] (resolve-value path ancestry (filter #(= path (get-in % [:event/body :fact/path])) counted)))
        authorities (or (value-of path-authorities) [])
        role-paths (into (sorted-set) (keep #(role-of (get-in % [:event/body :fact/path]))) counted)]
    {:genesis (:event/id genesis)
     :roots (if genesis (roots (get-in genesis [:event/body :fact/value])) [])
     :authorities authorities
     :humans (or (value-of path-humans) {})
     :roles (into (sorted-map) (for [r role-paths] [r {:members (value-of (role-path r))}]))
     :credited (set (keys credited))
     :uncredited (vec (for [e edits :when (not (contains? credited (:event/id e)))]
                        {:event (:event/id e) :actor (:event/actor e)
                         :path (get-in e [:event/body :fact/path])
                         :reason (reason ctx sigs pass e)}))
     :problems (cond-> []
                 (and (seq candidates) (empty? good))
                 (conj {:reason :register/genesis-unsigned
                        :events (mapv :event/id candidates)})
                 (< 1 (count (distinct (map #(get-in % [:event/body :fact/value]) good))))
                 (conj {:reason :register/several-genesis
                        :events (mapv :event/id good)}))}))

;; -------------------------------------------------------- humans and kinds

(defn human?
  "Whether the register declares `actor` human."
  [register actor]
  (contains? (:humans register) actor))

(defn effective-roles
  "The role memberships a derivation runs against when the store holds a
  register: the pinned definition's roles overridden role by role by the
  register's, then every role of store kind `:humans` (`kinds`, from
  tik.process/role-kinds; a role absent from it is undeclared) stripped
  of the members the register does not declare human.

  A role no definition declares counts as `:humans` for the register's
  edits only: the members a pinned definition itself lists for such a
  role keep counting, as they did before the register existed. A role a
  definition declares `:admits :humans` loses its non-human members from
  both sources."
  [pinned-roles register kinds]
  (let [humans (:humans register)
        from-register (:roles register)
        human? #(contains? humans %)]
    (into {}
          (for [r (distinct (concat (keys pinned-roles) (keys from-register)))
                :let [kind (get kinds r)
                      entry (merge (get pinned-roles r) (get from-register r))
                      members (vec (:members entry))
                      filtered (if (or (= :humans kind)
                                       (and (nil? kind) (contains? from-register r)))
                                 (filterv human? members)
                                 members)]]
            [r (assoc entry :members filtered)]))))

(defn kind-violations
  "The counted role edits that put a non-human into a role of store kind
  `:humans`, or into a role no definition declares: what `tik verify`
  fails, because a definition reserved the role for humans and an
  authority signed an agent into it anyway."
  [register events kinds]
  (let [credited (:credited register)
        humans (:humans register)]
    (vec (for [e events
               :when (contains? credited (:event/id e))
               :let [role (role-of (get-in e [:event/body :fact/path]))]
               :when (and role (contains? #{:humans nil} (get kinds role)))
               :let [agents (remove #(contains? humans %) (get-in e [:event/body :fact/value]))]
               :when (seq agents)]
           {:reason :register/agent-in-humans-role :event (:event/id e)
            :role role :actors (vec agents)}))))
