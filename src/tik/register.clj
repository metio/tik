;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register
  "The role register as a signed log (ADR 0039): who is in which role, who
  may change that, and which actors are human, folded from the events of
  one well-known ticket pinned to the built-in `role-register` process.

  Everything here is pure. The caller reads the register ticket's events,
  checks every signature on them against the keys the register names, and
  hands over what verified as `[event-id key-id]` pairs, `key-id` being
  what `key-id` answers for the signing authority's key; this namespace
  decides which edits those signatures make count. `key-id` is the one
  seam between the register and the signature scheme: it names today's
  SSHSIG key by its sidecar fingerprint, and the composite signature of
  ADR 0055 replaces it there and in the caller's verification alone.

  The rules, each with its reason:

  - The genesis is the first `[:register :authorities]` assertion. It names
    the authorities by public key, with a threshold, and counts only when
    every key it names signed it, so nobody can root a register in a key
    that did not agree. The register ticket's id is the name UUID of the
    genesis's sorted root fingerprints, so a register with other roots is
    another ticket.
  - Every later edit of `[:register :humans]` or `[:role <role> :members]`
    counts only when signed by an authority in force among the edit's own
    ancestors, under that authority's actor name. A later edit of
    `[:register :authorities]` needs, besides that, signatures by as many
    distinct authorities in force as their threshold names, so a second
    maintainer can require two signatures to change who governs the
    register without migrating it. The keys come from the register alone:
    the store's `actors` file is never consulted, so a line appended there
    creates no authority.
  - An authority entry with `:touch true` counts only through a signature
    whose security key reported user presence.
  - A removal revokes causally: a signature by a key counts only on edits
    that are ancestors of every counted authority change removing the key.
    An edit made on a fork the removal did not see loses that signature,
    however it is dated.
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

(defn key-id
  "The identity under which a verified signature by `key` reaches `fold`:
  the sidecar fingerprint of the OpenSSH key an authority entry names. The
  signature scheme meets the register here and nowhere else."
  [key]
  (sidecar-fingerprint key))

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
  key, and optionally a boolean :touch. Unknown keys are refused, because
  an entry the reader half understands could mean more to its author than
  to the verifier."
  [x]
  (and (map? x)
       (every? #{:actor :key :touch} (keys x))
       (identity/principal? (:actor x))
       (some? (key-id (:key x)))
       (or (not (contains? x :touch)) (boolean? (:touch x)))))

(defn authorities-value?
  "Whether `v` is a valid `[:register :authorities]` value:
  `{:threshold n :authorities [entry …]}` with a non-empty vector of
  entries with distinct keys, and a threshold between 1 and their count."
  [v]
  (and (map? v)
       (= #{:threshold :authorities} (set (keys v)))
       (let [{n :threshold es :authorities} v]
         (and (vector? es) (seq es) (every? authority-entry? es)
              (apply distinct? (map (comp key-id :key) es))
              (int? n) (<= 1 n (count es))))))

(defn- entries
  "The authority entries of an authorities value."
  [v]
  (vec (:authorities v)))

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
  "The root fingerprints of authority entries `authorities`, sorted."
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
  "The entries every value names identically, under the highest threshold
  any of them sets. When fewer entries remain than that threshold, no
  authority change can count until the authorities agree again."
  [vs]
  {:threshold (apply max (map :threshold vs))
   :authorities (vec (sort-by :key (apply set/intersection (map (comp set entries) vs))))})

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
  "Whether `entry`'s key signed edit `e` and, where the entry demands it,
  its security key reported user presence."
  [{:keys [verified touched]} e entry]
  (let [pair [(:event/id e) (key-id (:key entry))]]
    (and (contains? verified pair)
         (or (not (:touch entry)) (contains? touched pair)))))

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
         (= ticket (register-id (roots (entries v))))
         (some #(= (:event/actor e) (:actor %)) (entries v))
         (every? #(signed-as? sigs e %) (entries v)))))

(defn- needed
  "How many distinct authorities must sign an edit of `path` under the
  authorities value `auth`."
  [path auth]
  (if (= path path-authorities) (:threshold auth 1) 1))

(defn- signers
  "The authority entries of `auth` whose signatures on `e` count: verified,
  touched where demanded, and not revoked."
  [sigs revoked e auth]
  (into #{} (filter #(and (signed-as? sigs e %)
                          (not (contains? revoked [(:event/id e) (:key %)]))))
        (entries auth)))

(defn- counts?
  "Whether `signed`, the counting signers of edit `e`, make it count: one
  of them under the event's actor, and as many as the path needs."
  [e path auth signed]
  (and (some #(= (:event/actor e) (:actor %)) signed)
       (<= (needed path auth) (count signed))))

(defn- credit-pass
  "One topological pass: which edits count, given the signatures already
  `revoked` as [event-id key] pairs. Returns {:credited {id #{entry}}
  :auth {id authorities-value}}, :credited holding each counted edit's
  counting signers."
  [{:keys [ancestry order genesis]} sigs revoked]
  (reduce
   (fn [{:keys [credited] :as acc} e]
     (let [id (:event/id e)
           path (get-in e [:event/body :fact/path])
           auth-edits (filter #(and (contains? credited (:event/id %))
                                    (= path-authorities (get-in % [:event/body :fact/path])))
                              (map (:by-id acc) (ancestry id)))
           auth (resolve-value path-authorities ancestry auth-edits)
           signed (cond
                    (= id (:event/id genesis)) (set (entries (get-in e [:event/body :fact/value])))
                    (or (nil? genesis)
                        (not (contains? (ancestry id) (:event/id genesis)))
                        (not (valid-value? path (get-in e [:event/body :fact/value]))))
                    nil
                    :else (let [s (signers sigs revoked e auth)]
                            (when (counts? e path auth s) s)))]
       (cond-> (assoc-in acc [:auth id] auth)
         signed (assoc-in [:credited id] signed))))
   {:credited {} :auth {} :by-id (into {} (map (juxt :event/id identity)) order)}
   order))

(defn- removals
  "key -> the counted authority changes that removed it."
  [{:keys [order]} {:keys [credited auth]}]
  (reduce (fn [acc e]
            (let [id (:event/id e)]
              (if (and (contains? credited id)
                       (= path-authorities (get-in e [:event/body :fact/path])))
                (let [before (set (map :key (entries (get auth id))))
                      after (set (map :key (entries (get-in e [:event/body :fact/value]))))]
                  (reduce #(update %1 %2 (fnil conj []) id) acc (set/difference before after)))
                acc)))
          {} order))

(defn- revoked-by
  "The [event-id key] signatures on counted edits whose key a counted
  change removed without having seen the edit."
  [{:keys [ancestry genesis]} {:keys [credited] :as pass}]
  (let [removed (removals {:order (vals (:by-id pass))} pass)]
    (set (for [[id signed] credited
               :when (not= id (:event/id genesis))
               {k :key} signed
               :when (some (fn [r] (and (not= r id) (not (contains? (ancestry r) id))))
                           (get removed k))]
           [id k]))))

(defn- credit
  "The fixpoint of crediting and causal revocation. Revocation only ever
  grows, so it terminates within one pass per signature; a revocation that
  a later pass would no longer justify stays, which errs towards counting
  less."
  [ctx sigs]
  (let [bound (inc (* (count (:order ctx))
                      (inc (count (set (keep :key (mapcat (comp entries :fact/value :event/body)
                                                          (:order ctx))))))))]
    (loop [revoked #{} n 0]
      (let [pass (credit-pass ctx sigs revoked)
            more (into revoked (revoked-by ctx pass))]
        (if (or (= more revoked) (> n bound))
          (assoc pass :revoked revoked)
          (recur more (inc n)))))))

(defn- reason
  "Why edit `e` did not count, for verify's report."
  [{:keys [ancestry genesis]} sigs {:keys [auth revoked]} e]
  (let [id (:event/id e)
        path (get-in e [:event/body :fact/path])
        claimed (filter #(= (:event/actor e) (:actor %)) (entries (get auth id)))
        verified? #(contains? (:verified sigs) [id (key-id (:key %))])]
    (cond
      (nil? genesis) :register/no-genesis
      (not (contains? (ancestry id) (:event/id genesis))) :register/before-genesis
      (not (valid-value? path (get-in e [:event/body :fact/value]))) :register/malformed-value
      (empty? claimed) :register/not-an-authority
      (some #(contains? revoked [id (:key %)]) claimed) :register/revoked
      (some #(and (verified? %) (:touch %)
                  (not (contains? (:touched sigs) [id (key-id (:key %))])))
            claimed) :register/untouched
      (some #(signed-as? sigs e %) claimed) :register/below-threshold
      :else :register/bad-signature)))

(defn fold
  "The register a derivation at `at` runs against.

  `opts`:
    :ticket    the register ticket's id
    :events    its events
    :verified  set of [event-id key-id]: signatures that verify over the
               event's bytes against the key `key-id` names, in the
               tik-event namespace
    :touched   the subset whose security key reported user presence
    :at        the instant (nil: every event)

  Returns {:genesis id-or-nil :roots [fpr] :threshold n
  :authorities [entry] :humans {actor [fpr]} :roles {role {:members
  [actor]}} :credited #{id} :uncredited [{:event id :actor a :path p
  :reason kw}] :problems [{:reason kw ...}]}."
  [{:keys [ticket events verified touched at]}]
  (let [events (at-or-before (red/dedupe-events events) at)
        ancestry (ancestor-index events)
        order (filterv #(contains? ancestry (:event/id %)) (red/order events))
        edits (filterv edit? order)
        sigs {:verified (set verified) :touched (set touched)}
        candidates (genesis-candidates ancestry edits)
        good (filterv #(genesis-ok? sigs ticket %) candidates)
        genesis (when (= 1 (count (distinct (map #(get-in % [:event/body :fact/value]) good))))
                  (first (sort-by (juxt :event/at :event/id) good)))
        ctx {:ancestry ancestry :order edits :genesis genesis}
        pass (credit ctx sigs)
        credited (:credited pass)
        counted (filterv #(contains? credited (:event/id %)) edits)
        value-of (fn [path] (resolve-value path ancestry (filter #(= path (get-in % [:event/body :fact/path])) counted)))
        auth (value-of path-authorities)
        role-paths (into (sorted-set) (keep #(role-of (get-in % [:event/body :fact/path]))) counted)]
    {:genesis (:event/id genesis)
     :roots (if genesis (roots (entries (get-in genesis [:event/body :fact/value]))) [])
     :threshold (:threshold auth)
     :authorities (entries auth)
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
