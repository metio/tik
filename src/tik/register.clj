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
  seam between the register and the signature scheme: it is the
  fingerprint of the authority's composite key (ADR 0055), which the name
  of a `.csig.` sidecar carries.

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
  - An authority entry with a `:touch-key` counts only on an event that
    security key signed too, with its user-presence flag set. No security
    key signs the composite, so presence is shown by a second signature,
    which the caller reports as an `[event-id touch-key-id]` pair.
  - A removal revokes causally: a signature by a key counts only on edits
    that are ancestors of every counted authority change removing the key.
    Replacing, adding or dropping an entry's touch key removes the entry as
    it was, so what was signed under the old pair on a fork counts no more.
    An edit made on a fork the removal did not see loses that signature,
    however it is dated.
  - Concurrent values of one path resolve to their intersection, so a
    concurrent pair never grants what one authority withheld.

  `fold` answers the authorities, humans and roles at an instant, with the
  edits that counted and why the others did not."
  (:require [clojure.set :as set]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.composite-key :as ck]
            [tik.identity :as identity]
            [tik.process :as process]
            [tik.reduce :as red])
  (:import (java.time Instant)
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

(defn key-id
  "The identity under which a verified signature by the composite public
  key line `key` reaches `fold`, and the fingerprint a reader compares and
  pins for a root: the hex SHA-256 of the raw public key, which
  `base64 -d | shasum -a 256` prints for the line's base64, so a human
  checks it without tik. nil for a line that is no composite public key."
  [key]
  (some-> (ck/parse-public-key-line key) ck/fingerprint))

(defn fingerprint?
  "Whether `x` has the form of a composite key's fingerprint."
  [x]
  (and (string? x) (boolean (re-matches #"[0-9a-f]{64}" x))))

(defn touch-key-id
  "The identity under which a touched signature by the security key line
  `touch-key` reaches `fold`: the hex SHA-256 of its key blob. nil for a
  line that is not one security key's public key without a comment."
  [touch-key]
  (when (and (identity/public-key-line? touch-key)
             (str/starts-with? touch-key "sk-"))
    (let [[_ b64 & more] (str/split touch-key #" ")]
      (when-not more
        (try (canonical/sha256-hex-bytes (.decode (Base64/getDecoder) ^String b64))
             (catch IllegalArgumentException _ nil))))))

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
  "Whether `x` is one authority entry: an actor name, one composite public
  key line, and optionally the public key line of a security key as
  :touch-key. Both lines carry no comment, so a key has one spelling and
  two entries naming it are seen to. Unknown keys are refused, because an
  entry the reader half understands could mean more to its author than to
  the verifier."
  [x]
  (and (map? x)
       (every? #{:actor :key :touch-key} (keys x))
       (identity/principal? (:actor x))
       (boolean (some->> (ck/parse-public-key-line (:key x)) ck/public-key-line (= (:key x))))
       (or (not (contains? x :touch-key)) (some? (touch-key-id (:touch-key x))))))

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
  "The authority entries of an authorities value; none of a value that
  holds no vector of maps, so an edit nobody credits cannot break the fold."
  [v]
  (let [es (when (map? v) (:authorities v))]
    (if (and (vector? es) (every? map? es)) es [])))

(defn humans-value?
  "Whether `v` is a valid `[:register :humans]` value: actor name -> a
  vector of composite key fingerprints."
  [v]
  (and (map? v)
       (every? (fn [[k fprs]] (and (identity/principal? k) (vector? fprs)
                                   (every? fingerprint? fprs)))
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
  (vec (sort (distinct (keep (comp key-id :key) authorities)))))

;; ---------------------------------------------------------------- the DAG

(defn- parents-first
  "`events` ordered so that each follows its parents, and by (at, id)
  among those ready at once. Claimed times do not order an edit before
  the authority change it builds on: two authorities' clocks differ. A
  cycle cannot be hashed into existence, so what has no well-founded
  ancestry is dropped; a parent outside the set is not waited for."
  [events]
  (let [known (into #{} (map :event/id) events)]
    (loop [order [] seen #{} pending (vec (red/order events))]
      (let [ready? (fn [e] (every? #(or (seen %) (not (known %))) (:event/parents e)))
            ready (filterv ready? pending)]
        (if (empty? ready)
          order
          (let [ids (into #{} (map :event/id) ready)]
            (recur (into order ready) (into seen ids)
                   (into [] (remove #(ids (:event/id %))) pending))))))))

(defn- ancestor-index
  "event id -> the set of its strict ancestors' ids, within `ordered`, the
  events `parents-first`. A parent outside the set contributes nothing."
  [ordered]
  (reduce (fn [acc e]
            (let [ps (filter acc (:event/parents e))]
              (assoc acc (:event/id e) (into (set ps) (mapcat acc) ps))))
          {}
          ordered))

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

(defn not-yet
  "The `events` that `fold` at `at` leaves out because they, or one they
  build on, claim a later instant: [{:event id :actor a :path p :from
  instant}], :from being the first instant a fold reads them and :path nil
  for what is no fact."
  [events ^Instant at]
  (let [order (parents-first (red/dedupe-events events))
        ancestry (ancestor-index order)
        at-of (into {} (map (juxt :event/id :event/at)) order)
        later (fn [^Instant a ^Instant b] (if (.isAfter b a) b a))]
    (vec (for [e order
               :let [from (reduce later (:event/at e) (map at-of (ancestry (:event/id e))))]
               :when (.isAfter ^Instant from at)]
           {:event (:event/id e) :actor (:event/actor e)
            :path (get-in e [:event/body :fact/path]) :from from}))))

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
  "Whether `entry`'s key signed edit `e` and, where the entry names a
  touch key, that security key signed it with a touch."
  [{:keys [verified touched]} e {:keys [key touch-key]}]
  (and (contains? verified [(:event/id e) (key-id key)])
       (or (nil? touch-key)
           (contains? touched [(:event/id e) (touch-key-id touch-key)]))))

(defn- credential
  "What an authority entry signs with, the unit a removal revokes."
  [entry]
  (select-keys entry [:key :touch-key]))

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
                          (not (contains? revoked [(:event/id e) (credential %)]))))
        (entries auth)))

(defn- counts?
  "Whether `signed`, the counting signers of edit `e`, make it count: one
  of them under the event's actor, and as many as the path needs."
  [e path auth signed]
  (and (some #(= (:event/actor e) (:actor %)) signed)
       (<= (needed path auth) (count signed))))

(defn- credit-pass
  "One topological pass: which edits count, given the signatures already
  `revoked` as [event-id credential] pairs. Returns {:credited {id #{entry}}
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
  "credential -> the counted authority changes that removed it."
  [{:keys [order]} {:keys [credited auth]}]
  (reduce (fn [acc e]
            (let [id (:event/id e)]
              (if (and (contains? credited id)
                       (= path-authorities (get-in e [:event/body :fact/path])))
                (let [before (set (map credential (entries (get auth id))))
                      after (set (map credential (entries (get-in e [:event/body :fact/value]))))]
                  (reduce #(update %1 %2 (fnil conj []) id) acc (set/difference before after)))
                acc)))
          {} order))

(defn- revoked-by
  "The [event-id credential] signatures on counted edits whose credential
  a counted change removed without having seen the edit."
  [{:keys [ancestry genesis]} {:keys [credited] :as pass}]
  (let [removed (removals {:order (vals (:by-id pass))} pass)]
    (set (for [[id signed] credited
               :when (not= id (:event/id genesis))
               entry signed
               :let [k (credential entry)]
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
                      (inc (count (set (map credential (mapcat (comp entries :fact/value :event/body)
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
      (some #(contains? revoked [id (credential %)]) claimed) :register/revoked
      (some #(signed-as? sigs e %) claimed) :register/below-threshold
      (some verified? claimed) :register/untouched
      :else :register/bad-signature)))

(defn fold
  "The register a derivation at `at` runs against.

  `opts`:
    :ticket    the register ticket's id
    :events    its events
    :verified  set of [event-id key-id]: composite signatures that verify
               over the event's bytes against the key `key-id` names,
               under the tik-event context
    :touched   set of [event-id touch-key-id]: SSHSIG signatures over the
               same bytes by the security key `touch-key-id` names, in the
               tik-event namespace, with its user-presence flag set
    :at        the instant (nil: every event)

  Returns {:genesis id-or-nil :roots [fpr] :threshold n
  :authorities [entry] :humans {actor [fpr]} :roles {role {:members
  [actor]}} :credited #{id} :uncredited [{:event id :actor a :path p
  :reason kw}] :problems [{:reason kw ...}]}."
  [{:keys [ticket events verified touched at]}]
  (let [events (at-or-before (red/dedupe-events events) at)
        order (parents-first events)
        ancestry (ancestor-index order)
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
