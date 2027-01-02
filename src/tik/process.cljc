;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.process
  "Process definitions: schema, content hashing, and the guard vocabulary.

  Definitions are pure EDN, reviewed in merge requests, shipped GitOps-
  style. Tickets pin the definition's CONTENT HASH (ADR 0002/0006), so
  `verify` never trusts file naming — process-hash is the identity, the
  version number is a human label.

  The linter that enforces what the kernel cannot (the closed guard
  basis, facts over flags, graph sanity, stratified negation) lives in
  tik.lint, a leaf over this namespace's schema and guard vocabulary."
  (:require [malli.core :as m]
            [malli.error :as me]
            [tik.canonical :as canonical]
            [tik.shape :as shape]))

(def Guard
  [:and vector? [:cat :keyword [:* :any]]])

(def Stage
  [:map
   [:stage/id :keyword]
   [:after {:optional true} [:vector :keyword]]
   [:guards {:optional true} [:vector Guard]]
   [:stage/sticky? {:optional true} :boolean]
   ;; the role a ticket standing in this stage waits on: tik next lists
   ;; the ticket first in the inbox of every member of that role
   [:waits-on {:optional true} :keyword]
   ;; a way out of the process (abandon, retire), which the inbox lists
   ;; after every action that advances the work
   [:stage/escape? {:optional true} :boolean]
   [:hint {:optional true} :string]
   [:effort {:optional true} :string]        ; optional ISO-8601, never inferred
   [:sla {:optional true} [:map-of :keyword :any]]])

#_{:splint/disable [naming/lisp-case]} ; schema names are PascalCase (Guard,
                                        ; Stage); `Process` itself would clash
                                        ; with java.lang.Process
(def ProcessDef
  [:map
   [:process/id :keyword]
   [:process/version pos-int?]
   [:process/guard-vocab {:optional true} pos-int?]
   [:lint {:optional true} [:map-of :keyword :keyword]]
   [:process/roles {:optional true}
    [:map-of :keyword [:map
                       [:members [:vector :string]]
                       [:admits {:optional true} [:enum :humans :anyone :agents]]]]]
   [:process/facts {:optional true} [:map-of [:vector :keyword] :any]]
   [:process/stages [:vector Stage]]])

(def valid? (m/validator ProcessDef))
(def explain-process (m/explainer ProcessDef))

;; ---------------------------------------------- schemas inside a definition

(def eval-capable-schemas
  "The malli schemas that turn definition DATA into CODE. Both compile a
  child through `m/eval`, which on a runtime carrying sci evaluates a
  string or s-expression written in the definition — so `[:fn \"(fn [_]
  …)\"]` would run whatever it says, inside derivation.

  `:re` stays, bounded instead: a definition's pattern is data, but
  `java.util.regex` backtracks, so a pattern such as `^(.*a){12}$` can
  run for hours on a short value. The `:re` matches of one schema check
  therefore share `re-step-budget` character reads and, past it, the
  schema answers
  `::unsupported`, the same as a schema that names `:fn`."
  #{:fn :multi})

(def ^:private re-step-budget
  "Character reads the `:re` matches of one schema check may make
  together, however many patterns the schema names or strings the value
  holds. The count is a pure function of schema, value and the regex
  engine, so every replica on the same engine gets the same answer,
  which a wall-clock deadline would not give. It is large enough that
  anchored, linear patterns reach it only on a value of about a
  megabyte.

  Limits: (a) the count belongs to the engine, so a JDK whose
  `java.util.regex` reads a different number of characters can flip a
  value within a few percent of the bound between a match answer and
  `::unsupported`; (b) backtracking that reads no character escapes the
  count, although Java's loop nodes cut zero-width repetition; (c) the
  bound is per check, so a derivation of a large definition over many
  events costs up to that many budgets, and a caller that must answer
  in time interrupts the deriving thread."
  1000000)

#?(:clj
   (defn- budgeted-chars
     "`s` as a CharSequence whose reads draw on `reads`, a one-element
  counter shared by the sub-sequences the engine takes of it. A read on
  an interrupted thread throws `::cancelled`, so whoever runs a
  derivation can abandon it; the flag stays set, and the next match on
  the thread stops as well."
     ^CharSequence [^CharSequence s ^longs reads]
     (reify CharSequence
       (length [_] (.length s))
       (charAt [_ i]
         (when (.isInterrupted (Thread/currentThread))
           (throw (ex-info "schema check cancelled" {:type ::cancelled})))
         (let [n (inc (aget reads 0))]
           (aset reads 0 n)
           (when (> n (long re-step-budget))
             (throw (ex-info "regex step budget exhausted"
                             {:type ::re-budget-exhausted
                              :budget re-step-budget})))
           (.charAt s i)))
       (subSequence [_ start end]
         (budgeted-chars (.subSequence s start end) reads))
       (toString [_] (str s)))))

#?(:clj
   (def ^:private budgeted-re
     "`:re` whose reads draw on the counter the compile options carry under
  `::re-reads`, or on one of its own per match without it. Built on
  `m/-simple-schema` rather than malli's own `:re`, whose validator and
  explainer catch every exception and would turn the exhausted budget
  into a plain mismatch."
     (m/-simple-schema
      {:type :re
       :min 1
       :max 1
       :from-ast m/-from-value-ast
       :to-ast m/-to-value-ast
       :compile
       (fn [_ [child] options]
         (let [re (re-pattern child)
               shared (::re-reads options)]
           {:pred (fn [x]
                    (boolean
                     (and (instance? CharSequence x)
                          (re-find re (budgeted-chars x (or shared (long-array 1)))))))}))})))

(def schema-registry
  "The registry every schema in a definition compiles under: malli's data
  schemas, minus the ones that can call something, with `:re` bounded.

  A definition travels. It is pinned by hash, shipped in evidence
  bundles, and re-derived by whoever holds one — so its schemas are read
  from material a stranger produced. A schema that can invoke a function
  is not data, it is a program, and evaluating one would make derivation
  neither offline nor reproducible even where nobody meant harm. The
  kernel therefore cannot compile one at all, rather than leaving every
  reader to have linted first. A regex is data, but an unbounded one lets
  the same stranger hold derivation forever, so its reads are counted.

  The `java.util.regex.Pattern` key goes too: no definition can carry a
  Pattern, since EDN has no regex literal, and keeping it would leave
  malli's unbounded `:re` reachable. On cljs, where RegExp reads no
  CharSequence, `:re` keeps malli's form."
  #?(:clj (-> (apply dissoc (m/default-schemas) java.util.regex.Pattern
                     eval-capable-schemas)
              (assoc :re budgeted-re))
     :cljs (apply dissoc (m/default-schemas) eval-capable-schemas)))

(def ^:private schema-opts {:registry schema-registry})

(defn- check-opts
  "The malli options of one schema check: the registry and a fresh read
  counter, which malli hands to every node it compiles. The counter dies
  with the check, so an answer depends on schema and value alone."
  []
  #?(:clj (assoc schema-opts ::re-reads (long-array 1))
     :cljs schema-opts))

(defn- unless-cancelled
  "`answer`, unless `e` says the check was cancelled, which is rethrown:
  an abandoned check has no answer, and any value here would enter the
  derivation as one."
  [e answer]
  (if (= ::cancelled (:type (ex-data e))) (throw e) answer))

(defn schema-compiles?
  "Does `schema` compile as data? False for a schema naming something
  outside the data-only registry — which is what `tik lint` reports and
  what derivation refuses to evaluate."
  [schema]
  (try (m/schema schema schema-opts) true
       (catch #?(:clj Exception :cljs :default) _ false)))

(defn schema-holds?
  "Does `value` satisfy `schema`, compiled as data? `::unsupported` when
  the schema does not compile — a distinct answer from `false`, because
  'this schema may not be evaluated' and 'this value does not match' are
  different things to report. Also `::unsupported` when its `:re` matches
  together run past `re-step-budget`: the whole schema may then not be
  evaluated, however its other nodes would answer. Throws `::cancelled`
  when a match runs on an interrupted thread."
  [schema value]
  (try (m/validate schema value (check-opts))
       (catch #?(:clj Exception :cljs :default) e
         (unless-cancelled e ::unsupported))))

(defn schema-errors
  "Humanized errors for a schema that compiles, else nil. Bounded and
  cancelled as `schema-holds?` is."
  [schema value]
  (try (me/humanize (m/explain schema value (check-opts)))
       (catch #?(:clj Exception :cljs :default) e
         (unless-cancelled e nil))))

(defn process-hash
  "Content address of the definition — the identity tickets pin."
  [process]
  (canonical/content-address process))

(def guard-operators-v1
  #{:fact :fact= :artifact :signed-by :stage-reached :elapsed-since
    :and :or :not :malli})

(def guard-operators
  "Guard vocabulary v2: twelve operators, additive over v1 (old
  definitions evaluate unchanged forever — the runtime is total over
  both; the LINT enforces that a definition uses only what its declared
  :process/guard-vocab admits). :attested-within and :different-person
  arrived in v2; :fact= was briefly v6 sugar and was restored by
  dogfood evidence (see the guard namespace docstring)."
  (into guard-operators-v1 #{:attested-within :different-person}))

(defn signing-roles
  "Roles whose signature a guard tree demands, via :signed-by."
  [guard]
  (if-not (vector? guard)
    []
    (case (first guard)
      :signed-by [(second guard)]
      (:and :or) (into [] (mapcat signing-roles) (rest guard))
      :not (signing-roles (second guard))
      [])))

(def role-kinds-by-strictness
  "The values `:admits` takes on a role, strictest first (ADR 0039 point
  5): `:humans` admits only actors the role register declares human,
  `:anyone` admits every actor, and `:agents` marks a role meant for
  agents, which admits every actor too."
  [:humans :anyone :agents])

(defn- declared-roles
  "A definition's `:process/roles` when it is a map, else nothing: kinds
  are read from every definition in a store, linted or not."
  [p]
  (let [r (when (map? p) (:process/roles p))] (if (map? r) r {})))

(defn- stricter [a b]
  (let [rank (zipmap role-kinds-by-strictness (range))]
    (if (<= (rank a) (rank b)) a b)))

(defn role-kinds
  "role -> its kind in a store holding the definitions `processes`: the
  strictest `:admits` any of them declares for it. A role none of them
  declares `:admits` for is absent, which the role register treats as
  `:humans` for its own edits (ADR 0039 point 5).

  The register keys roles store-wide, so one definition reserving a role
  for humans reserves it everywhere: a weaker declaration elsewhere
  cannot open it."
  [processes]
  (reduce (fn [acc p]
            (reduce-kv (fn [acc role v]
                         (let [admits (when (map? v) (:admits v))]
                           (if (some #{admits} role-kinds-by-strictness)
                             (update acc role #(if % (stricter % admits) admits))
                             acc)))
                       acc
                       (declared-roles p)))
          {}
          (shape/plain-coll :processes processes)))

(defn role-kind-disagreements
  "The roles whose `:admits` differs between the definitions in
  `processes`, as role -> {kind [process-id ...]}: legal, since the
  strictest wins, but worth a lint warning, because the weaker
  declaration reads as if it applied."
  [processes]
  (let [seen (reduce (fn [acc p]
                       (reduce-kv (fn [acc role v]
                                    (let [admits (when (map? v) (:admits v))]
                                      (if (some #{admits} role-kinds-by-strictness)
                                        (update-in acc [role admits] (fnil conj #{})
                                                   (:process/id p))
                                        acc)))
                                  acc
                                  (declared-roles p)))
                     {}
                     (shape/plain-coll :processes processes))]
    ;; ordered by printed form: role names and process ids come from
    ;; definitions nobody linted, and need not be mutually comparable
    (into (sorted-map-by #(compare (pr-str %1) (pr-str %2)))
          (for [[role by-kind] seen :when (< 1 (count by-kind))]
            [role (into (sorted-map) (for [[k ids] by-kind] [k (vec (sort-by pr-str ids))]))]))))

#_{:splint/disable [naming/lisp-case]} ; schema names are PascalCase, as
                                        ; ProcessDef/Stage/Guard above
(def RoleBindings
  "The store's role register: role -> members, the same shape a
  definition declares."
  [:map-of :keyword [:map [:members [:vector :string]]]])

(def valid-role-bindings? (m/validator RoleBindings))

(defn resolve-roles
  "The role memberships a derivation runs against: the store's register
  overriding the pinned definition, role by role.

  A definition's `:process/roles` says which roles the process HAS and
  supplies a starting membership; it cannot be the authority on who is
  in one. Membership lives inside the hashed region, so with the
  definition as the only source a hire or a departure is a definition
  version bump — versions stop meaning the rules changed — and until
  every in-flight ticket is individually migrated a departed member
  still holds signing authority while a new one holds none. Who is in a
  role is organisation state, not a rule of the process, and the kernel
  already takes it as its own argument, so this resolves outside the
  pin.

  A role the register does not mention keeps the definition's members,
  so a store with no register derives exactly as before, and a
  definition's roles stay the default rather than a fiction to be
  restated. Overriding is whole-role: the register's entry replaces the
  definition's members for that role rather than merging with them, so
  a departure is expressible.

  Resolution takes no `now`. Time-aware validity — 'was this actor a
  member on March 1' — is ADR 0010's deferred concretion (PLAN §19) and
  wants signed bindings rather than a mutable file; until it lands, a
  re-derivation at a past instant reads today's membership. That is the
  honest consequence of membership being present-tense trust input, and
  it is the same class of input as the definition file itself (ADR
  0015) — the difference is that it is now an explicit input instead of
  one smuggled inside a content hash."
  [pinned register]
  (merge (or (shape/roles pinned) {}) (or (shape/roles register) {})))

(defn roles-gating
  "role -> {:members [...] :stages [stage-ids]} for one definition —
  who gates what: every role with the stages waiting on its signature.
  Roles declared but gating nothing still appear (they may satisfy
  :role/unsatisfied facts without a :signed-by spelling).

  The 2-arity takes the memberships derivation actually runs against
  (`resolve-roles`), so an admin view reports who can sign TODAY rather
  than who the definition was pinned with."
  ([process] (roles-gating process (:process/roles (shape/process process))))
  ([process roles]
   (shape/roles roles)
   (let [stages (:process/stages (shape/process process))
         gated (reduce (fn [acc {:stage/keys [id] :keys [guards]}]
                         (reduce (fn [m role] (update m role (fnil conj []) id))
                                 acc
                                 (distinct (mapcat signing-roles guards))))
                       {}
                       stages)]
     (into {}
           (for [role (distinct (concat (keys roles) (keys gated)))]
             [role {:members (get-in roles [role :members] [])
                    :stages (get gated role [])}])))))

