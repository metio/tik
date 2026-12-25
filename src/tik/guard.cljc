;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.guard
  "The closed guard vocabulary, v1.

  Guards are deterministic pure functions of (state, now, reached). Effects
  live in edge admission checks, never here: `verify` must re-evaluate every
  guard identically, offline, years later.

  eval-guard returns {:satisfied? bool :reasons [reason-map ...]}.
  Reasons are DATA — the kernel speaks EDN, never English. Rendering to
  text/forms/MCP task specs is the lens's job (tik.explain for the CLI).
  Reason keys: :reason (namespaced keyword), plus :path/:schema/:role/
  :stage/:by/:note/:expected/:actual/:prefix/:since/:duration/:due/
  :errors/:options/:guard as applicable.

  All fact inspection goes through tik.reduce/fact-status — the single
  choke point for why a fact does or does not satisfy guards. Every
  schema a definition carries — a `:process/facts` entry, a `:malli`
  guard — compiles under tik.process/schema-registry, which holds
  malli's DATA schemas and none of the ones that can call a function;
  `:schema/unsupported` is the reason a schema outside it earns, and
  equally a schema whose `:re` matches ran past their fixed step budget.

  Vocabulary v2 — twelve operators: :fact :fact= :artifact :signed-by
  :stage-reached :elapsed-since :attested-within :different-person
  :and :or :not :malli. v2 is additive over v1 (ADR 0006 discipline
  applied to semantics: old definitions evaluate unchanged forever).
  :attested-within closes §18's stale-evidence gap; :different-person
  is separation of duties. Both read the LOG (which lives in state), so
  guards remain pure functions of (state, now, reached) — attestations
  stay out of ticket-state (ADR 0009) yet inside derivation's reach.
  (:fact= was demoted to :malli-expanding sugar in v6 and RESTORED by
  dogfood evidence: the expansion double-reported an absent fact —
  :fact/missing plus a redundant schema error — and ADR 0016 makes
  structured reasons the API, so reason quality is a contract concern,
  not a rendering nicety.) Note ADR 0005: [:not [:stage-reached ...]]
  is lint-restricted to strictly earlier strata — negation over
  `reached` must be stratified; negation over facts is monotone-safe
  and unrestricted."
  (:require [clojure.string :as str]
            [tik.process :as process]
            [tik.reduce :as red]
            [tik.shape :as shape])
  #?(:clj (:import (java.time Duration Instant))))

(defn- ->instant
  "Type-hint pass-through: the single canonical time type is Instant
  (the readers produce it, the printer rejects everything else); a
  non-Instant here is hostile data and fails in the guarded op."
  ^Instant [t]
  t)

(defn fact-map
  "Facts as a simple {path value} map of effective values."
  [state]
  (into {}
        (keep (fn [[path _]]
                (when-some [v (red/fact-value state path)] [path v])))
        (:facts (shape/state state))))

(def ^:private ok {:satisfied? true :reasons []})
(defn- fail [& reasons] {:satisfied? false :reasons (vec reasons)})

(declare eval-guard)

(defn- fact-status*
  "fact-status through the ctx memo when one rides along: guard
  evaluation asks about the same (state, path) many times per sweep
  and per fixpoint, and conflict detection walks the DAG each time —
  the memo makes each pair cost one walk per EVALUATION, not one per
  ask. Purely an evaluation-local cache: same inputs, same answer.
  schema-answer keeps its answers in the same memo."
  [ctx path]
  (if-let [memo (:fact-memo ctx)]
    (or (get @memo path)
        (let [r (red/fact-status (:state ctx) path)]
          (vswap! memo assoc path r)
          r))
    (red/fact-status (:state ctx) path)))

(def ^:private schema-memo
  "Marks the memo keys of schema-answer. An opaque object equals nothing
  a definition can write, so no fact path reads a schema's answer."
  #?(:clj (Object.) :cljs (js-obj)))

(defn- schema-answer
  "How `value` fares under `schema`, as {:holds true, false or
  ::process/unsupported, :errors humanized when false}, through the ctx
  memo when one rides along. `k` names the check within one evaluation,
  where the value at a path and the fact map are fixed; a check can cost
  a whole regex step budget, and every guard and sweep asks again."
  [ctx k schema value]
  (let [check #(let [holds (process/schema-holds? schema value)]
                 (cond-> {:holds holds}
                   (false? holds)
                   (assoc :errors (process/schema-errors schema value))))
        k [schema-memo k]]
    (if-let [memo (:fact-memo ctx)]
      (or (get @memo k)
          (let [r (check)]
            (vswap! memo assoc k r)
            r))
      (check))))

(defn- unusable
  "The failure for a fact whose status `fs` is not :present, naming why:
  a retraction or dispute carries who and their note, a conflict its
  claims. Every guard over a fact reports these the same way, so a lens
  never prescribes an assertion that cannot discharge them. `missing`
  is the reason for an absent fact."
  [{:keys [status] :as fs} path missing]
  (case status
    :absent    (fail missing)
    :retracted (fail {:reason :fact/retracted :path path
                      :by (:by fs) :note (:note fs)})
    :disputed  (fail {:reason :fact/disputed :path path
                      :by (:by fs) :note (:note fs)})
    :conflicted (fail {:reason :fact/conflicted :path path
                       :claims (:claims fs)})))

(defn- eval-fact [[_ path] {:keys [process] :as ctx}]
  (let [{:keys [status] :as fs} (fact-status* ctx path)
        schema (get-in process [:process/facts path])]
    (case status
      (:absent :retracted :disputed :conflicted)
      (unusable fs path {:reason :fact/missing :path path :schema schema})
      :present
      (if-not schema
        ok
        (let [{:keys [holds errors]}
              (schema-answer ctx [:fact path] schema (:value fs))]
          (case holds
            true ok
            ::process/unsupported (fail {:reason :schema/unsupported :path path
                                         :schema schema})
            (fail {:reason :fact/invalid :path path :value (:value fs)
                   :schema schema :errors errors})))))))

(defn- eval-artifact
  "A RAW STRING prefix, not a path prefix: \"review\" accepts
  \"review-notes.txt\" as readily as \"review/notes.txt\". Tightening it
  to a path boundary would change what already-pinned definitions
  derive — old definitions evaluate unchanged forever — so the boundary
  belongs in the prefix, and lint warns when one is missing."
  [[_ prefix] {:keys [state]}]
  (if (some #(str/starts-with? % prefix) (keys (:artifacts state)))
    ok
    (fail {:reason :artifact/missing :prefix prefix})))

(defn- eval-signed-by
  "The fact must be present and asserted by a member of `role`. A fact
  that is not yet usable reports its own reasons, each carrying :role,
  because only a member's assertion can discharge them: a lens that
  offered the step to anyone would send a non-member to set a fact that
  can never count."
  [[_ role path] {:keys [roles] :as ctx}]
  (let [base (eval-fact [:fact path] ctx)]
    (if-not (:satisfied? base)
      (update base :reasons (fn [rs] (mapv #(assoc % :role role) rs)))
      (let [members (set (get-in roles [role :members]))
            by (:by (fact-status* ctx path))]
        (if (contains? members by)
          ok
          (fail {:reason :role/unsatisfied :role role :path path :by by}))))))

(defn- eval-stage-reached [[_ stage-id] {:keys [reached]}]
  (if (contains? reached stage-id)
    ok
    (fail {:reason :stage/not-reached :stage stage-id})))

(defn- eval-elapsed [[_ ref dur-str] {:keys [state now]}]
  (let [start (case ref
                :ticket/create (:created-at state)
                (throw (ex-info "unknown :elapsed-since reference" {:ref ref})))
        due (some-> start ->instant (.plus (Duration/parse dur-str)))]
    (if (and due (not (.isBefore ^Instant now due)))
      ok
      (fail {:reason :time/not-elapsed :since ref :duration dur-str :due due}))))

(defn- eval-malli [[_ schema] {:keys [state] :as ctx}]
  ;; keyed on the printed schema: a list equals the same vector, but only
  ;; the vector compiles
  (let [{:keys [holds errors]}
        (schema-answer ctx [:malli (pr-str schema)] schema (fact-map state))]
    (case holds
      true ok
      ::process/unsupported (fail {:reason :schema/unsupported :schema schema})
      (fail {:reason :schema/unsatisfied :schema schema
             :errors errors}))))

(defn- eval-fact=
  "Present AND equal, with exactly one reason per failure mode: absent
  reports :fact/missing carrying :expected (the lens can say what to
  set it TO); retracted, disputed and conflicted report themselves as
  :fact does; a different value reports :fact/mismatch."
  [[_ path expected] ctx]
  (let [{:keys [status value] :as fs} (fact-status* ctx path)]
    (cond
      (not= :present status)
      (unusable fs path {:reason :fact/missing :path path :expected expected})

      (not= expected value)
      (fail {:reason :fact/mismatch :path path
             :expected expected :actual value})

      :else ok)))

(defn- eval-attested-within
  "[:attested-within claim duration]: a fresh-enough attestation of
  `claim` exists — an :attestation/add event whose body :claim equals
  `claim`, no older than `duration` before `now` ON THE CLAIMED CLOCK
  (ADR 0012: claimed is the default; a witnessed variant arrives with
  witness infrastructure). Closes the stale-evidence gap: a replayed
  \"CI green\" from last month is cryptographically valid and fails
  this guard honestly. An attestation dated after `now` does not count."
  [[_ claim dur-str] {:keys [state now]}]
  (let [now* (->instant now)
        cutoff (.minus now* (Duration/parse dur-str))
        ;; an attestation claiming an instant after `now` does not exist
        ;; yet at this read, as stage/evolve's clamp says of every event;
        ;; counted, a postdated one would stay fresh for its window plus
        ;; however far ahead it was dated
        attests? (fn [e] (and (= :attestation/add (:event/type e))
                              (= claim (get-in e [:event/body :claim]))
                              (not (.isAfter (->instant (:event/at e)) now*))))
        fresh (filter (fn [e] (and (attests? e)
                                   (not (.isBefore (->instant (:event/at e))
                                                   cutoff))))
                      (:log state))]
    (if (seq fresh)
      ok
      (let [any (filter attests? (:log state))]
        (if (seq any)
          (fail {:reason :attestation/stale :claim claim
                 :within dur-str
                 :last-at (:event/at (last (sort-by :event/at any)))})
          (fail {:reason :attestation/missing :claim claim
                 :within dur-str}))))))

(defn- eval-different-person
  "[:different-person path-a path-b]: separation of duties — both facts
  present AND asserted by different actors. The four-eyes principle as
  a derivable condition."
  [[_ path-a path-b] ctx]
  (let [a (fact-status* ctx path-a)
        b (fact-status* ctx path-b)]
    (cond
      (not= :present (:status a))
      (unusable a path-a {:reason :fact/missing :path path-a})

      (not= :present (:status b))
      (unusable b path-b {:reason :fact/missing :path path-b})

      (= (:by a) (:by b))
      (fail {:reason :role/same-person :paths [path-a path-b]
             :by (:by a)})

      :else ok)))

(defn- eval-guard*
  [guard ctx]
  (case (first guard)
    :fact          (eval-fact guard ctx)
    :attested-within (eval-attested-within guard ctx)
    :different-person (eval-different-person guard ctx)
    :fact=         (eval-fact= guard ctx)
    :artifact      (eval-artifact guard ctx)
    :signed-by     (eval-signed-by guard ctx)
    :stage-reached (eval-stage-reached guard ctx)
    :elapsed-since (eval-elapsed guard ctx)
    :malli         (eval-malli guard ctx)
    :and (let [rs (map #(eval-guard* % ctx) (rest guard))]
           {:satisfied? (every? :satisfied? rs)
            :reasons (into [] (mapcat :reasons) rs)})
    :or  (let [rs (map #(eval-guard* % ctx) (rest guard))]
           (if (some :satisfied? rs)
             ok
             (fail {:reason :alternatives
                    :options (mapv :reasons rs)})))
    :not (let [r (eval-guard* (second guard) ctx)]
           (if (:satisfied? r)
             (fail {:reason :must-not-hold :guard (second guard)})
             ok))
    (throw (ex-info "unknown guard operator (closed vocabulary v1)"
                    {:guard guard}))))

(defn eval-guard
  "ctx: {:state :process :now :reached :roles}. Total or fails well:
  any throw escaping evaluation is ex-info carrying the guard — lint
  keeps malformed guards out of real definitions, but a hostile or
  hand-built caller must get a data-carrying rejection, never a bare
  type error from inside an operator."
  [guard ctx]
  (try
    (eval-guard* guard ctx)
    (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
      (throw e))
    (catch #?(:clj Exception :cljs :default) e
      (throw (ex-info "malformed guard" {:reason :guard/malformed
                                         :guard guard} e)))))

(defn positive-signatures
  "Every [:signed-by role path] of `guard` read positively, as a vector of
  [role path]. The walk descends only through combinator positions (each
  argument of :and and :or, the operand of :not) and keeps a leaf under an
  even number of :not. A fact path is an argument, never a guard, so
  [:signed-by r [:not :x]] yields [r [:not :x]]. A value that is not a
  vector, or a :signed-by short of its two arguments, yields nothing.

  This is the re-admission rule's reader: while a stage that is unreached
  reads `path` through such a leaf and the leaf holds, a member of `role`
  may assert a new value of `path`. Eval-signed-by asks only that the
  current signer be a member, so the re-signature leaves every
  [:signed-by role path] of that same role with the outcome it had. A
  guard of another role over the path can flip: when the current signer
  holds two roles, a member of one who re-signs takes the path from the
  other. A negated leaf, a bare
  [:fact path] or a :fact= never re-admits: the first would let a signer
  disable the stage, the others would open the path to any actor."
  [guard]
  (letfn [(walk [g negated?]
            (when (vector? g)
              (case (first g)
                :signed-by (when (and (not negated?) (<= 3 (count g)))
                             [[(nth g 1) (nth g 2)]])
                :not (walk (second g) (not negated?))
                (:and :or) (mapcat #(walk % negated?) (rest g))
                nil)))]
    (vec (walk guard false))))

(defn different-person-paths
  "Every path a [:different-person a b] of `guard` reads, in either
  polarity, found through combinator positions as positive-signatures
  walks them."
  [guard]
  (letfn [(walk [g]
            (when (vector? g)
              (case (first g)
                :different-person (take 2 (rest g))
                :not (walk (second g))
                (:and :or) (mapcat walk (rest g))
                nil)))]
    (set (walk guard))))

(defn reads
  "What the outcome of `guard` depends on besides the instant and the
  actors a role names, in either polarity, as a set of:

    [:path p]        the fact at path p
    [:artifact s]    the artifacts whose path starts with the string s
    [:claim c]       the attestations of claim c
    [:stage id]      whether stage id is reached
    [:all]           anything in the log

  :malli reads the whole fact map, so it answers [:all], and so does an
  operator outside the vocabulary: a guard this walk cannot read is never
  said to read nothing. :elapsed-since reads the creation instant alone,
  which no later event changes. An event that touches none of the answer
  leaves the guard's outcome as it was."
  [guard]
  (letfn [(walk [g]
            (if-not (sequential? g)
              #{[:all]}
              (case (first g)
                (:fact :fact=) #{[:path (second g)]}
                :signed-by #{[:path (nth g 2 nil)]}
                :different-person (into #{} (map #(vector :path %)) (take 2 (rest g)))
                :artifact #{[:artifact (second g)]}
                :attested-within #{[:claim (second g)]}
                :stage-reached #{[:stage (second g)]}
                :elapsed-since #{}
                :not (walk (second g))
                (:and :or) (into #{} (mapcat walk) (rest g))
                #{[:all]})))]
    (walk guard)))
