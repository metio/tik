;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.waiting
  "What waits on one actor alone: the process definitions the actor has
  not published, and the tickets whose next stage misses nothing the
  actor cannot supply, each with the exact facts the actor would sign.

  `tik review` prints this list from the store it runs in, and a server
  answers it for a client in direct mode, both through the functions
  here. Nothing in this namespace signs or writes: what signs is
  tik.review, which a server does not link.

  A row of the list has a pin (`pin`) that names the item exactly as it
  was shown: a definition by its content hash, a ticket by its heads and
  a digest of its plan, so whoever holds the pin can tell later whether
  the same facts would still be signed."
  (:require [clojure.string :as str]
            [tik.args :refer [parse-key typed-value]]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.dag :as dag]
            [tik.derivation-cache :as dc]
            [tik.explain :as explain]
            [tik.inspect :as inspect]
            [tik.reduce :as red]
            [tik.role-source :as membership]
            [tik.stage :as stage]
            [tik.step :as step])
  (:import (java.util.concurrent ExecutionException)))

(def settable
  "Reasons a fact the reviewer passes discharges. A disputed or conflicted
  path needs a judgment about the other claim, so it never qualifies."
  #{:fact/missing :fact/mismatch :fact/invalid :role/unsatisfied :role/unauthenticated})

(def ^:private role-bound
  "Reasons only a member of the reason's role discharges, by asserting the
  fact anew: no member asserted it, or not with a key the role register
  pins for them."
  #{:role/unsatisfied :role/unauthenticated})

;; ------------------------------------------------------------------ plan

(declare reasons-steps)

(defn- step-for
  "The facts that discharge reason `r` for `who`, as a vector of
  [path value], or nil when the reviewer cannot discharge it. A passed
  value discharges a reason only when it is the value the guard expects.
  Alternatives, the reason an unmet `:or` gives, are discharged by their
  first option the reviewer completes alone; the dry run in `plan`
  confirms the choice."
  [r state roles who given]
  (let [{:keys [reason role path options]} r
        member? (contains? (set (get-in roles [role :members])) who)]
    (cond
      (= :alternatives reason)
      (some #(reasons-steps % state roles who given) options)

      (and path (contains? given path) (contains? settable reason)
           (or (not (contains? r :expected)) (= (:expected r) (get given path)))
           (or (not (role-bound reason)) member?))
      [[path (get given path)]]

      (and (role-bound reason) member?)
      (let [{:keys [status value]} (red/fact-status state path)]
        (when (= :present status) [[path value]])))))

(defn- reasons-steps
  "Every fact the reasons `rs` need from `who`, in first-mention order, or
  nil when some reason is not the reviewer's to discharge."
  [rs state roles who given]
  (let [steps (map #(step-for % state roles who given) rs)]
    (when (every? some? steps)
      (vec (distinct (apply concat steps))))))

(defn- block-steps
  "Every fact one frontier block needs from `who`, in first-mention order,
  or nil when some reason is not the reviewer's to discharge."
  [{:keys [missing]} state roles who given]
  (when (seq missing)
    (reasons-steps missing state roles who given)))

(defn plan
  "What `who` would sign on one ticket: {:stage :steps [[path value] …]}
  for the first frontier stage the reviewer alone completes, or nil.
  `given` maps paths to the values the reviewer passes. A plan is offered
  only when replaying its steps as `who` derives the stage and loses no
  stage already reached."
  [process events t roles who given]
  (let [state (red/ticket-state events)
        before (stage/effective-reached process events t roles)]
    (first
     (for [block (explain/explain process events t roles before)
           :let [steps (block-steps block state roles who given)]
           :when steps
           :let [replayed (:events (reduce step/apply-step
                                           {:events (vec (red/ordered events))
                                            :now t :actor who}
                                           (for [[path value] steps]
                                             [:set path value])))
                 after (stage/effective-reached process replayed t
                                                (membership/assume-authenticated roles replayed events))
                 {:keys [lost]} (core/stage-delta before after)]
           :when (and (contains? after (:stage block)) (empty? lost))]
       {:stage (:stage block) :steps steps}))))

;; ------------------------------------------------------------ candidates

(declare all-dischargeable?)

(defn- dischargeable?
  "Whether `who` may discharge reason `r`, passing values for the fact
  paths `paths`: `step-for` branch for branch over a derived
  record's present `facts`, without the passed values, so it is true
  wherever that one answers for some values of those paths."
  [r facts roles who paths]
  (let [{:keys [reason role path options]} r
        member? (contains? (set (get-in roles [role :members])) who)]
    (boolean
     (case reason
       :alternatives (some #(all-dischargeable? % facts roles who paths) options)
       (:role/unsatisfied :role/unauthenticated) (and member? (or (contains? paths path) (contains? facts path)))
       (and path (contains? settable reason) (contains? paths path))))))

(defn- all-dischargeable?
  "Whether `who` may discharge every reason of `rs` (`dischargeable?`)."
  [rs facts roles who paths]
  (every? #(dischargeable? % facts roles who paths) rs))

(defn may-plan?
  "Whether `plan` may offer `who` the ticket of a derived record
  {:blocks :facts :roles} once the values of the fact paths `paths` are
  passed. It answers without those values and without the dry run, so it
  is true for every ticket `plan` offers and for some it does not."
  [{:keys [blocks facts roles]} who paths]
  (boolean (some (fn [{:keys [missing]}]
                   (and (seq missing) (all-dischargeable? missing facts roles who paths)))
                 blocks)))

(defn heads-pin
  "A ticket's heads as the text a pin names: the event ids, sorted, joined
  by `+`."
  [heads]
  (str/join "+" (sort (map str heads))))

(defn plan-digest
  "The digest of what the ticket row `row` (`entry`) says will be signed:
  the hex SHA-256 of its canonical form, its :pin left out. Title,
  process, stage, paths, values, heads and pinned definition all count."
  [row]
  (canonical/sha256-hex (canonical/emit (dissoc row :pin))))

(defn pin
  "The pin naming `item` exactly as it is shown: `NAME@HASH` for a
  definition {:process :hash}, `ID@HEADS+plan-DIGEST` for a ticket row."
  [{:keys [process hash id heads] :as item}]
  (if id
    (str id "@" (heads-pin heads) "+plan-" (plan-digest item))
    (str process "@" hash)))

(defn- pin-parts
  "The filter `f` read as a pin: {:left :right :plan}, :plan being the
  digest behind `+plan-` or nil, or nil when `f` is no pin."
  [f]
  (when (str/includes? f "@")
    (let [[left right] (str/split f #"@" 2)
          [_ heads plan] (re-matches #"(.*)\+plan-([0-9a-f]{64})" right)]
      {:left left :right (or heads right) :plan plan})))

(defn- pinned?
  "Does the item {:process :hash} or {:id :heads :plan} match the pin
  `parts` (`pin-parts`)? A definition matches its name and the hash it
  has now, a ticket its full id and the heads it has now, so a pin never
  names what changed or arrived after it was written. A pin with a plan
  digest matches a ticket only while its plan has that digest; an item
  without :plan has not been planned yet and matches by its heads."
  [{:keys [left right plan]} {:keys [process hash id heads] :as item}]
  (if id
    (and (= left id) (= right (heads-pin heads))
         (or (nil? plan) (nil? (:plan item)) (= plan (:plan item))))
    (and (= left process) (= right (str hash)))))

(defn planless-pin
  "The first of `filters` that pins a ticket without naming its plan, or
  nil."
  [filters]
  (some (fn [f] (let [{:keys [left plan]} (pin-parts f)]
                  (when (and left (nil? plan) (parse-uuid left)) f)))
        filters))

(defn unmatched-pins
  "The filters that name a ticket with its plan and match none of the
  listed rows `tickets`: the ticket moved, or its plan is another one, or
  it waits for nothing any more."
  [filters tickets]
  (let [pins (set (map :pin tickets))]
    (filterv #(and (:plan (pin-parts %)) (not (pins %))) filters)))

(defn wanted-fn
  "Positional filters as a predicate over an item, {:process :hash} for a
  definition or {:process :id :heads} for a ticket, with :plan once its
  plan is known. A process name selects its definition and its tickets, a
  prefix of a ticket id that ticket, and a pin `NAME@HASH`, `ID@HEADS` or
  `ID@HEADS+plan-DIGEST` exactly that definition or ticket while it is
  unchanged. No filters means everything."
  [filters]
  (if (empty? filters)
    (constantly true)
    (let [pins (keep pin-parts filters)
          plain (remove #(str/includes? % "@") filters)]
      (fn [{:keys [process id] :as item}]
        (boolean (or (some #(pinned? % item) pins)
                     (some #(or (= % process) (and id (str/starts-with? id %)))
                           plain)))))))

(defn candidates
  "The tickets of a whole store that may wait on `who` alone, as
  [{:id :heads}] by id, from its derived `rows` (tik.derivation-cache):
  every ticket `entry` lists there when `who` passes
  values for the fact paths `paths` and the filters `filters`, and some it
  does not (`may-plan?`). A pin counts by the item it names, not by its heads, so
  whoever holds the tickets judges it."
  [rows who paths filters]
  (let [wanted? (wanted-fn (map #(first (str/split % #"@" 2)) filters))
        blocked-by (inspect/warm-blocked-by rows)
        text #(when (or (ident? %) (string? %)) (name %))]
    (vec (sort-by (comp str :id)
                  (for [{:keys [id heads settled? missing-parents process-id] :as row} rows
                        :when (not (or (dc/unexplained row) settled? (seq missing-parents)))
                        :when (and (wanted? {:process (text process-id) :id (str id) :heads (set heads)})
                                   (may-plan? row who paths)
                                   (empty? (blocked-by row)))]
                    {:id id :heads (vec heads)})))))

;; ------------------------------------------------------------------ list

(defn process-name
  "The name of the process definition `proc`."
  [proc] (some-> (:process/id proc) name))

(defn- ticket-row
  "The ticket row `row` in the key order it prints in, with its pin."
  [{:keys [stage steps id title process heads definition]}]
  (let [row (array-map :stage stage :steps steps :id id :title title
                       :process process :heads heads :definition definition)]
    (assoc row :pin (pin row))))

(defn- definition-row
  "The definition {:process :hash} with its pin."
  [{:keys [process hash]}]
  (array-map :process process :hash hash :pin (str process "@" hash)))

(defn- unlinted-row
  "The definition {:process :hash :msg} that has lint errors."
  [{:keys [process hash msg]}]
  (array-map :process process :hash hash :msg msg))

(defn entry
  "What waits on `who` on the ticket `id`, derived from its `ctx`
  (tik.cli-core/ticket-ctx) at `t`: {:stage :steps :id :title :process
  :heads :definition :pin}, or nil when nothing does, when its log lacks
  ancestors, or when `wanted?` (`wanted-fn`) leaves it out. `given-raw`
  holds the [key text] pairs the actor passes, typed by the ticket's own
  process. A value is shown as it reads back from the canonical bytes
  that would be signed."
  [{:keys [events process roles state missing-parents]} t id who given-raw wanted?]
  (let [heads (set (dag/heads events))
        item {:process (process-name process) :id (str id) :heads heads}]
    (when (and (empty? missing-parents) (wanted? item))
      (let [given (into {} (for [[k v] given-raw
                                 :let [path (parse-key k)]
                                 :when (contains? (:process/facts process) path)]
                             [path (typed-value process path v)]))]
        (when-let [{:keys [stage steps]} (plan process events t roles who given)]
          (let [row (ticket-row {:stage stage
                                 :steps (canonical/parse (canonical/emit steps))
                                 :id id
                                 :title (:title state)
                                 :process (:process item)
                                 :heads heads
                                 :definition (:process-hash state)})]
            (when (wanted? (assoc item :plan (plan-digest row)))
              row)))))))

(defn definitions
  "The definitions `who` has not published among those `wanted?` selects:
  {:definitions [{:process :hash :pin}] :unlinted [{:process :hash
  :msg}]}. One with lint errors cannot be published and is named under
  :unlinted instead. `standing` is what tik.derivation-cache/definition-standing
  answers."
  [who wanted? standing]
  (let [selected (for [[nm {:keys [hash] :as st}] (sort-by key standing)
                       :when (wanted? {:process nm :hash hash})]
                   (assoc st :process nm))]
    {:definitions (vec (for [{:keys [lint-error publishers] :as d} selected
                             :when (not (or lint-error (contains? publishers who)))]
                         (definition-row d)))
     :unlinted (vec (for [{:keys [process hash lint-error]} selected
                          :when lint-error]
                      (unlinted-row {:process process :hash hash :msg lint-error})))}))

(defn listing
  "Everything that waits on `who` alone in the whole store `s` at `t`:
  what `definitions` answers and :tickets, an `entry` per ticket, by id.
  The derived `rows` of the store name the `candidates`; only those are
  read. `given`, `filters` and `standing` are as in `entry`, `wanted-fn`
  and `definitions`."
  [rows s t who given filters standing]
  (let [wanted? (wanted-fn filters)
        named (candidates rows who (set (map (comp parse-key first) given)) filters)]
    (assoc (definitions who wanted? standing)
           :tickets (try (into [] (keep identity)
                               (pmap (fn [{:keys [id]}]
                                       (entry (core/ticket-ctx s id) t id who given wanted?))
                                     named))
                         ;; what one ticket's plan throws is the answer,
                         ;; not the task that ran it
                         (catch ExecutionException e (throw (or (ex-cause e) e)))))))

(defn selected
  "The `listing` with only the definitions and tickets the `filters`
  select, for a reader that did not draw it."
  [listing filters]
  (let [wanted? (wanted-fn filters)]
    (-> listing
        (update :definitions (partial filterv wanted?))
        (update :tickets (partial filterv #(wanted? {:process (:process %) :id (str (:id %))
                                                     :heads (:heads %) :plan (plan-digest %)}))))))

(def format-version
  "The version of the `wire-form` of a listing."
  1)

(defn wire-form
  "The answer of a server to `who`: the `listing` without its pins, which
  the reader computes from what it was sent."
  [who {:keys [definitions unlinted tickets]}]
  {:format format-version
   :actor who
   :definitions (mapv #(dissoc % :pin) definitions)
   :unlinted unlinted
   :tickets (mapv #(dissoc % :pin) tickets)})

(defn- text?
  "Is `x` a string or nil?"
  [x] (or (nil? x) (string? x)))

(defn- ticket-row?
  "Has `x` the shape of a ticket row in a `wire-form`?"
  [x]
  (and (map? x)
       (= #{:stage :steps :id :title :process :heads :definition} (set (keys x)))
       (uuid? (:id x))
       (keyword? (:stage x))
       (text? (:process x))
       (set? (:heads x)) (every? string? (:heads x))
       (vector? (:steps x))
       (every? #(and (vector? %) (= 2 (count %))
                     (vector? (first %)) (every? keyword? (first %)))
               (:steps x))))

(defn rows-of
  "The listing a `wire-form` holds, {:definitions :unlinted :tickets}, its
  rows as `listing` answers them and their pins computed here from the
  content that is shown; nil when `x` is no such form."
  [{:keys [definitions unlinted tickets]}]
  (when (and (vector? definitions) (vector? unlinted) (vector? tickets)
             (every? #(and (map? %) (string? (:process %)) (string? (:hash %)))
                     (concat definitions unlinted))
             (every? (comp text? :msg) unlinted)
             (every? ticket-row? tickets))
    {:definitions (mapv definition-row definitions)
     :unlinted (mapv unlinted-row unlinted)
     :tickets (mapv ticket-row tickets)}))
