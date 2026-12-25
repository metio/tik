;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.next
  "The inbox lens: \"the smallest set of facts that unlocks the most
  work\", H3's simplest honest version — frontier actions sorted by
  unlock count, grouped across tickets, filtered by who-can-act. An
  inbox, deliberately not a scheduler (PLAN §12).

  Derivation only: every item is a rendering of explain's structured
  reasons, so the soundness law is mechanical — an action appears here
  iff some block of a ticket's explain lists a missing reason it would
  satisfy or a :revisable entry it re-signs. A re-signature carries
  :revises and ranks after every other step of its tier: it corrects a
  fact a stage already counts, which is work only once the value is
  wrong. Reasons
  that no actor can act on (time not elapsed, upstream stage not
  reached, must-not-hold) are WAITING, not actionable, and are counted
  rather than listed."
  (:require [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.explain :as explain]
            [tik.guard :as guard]
            [tik.shape :as shape]
            [tik.stage :as stage]))

(defn- reason->action
  "The concrete act that would satisfy a structured reason, or nil when
  no actor can act on it directly."
  [r]
  (case (:reason r)
    (:fact/missing :fact/mismatch :fact/invalid :fact/retracted
                   :fact/disputed :fact/conflicted :role/unsatisfied)
    [:set (:path r)]
    ;; four-eyes: anyone but `:by` re-asserts one of the two paths, so the
    ;; two facts end up with different assertors and the guard is satisfied.
    :role/same-person [:set (first (:paths r))]
    :artifact/missing [:attach (:prefix r)]
    (:attestation/missing :attestation/stale) [:attest (:claim r)]
    nil))

(defn- signed-by-restrictions
  "path -> sorted vector of the roles of every [:signed-by role path]
  in a stage's guard tree. Consulted so the inbox answers who can UNLOCK, not merely who
  could assert: a fact that is missing reads as anyone's work, but if a
  sibling guard demands a role's signature over the same path, only
  that role's assertion advances the stage. Several roles restricting
  one path, as an :or of :signed-by guards does, each get the action:
  a member of any of them may take it, the rule explain applies."
  [process stage-id]
  (let [stage (first (filter #(= stage-id (:stage/id %))
                             (:process/stages process)))
        walk (fn walk [g]
               (when (vector? g)
                 (case (first g)
                   ;; a well-formed restriction is [:signed-by role path];
                   ;; a malformed guard (missing role/path) restricts
                   ;; nothing rather than throwing — derivation is total
                   ;; over any process, linted or not.
                   :signed-by (when (>= (count g) 3)
                                [[(second g) (nth g 2)]])
                   (:and :or) (mapcat walk (rest g))
                   :not (walk (second g))
                   nil)))]
    (update-vals (reduce (fn [m [role path]] (update m path (fnil conj #{}) role))
                         {} (mapcat walk (:guards stage [])))
                 #(vec (sort-by str %)))))

(defn- reason->roles
  "The roles an action is restricted to, one action each, or [nil] for
  anyone's work."
  [r restrictions]
  (or (when (= :role/unsatisfied (:reason r)) [(:role r)])
      (restrictions (:path r))
      [nil]))

(defn- role->who
  "Who may perform an action restricted to `role`: a set of actor names,
  or :anyone for a nil role."
  [role roles]
  (if role
    (set (get-in roles [role :members]))
    :anyone))

(defn- actionable
  "Flatten one reason into actionable sub-reasons: :alternatives means
  any one branch helps, so every branch's actions are offered."
  [r]
  (if (= :alternatives (:reason r))
    (mapcat actionable (apply concat (:options r)))
    (if (reason->action r) [r] [])))

(defn- overwrites
  "path -> value for every fact a stage needs CHANGED: a :fact/mismatch
  reason names a fact that already holds a different value. Every action
  toward such a stage belongs to a branch that replaces a settled
  decision (a request already accepted, offered :declined), so the inbox
  labels it and ranks it after the steps that only add evidence."
  [missing]
  (into {} (comp (mapcat actionable)
                 (filter #(= :fact/mismatch (:reason %)))
                 (map (juxt :path :actual)))
        missing))

(defn- stage-def [process stage-id]
  (first (filter #(= stage-id (:stage/id %)) (:process/stages process))))

(defn waits-on
  "Whom a ticket standing at `reached` waits on: one entry
  {:stage :role :members #{actors}} per current stage that names a
  :waits-on role, the members resolved through `roles`. A role the
  ticket's roles do not name waits on nobody, and still appears."
  [process reached roles]
  (shape/process process)
  (shape/plain-set :reached reached)
  (let [roles (shape/roles (or roles {}))]
    (vec (for [id (sort-by str (stage/current-stages process reached))
               :let [role (:waits-on (stage-def process id))]
               :when (keyword? role)]
           {:stage id :role role
            :members (set (get-in roles [role :members]))}))))

(defn settled-reached?
  "settled? over an already-derived reached set — the stage fixpoint is
  the expensive part, so a caller that holds one never re-derives it."
  [process reached]
  (stage/settled? process reached))

(defn settled?
  "Has this ticket reached a sticky terminal stage (a milestone with no
  downstream — :closed, :landed)? A settled ticket's remaining frontier
  is escape hatches, not work: derivation still reports it (explain
  stays complete), the inbox declines to nag about it."
  [process events now roles]
  (settled-reached? process (stage/effective-reached process events now roles)))

(defn contributions
  "One ticket's actionable work: [{:ticket :stage :action :who :hint}].
  An action toward a stage marked :stage/escape? carries :escape?.
  Also returns the roles the ticket waits on under :waits-on (see
  `waits-on`), waiting reasons under :waiting and the ticket's
  :settled? flag (dropped from the default inbox). The 7-arity takes the
  `reached` set and the explain `blocks` a caller already derived for the
  same inputs, so neither is derived twice."
  ([ticket-id process events now roles]
   (let [reached (stage/effective-reached process events now roles)]
     (contributions ticket-id process events now roles reached
                    (explain/explain process events now roles reached))))
  ([ticket-id process events now roles reached blocks]
   (let [actions (for [{:keys [stage missing hint]} blocks
                       :let [restrictions (signed-by-restrictions process stage)
                             overwrites (overwrites missing)]
                       r (distinct (mapcat actionable missing))
                       role (reason->roles r restrictions)]
                   (cond-> {:ticket ticket-id
                            :stage stage
                            :action (reason->action r)
                            :who (role->who role roles)}
                     (:stage/escape? (stage-def process stage))
                     (assoc :escape? true)
                     role (assoc :role role)
                     (seq overwrites) (assoc :overwrites overwrites)
                    ;; four-eyes is anyone's EXCEPT the person who asserted
                    ;; both facts — carry that exclusion for the inbox filter
                     (= :role/same-person (:reason r))
                     (assoc :not-actor (:by r))
                     hint (assoc :hint hint)))
         revisions (for [{:keys [stage revisable hint]} blocks
                         {:keys [path role by] :as e} revisable]
                     (cond-> {:ticket ticket-id
                              :stage stage
                              :action [:set path]
                              :who (if (contains? e :by)
                                     #{by}
                                     (role->who role roles))
                              :role role
                              :revises true}
                       (:stage/escape? (stage-def process stage))
                       (assoc :escape? true)
                       hint (assoc :hint hint)))]
     {:ticket ticket-id
      :current (stage/current-stages process reached)
      :actions (vec (distinct (concat actions revisions)))
     ;; attention debt: how long this ticket has sat untouched. Events
     ;; are points; the inbox uses the last one as "someone last looked
     ;; here" and lets silence accumulate weight.
      :stale-ms (let [last-at (reduce (fn [acc e]
                                        (max acc (inst-ms (:event/at e))))
                                      0 events)]
                  (max 0 (- (inst-ms (shape/instant :now now)) last-at)))
      :settled? (settled-reached? process reached)
      :waits-on (waits-on process reached roles)
      :waiting (vec (for [{:keys [stage missing]} blocks
                          r missing
                          :when (empty? (actionable r))]
                      {:ticket ticket-id :stage stage :reason (:reason r)}))})))

(defn- settling-way
  "The stage ids a ticket passes on its way to settling: the settling
  stages (sticky, not :stage/escape?, nothing downstream) with the most
  ancestors, and those ancestors. Every settling stage of that depth
  counts, so the order of :process/stages never decides. A process
  without a settling stage has every stage on the way. Escape stages
  are never on it."
  [process]
  (let [stages (:process/stages process)
        escape (into #{} (comp (filter :stage/escape?) (map :stage/id)) stages)
        upstream (into #{} (mapcat :after) stages)
        candidates (for [s stages
                         :let [id (:stage/id s)]
                         :when (and (:stage/sticky? s)
                                    (not (escape id))
                                    (not (upstream id)))]
                     [id (stage/ancestor-closure process id)])
        deepest (when (seq candidates)
                  (apply max (map (comp count second) candidates)))
        way (if (seq candidates)
              (into #{} (mapcat (fn [[id ancestors]]
                                  (when (= deepest (count ancestors))
                                    (cons id ancestors))))
                    candidates)
              (into #{} (map :stage/id) stages))]
    (reduce disj way escape)))

(defn- step
  "One step of an acts-next answer: the roles that may take it toward
  `stage`, those of them the ticket's `roles` give no member, and
  whether an action open to every actor leads there."
  [stage step-roles anyone? roles]
  (let [named (vec (sort-by str (distinct step-roles)))]
    {:stage stage
     :roles named
     :vacant (filterv #(empty? (get-in roles [% :members])) named)
     :anyone? (boolean anyone?)}))

(defn- waits-for
  "Why nobody can act on a ticket whose explain `blocks` hold no step
  on the `way`: a sorted vector of :time, :stage and :other for the
  reasons no actor satisfies there, [:off-path] when no block lies on
  the way, [:no-frontier] when there is no block at all."
  [blocks way]
  (let [on-way (filter #(way (:stage %)) blocks)
        leaves (fn leaves [r]
                 (if (= :alternatives (:reason r))
                   (mapcat leaves (apply concat (:options r)))
                   [r]))
        kinds (into #{} (comp (mapcat :missing)
                              (mapcat leaves)
                              (remove reason->action)
                              (map #(case (:reason %)
                                      :time/not-elapsed :time
                                      :stage/not-reached :stage
                                      :other)))
                    on-way)]
    (cond
      (empty? blocks) [:no-frontier]
      (empty? on-way) [:off-path]
      (empty? kinds) [:other]
      :else (vec (sort-by str kinds)))))

(defn acts-next
  "Who can move a ticket standing at `reached`, as plain data:

  - {:kind :settled} once the ticket is settled.
  - {:kind :declared :steps [step]} when a current stage names a
    :waits-on role: one step per entry of `waits-on`, whose :stage is
    the stage that waits.
  - {:kind :derived :steps [step]} when no current stage declares a
    role and a frontier stage on the way to settling has an action:
    one step per such stage, read off `contributions`, re-signatures
    and escape hatches left out.
  - {:kind :nobody :waits-for [...]} when no such stage has an action
    (see `waits-for`).

  A step is {:stage :roles [kw] :vacant [kw] :anyone? bool}; steps are
  sorted by stage. A derived answer says who may sign the next step,
  which is membership, so the four-eyes exclusion stays with
  `admissible?`.

  Explain runs only for a ticket that is neither settled nor declared;
  the longer arity takes the explain `blocks` a caller already holds
  for the same inputs."
  ([process events now roles reached state]
   (acts-next process events now roles reached state nil))
  ([process events now roles reached state blocks]
   (shape/process process)
   (shape/plain-set :reached reached)
   (let [roles (shape/roles (or roles {}))
         declared (waits-on process reached roles)]
     (cond
       (stage/settled? process reached) {:kind :settled}

       (seq declared)
       {:kind :declared
        :steps (vec (sort-by (comp str :stage)
                             (for [[stage entries] (group-by :stage declared)]
                               (step stage (map :role entries) false roles))))}

       :else
       (let [blocks (or blocks (explain/explain process events now roles reached state))
             way (settling-way process)
             actions (->> (contributions nil process events now roles reached
                                         (filterv #(way (:stage %)) blocks))
                          :actions
                          (remove #(or (:revises %) (:escape? %))))
             steps (vec (sort-by (comp str :stage)
                                 (for [[stage as] (group-by :stage actions)]
                                   (step stage (keep :role as)
                                         (some #(= :anyone (:who %)) as) roles))))]
         (if (seq steps)
           {:kind :derived :steps steps}
           {:kind :nobody :waits-for (waits-for blocks way)}))))))

(defn- counted-reads
  "What the guards of the stages `ids` read, and of every stage those
  build on through :after or [:stage-reached …] (tik.guard/reads)."
  [process ids]
  (loop [todo (vec ids) seen #{} reads #{}]
    (if (empty? todo)
      reads
      (let [id (peek todo) todo (pop todo)]
        (if (seen id)
          (recur todo seen reads)
          (let [{:keys [after guards]} (stage-def process id)
                rs (into #{} (mapcat guard/reads) guards)]
            (recur (-> todo (into after) (into (keep (fn [[k x]] (when (= :stage k) x))) rs))
                   (conj seen id)
                   (into reads rs))))))))

(defn- touches?
  "Whether event `e` touches one of `reads`. A migration replaces the
  guards themselves, so it always does."
  [reads {:event/keys [type body]}]
  (or (contains? reads [:all])
      (case type
        (:fact/assert :fact/retract :fact/dispute) (contains? reads [:path (:fact/path body)])
        :artifact/attach (let [path (:artifact/path body)]
                           (boolean (and (string? path)
                                         (some (fn [[k prefix]]
                                                 (and (= :artifact k) (string? prefix)
                                                      (str/starts-with? path prefix)))
                                               reads))))
        :attestation/add (contains? reads [:claim (:claim body)])
        :process/migrate true
        false)))

(defn- entered-by
  "The id of the event with which stage `id` last became current: the
  first of the unbroken run of `timeline` entries, up to the last, in
  which it is current by `current-of`. Nil when it is not current after
  the last event, so that time or the role register made it so."
  [timeline current-of id]
  (:event-id (last (take-while #(contains? (current-of (:reached %)) id)
                               (rseq timeline)))))

(defn owed
  "What a ticket's waiting roles have to react to: per role of the
  `waits-on` entries (see `waits-on`)

    {:stages [stage]             ; the current stages that wait on it
     :since {stage event-id}     ; the event each last became current with
     :steps [[stage action]]     ; the `actions` restricted to the role
     :inputs {actor digest}}     ; the events those stages and steps read

  `timeline` is tik.stage/stage-timeline over the same `events`, and
  `actions` those of `contributions`; escape hatches and re-signatures
  are no steps here. :inputs counts an event when a guard of a waiting
  stage, of the stage a step leads to, or of a stage either builds on
  reads it, and holds per signer the digest of the sorted ids of those
  events.

  Two derivations of one role compare equal unless an event gave it a new
  step, repeated an input of its work, or made a stage that waits on it
  current again. No clock reading takes part, so replicas agree."
  [process events timeline waits-on actions]
  (shape/process process)
  (shape/events events)
  (shape/maps :timeline timeline)
  (doseq [{:keys [reached]} timeline] (shape/plain-set :reached reached))
  (shape/maps :waits-on waits-on)
  (shape/maps :actions actions)
  (let [timeline (vec timeline)
        current-of (memoize #(stage/current-stages process %))]
    (into {}
          (for [[role entries] (group-by :role waits-on)
                :let [stages (vec (sort-by str (distinct (map :stage entries))))
                      steps (->> actions
                                 (filter #(and (= role (:role %)) (not (:escape? %)) (not (:revises %))))
                                 (map (juxt :stage :action))
                                 distinct
                                 (sort-by canonical/emit)
                                 vec)
                      reads (counted-reads process (into stages (map first) steps))]]
            [role {:stages stages
                   :since (into {} (map (juxt identity #(entered-by timeline current-of %))) stages)
                   :steps steps
                   :inputs (update-vals (group-by :event/actor (filter #(touches? reads %) events))
                                        #(canonical/sha256-hex
                                          (str/join "\n" (sort (distinct (map :event/id %))))))}]))))

(defn- action!
  "An action's :who is nil, :anyone, or a plain set of actor names."
  [action]
  (shape/plain-map :action action)
  (let [who (:who action)]
    (when-not (or (nil? who) (= :anyone who) (shape/plain-set? who))
      (shape/reject :who :set who)))
  action)

(defn- allowed? [who actor]
  (or (nil? actor) (= :anyone who) (contains? who actor)))

(defn admissible?
  "Whether `actor` may take contribution `action`: role membership AND
  the four-eyes exclusion (the person who asserted both facts cannot
  break their own tie). The single per-actor predicate the inbox and
  the agent authorization gate (cli/agent-admissible) both project — one
  definition, so the two renderings of one derivation cannot disagree.
  A nil `actor` (the unfiltered view) admits everything."
  [action actor]
  (action! action)
  (and (allowed? (:who action) actor)
       (not (and (:not-actor action) (= actor (:not-actor action))))))

(defn- contributions!
  "What `inbox` reads from each `contributions` result: a plain map whose
  :actions and :waiting are collections of plain maps, :stale-ms a
  number when present, and each action's :who either :anyone or a set."
  [per-ticket]
  (shape/maps :per-ticket per-ticket)
  (doseq [c per-ticket]
    (shape/maps :actions (:actions c))
    (shape/maps :waiting (:waiting c))
    (when-not (or (nil? (:stale-ms c)) (number? (:stale-ms c)))
      (shape/reject :stale-ms :number (:stale-ms c)))
    (run! action! (:actions c)))
  per-ticket)

(defn admits?
  "Whether contribution `action` is work for the selection `who`, a map
  whose keys all have to hold: `:actor` an actor it is admissible? for,
  `:role` the role it is restricted to, and `:unrestricted?` true for an
  action no role restricts. An empty or nil selection admits every
  action, which is the unfiltered inbox."
  [action who]
  (let [{:keys [actor role unrestricted?]} (shape/plain-map :who who)]
    (and (admissible? action actor)
         (or (nil? role) (= role (:role action)))
         (or (not unrestricted?) (= :anyone (:who action))))))

(defn- work*
  "`work` over a `per-ticket` and a `who` its caller has already
  checked, so a caller asking for many selections over one list checks
  that list once."
  [per-ticket who {:keys [include-settled?]}]
  (let [narrowed (for [c per-ticket
                       :when (or include-settled? (not (:settled? c)))
                       :let [actions (filterv #(admits? % who) (:actions c))]
                       :when (seq actions)]
                   (-> c (dissoc :waiting) (assoc :actions actions)))
        blocked? #(seq (:blocked-by %))]
    {:tickets (vec (remove blocked? narrowed))
     :blocked (filterv blocked? narrowed)
     :settled (if include-settled? 0 (count (filter :settled? per-ticket)))}))

(defn work
  "For a selection `who` (see `admits?`): the tickets holding at least
  one action it admits, each with only those actions. The one per-ticket
  filter behind the inbox (`inbox` groups its actions) and the board's
  per-role view, so the two cannot list different work.

  `per-ticket` is a coll of `contributions` results; an entry may carry
  `:blocked-by`, the upstream tickets its `[:link :depends-on]` waits
  on, and any keys a caller adds for display, which pass through.
  Settled tickets are dropped unless `include-settled?`. A blocked ticket
  goes to :blocked instead of :tickets, because its work cannot start.

  Returns {:tickets [entry with :actions narrowed, :waiting dropped]
           :blocked [the same, for blocked tickets]
           :settled <count of settled tickets hidden>}, both lists in the
  order of `per-ticket`."
  ([per-ticket who] (work per-ticket who nil))
  ([per-ticket who opts]
   (contributions! per-ticket)
   (work* per-ticket (shape/plain-map :who who) (shape/plain-map :opts opts))))

(defn role-index
  "Every role the live tickets of `per-ticket` derive under, with how
  much work it has: role -> {:members #{actors} :tickets n :blocked n},
  where :tickets counts the unblocked tickets holding an action
  restricted to that role and :blocked the blocked ones. Each entry
  carries its resolved roles under :roles (role -> {:members [...]});
  members are the union over the tickets, since tickets pinned to
  different definitions may resolve a role differently. A role with no
  work still appears, with zero counts."
  [per-ticket]
  (contributions! per-ticket)
  (let [live (remove :settled? per-ticket)
        members (reduce (fn [acc c]
                          (reduce-kv (fn [m role {ms :members}]
                                       (update m role (fnil into #{}) ms))
                                     acc (shape/roles (or (:roles c) {}))))
                        {} live)
        roles (into (set (keys members)) (keep :role) (mapcat :actions live))]
    (into (sorted-map-by #(compare (str %1) (str %2)))
          (for [role roles
                :let [{:keys [tickets blocked]} (work* live {:role role} nil)]]
            [role {:members (get members role #{})
                   :tickets (count tickets)
                   :blocked (count blocked)}]))))

(defn- waits-on-who?
  "Whether the selection {:actor :role} is one a :waits-on entry waits
  on: the actor is a member of its role, the role is its role, and a
  selection naming neither takes every entry."
  [{:keys [role members]} actor role-sel]
  (and (or (nil? actor) (contains? members actor))
       (or (nil? role-sel) (= role-sel role))))

(defn- owed-steps
  "The actions of one narrowed ticket as owed steps
  [{:action :stage :hint? :overwrites? :revises?}], main-path steps
  before escape hatches, re-signatures after the other steps of each,
  and within those the steps restricted to one of the roles
  `first-roles` first, each action once per stage."
  [actions first-roles]
  (vec (distinct
        (for [a (sort-by (juxt (comp boolean :escape?)
                               (comp boolean :revises)
                               #(not (contains? first-roles (:role %))))
                         actions)]
          (cond-> (select-keys a [:action :stage :hint])
            (:escape? a) (assoc :escape? true)
            (seq (:overwrites a)) (assoc :overwrites? true)
            (:revises a) (assoc :revises? true))))))

(defn inbox
  "Group contributions from many tickets into the inbox, optionally
  filtered to what `actor` (and the role `:role` of `opts`) may do.
  `per-ticket` is a coll of `contributions` results; a :title an entry
  carries is passed through to every ticket the inbox names.

  Three tiers, in the order an actor works them:

  - :waiting-on, the tickets standing in a stage whose :waits-on role
    the actor holds (or the selected role; every such ticket when
    neither is given), each with the steps the selection owes there.
  - the main path: :items without :escape?, and :tickets, the same
    work grouped by ticket, for the tickets not already in :waiting-on.
  - the escape hatches: :items with :escape?, actions toward a stage
    marked :stage/escape? (abandon, retire), which sort after all else.

  Settled tickets (sticky terminal reached) are dropped unless
  `include-settled?` — finished work's escape hatches are not next work.
  A ticket carrying `:blocked-by` waits on an upstream ticket and is
  left out, its waiting reasons too. The actions come from `work`.

  Items are grouped by action and sorted by how many tickets each
  unlocks. Items that would replace a settled fact (see `overwrites`)
  carry :overwrites? and sort after every item that only adds evidence
  within their tier. Items that re-sign a fact a stage already counts
  (a :revisable entry of explain) carry :revises? and sort after those.

  Returns {:waiting-on [{:ticket :title? :roles #{} :stages [] :owes [step]}]
           :tickets [{:ticket :title? :current #{} :owes [step]}]
           :items [{:action :who :overwrites? :revises? :escape?
                    :unlocks [{:ticket :title? :stage :hint?
                               :overwrites {path value}?}]}]
           :waiting [{:ticket :stage :reason}]
           :settled <count of tickets hidden>},
  where a step is {:action :stage :hint? :escape? :overwrites? :revises?}."
  ([per-ticket] (inbox per-ticket nil nil))
  ([per-ticket actor] (inbox per-ticket actor nil))
  ([per-ticket actor opts]
   (contributions! per-ticket)
   (let [{:keys [include-settled? role]} (shape/plain-map :opts opts)
         live (remove #(seq (:blocked-by %))
                      (if include-settled?
                        per-ticket
                        (remove :settled? per-ticket)))
         stale-of (into {} (map (juxt :ticket :stale-ms)) live)
         title-of (into {} (keep #(when (:title %) [(:ticket %) (:title %)])) live)
         ;; four-eyes excludes its :by from the actor view (they can't
         ;; break the tie); the unfiltered inbox (actor nil) still lists it
         narrowed (:tickets (work per-ticket (cond-> {:actor actor} role (assoc :role role))
                                  {:include-settled? include-settled?}))
         actions-of (into {} (map (juxt :ticket :actions)) narrowed)
         by-quiet (fn [entries]
                    (vec (sort-by (juxt #(- (or (stale-of (:ticket %)) 0))
                                        #(str (:ticket %)))
                                  entries)))
         with-title (fn [m] (if-let [t (title-of (:ticket m))] (assoc m :title t) m))
         waiting-on (by-quiet
                     (for [c live
                           :let [hits (filter #(waits-on-who? % actor role)
                                              (:waits-on c))]
                           :when (seq hits)]
                       (with-title {:ticket (:ticket c)
                                    :roles (into #{} (map :role) hits)
                                    :stages (mapv :stage hits)
                                    :owes (owed-steps (actions-of (:ticket c))
                                                      (into #{} (map :role) hits))})))
         waiting-ids (into #{} (map :ticket) waiting-on)
         tickets (by-quiet
                  (for [c narrowed
                        :when (not (waiting-ids (:ticket c)))
                        :let [main (remove :escape? (:actions c))]
                        :when (seq main)]
                    (with-title {:ticket (:ticket c)
                                 :current (:current c #{})
                                 :owes (owed-steps main #{})})))
         ;; an action that adds evidence on one ticket and replaces a
         ;; settled fact on another is two items, so neither reads as
         ;; the other
         items (for [[[action overwrites? revises? escape?] contribs]
                     (group-by (juxt :action (comp boolean :overwrites)
                                     (comp boolean :revises)
                                     (comp boolean :escape?))
                               (mapcat :actions narrowed))]
                 {:action action
                  :overwrites? overwrites?
                  :revises? revises?
                  :escape? escape?
                  ;; the quietest ticket this action unlocks — silence
                  ;; is debt, and debt breaks unlock-count ties
                  :stale-ms (reduce max 0 (keep (comp stale-of :ticket)
                                                contribs))
                  ;; :anyone absorbs into the most permissive answer;
                  ;; otherwise the union of actors any unlock admits
                  :who (if (some #(= :anyone (:who %)) contribs)
                         :anyone
                         (reduce into #{} (map :who contribs)))
                  :unlocks (vec (distinct
                                 (map #(with-title
                                         (select-keys % [:ticket :stage :hint
                                                         :overwrites]))
                                      contribs)))})]
     {:waiting-on waiting-on
      :tickets tickets
      :items (vec (sort-by (juxt :escape?
                                 :revises?
                                 :overwrites?
                                 #(- (count (:unlocks %)))
                                 #(- (:stale-ms %))
                                 #(pr-str (:action %)))
                           items))
      :settled (count (filter :settled? per-ticket))
      :waiting (vec (mapcat :waiting live))})))
