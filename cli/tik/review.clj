;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.review
  "tik review: sign, in one batch, what waits on nobody but the reviewer —
  process definitions the reviewer has not published, and tickets whose
  next stage misses nothing the reviewer cannot supply.

  A ticket qualifies when every reason its frontier stage gives is either
  the reviewer's signature on a fact already on record, or a fact the
  reviewer passes as `k=v`. Approving re-asserts the recorded values
  exactly, so each signature names the commit or hash it covers, and
  asserts the passed ones. A dry run over the same events must show the
  stage landing and nothing regressing before anything is offered.

  Every frontier stage the reviewer completes is planned. Plans that sign
  the same facts are one; a ticket with more than one distinct plan, such
  as an approval beside a proposed abandon, stays out of every batch and
  is listed as choices, each a pin `ID@HEADS@STAGE` that signs that plan
  alone. A ticket whose dependencies are unsettled is offered only the
  plans that settle it.

  With `--batch` (ADR 0037) the reviewer's key signs one delegation on the
  identity registry instead of every fact: the delegation scopes the exact
  ticket heads listed and the fact paths the plans set, and stays valid
  for five minutes. A throwaway key made in a private directory signs the
  facts and is deleted afterwards, so a security key is touched once for
  the whole list.

  Porcelain over explain and the whatif fold: it reads derivations and
  writes ordinary signed facts, and stores nothing of its own."
  (:require [briko.exit :as exit]
            [briko.fs :as bfs]
            [briko.sshsig :as sshsig]
            [clojure.java.io :as io]
            [clojure.set :as set]
            [clojure.string :as str]
            [tik.args :refer [actor parse-key typed-value]]
            [tik.cli-core :refer [append!* archive-process! available-processes
                                  definition-publishers die load-process now publish-definition!
                                  registry-events resolve-id root
                                  signing-key stage-delta the-store ticket-ctx
                                  ticket-row]]
            [tik.canonical :as canonical]
            [tik.composite-key :as composite-key]
            [tik.dag :as dag]
            [tik.delegation :as delegation]
            [tik.delegation-trust :as delegation-trust]
            [tik.design :as design]
            [tik.event :as event]
            [tik.explain :as explain]
            [tik.inspect :as inspect]
            [tik.lint :as lint]
            [tik.next :as next-lens]
            [tik.process :as process]
            [tik.reduce :as red]
            [tik.render :refer [emit-data shash]]
            [tik.sign :as sign]
            [tik.stage :as stage]
            [tik.store.protocol :as store])
  (:import (java.nio.file Files Path)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)))

;; ------------------------------------------------------------------ plan

(def ^:private settable
  "Reasons a fact the reviewer passes discharges. A disputed or conflicted
  path needs a judgment about the other claim, so it never qualifies."
  #{:fact/missing :fact/mismatch :fact/invalid :role/unsatisfied})

(declare reasons-candidates)

(defn- reason-candidates
  "Every way `who` discharges reason `r`, as a sequence of step vectors
  [[path value] …], empty when the reviewer cannot discharge it. A passed
  value discharges a reason only when it is the value the guard expects.
  Alternatives, the reason an unmet `:or` gives, are discharged by any
  option the reviewer completes alone, in option order; the dry run in
  `plans` picks the first that lands."
  [r state roles who given]
  (let [{:keys [reason role path options]} r
        member? (contains? (set (get-in roles [role :members])) who)]
    (cond
      (= :alternatives reason)
      (distinct (mapcat #(reasons-candidates % state roles who given) options))

      (and path (contains? given path) (contains? settable reason)
           (or (not (contains? r :expected)) (= (:expected r) (get given path)))
           (or (not= :role/unsatisfied reason) member?))
      [[[path (get given path)]]]

      (and (= :role/unsatisfied reason) member?)
      (let [{:keys [status value]} (red/fact-status state path)]
        (when (= :present status) [[[path value]]])))))

(defn- product
  "The lazy cartesian product of `colls`, as sequences."
  [colls]
  (if (empty? colls)
    [()]
    (for [x (first colls) more (product (rest colls))] (cons x more))))

(defn- reasons-candidates
  "Every step vector that discharges all of the reasons `rs` as `who`,
  lazily, each in first-mention order and without repeats; empty when
  some reason is not the reviewer's to discharge."
  [rs state roles who given]
  (distinct
   (map #(vec (distinct (apply concat %)))
        (product (map #(reason-candidates % state roles who given) rs)))))

(defn- dry-run
  "The stages derived once `who` records `steps` over `events` at `t`."
  [process events t roles who steps]
  (stage/effective-reached
   process
   (:events (reduce design/apply-step
                    {:events (vec (red/ordered events)) :now t :actor who}
                    (for [[path value] steps] [:set path value])))
   t roles))

(defn plans
  "Every frontier stage `who` alone completes on one ticket, in explain's
  block order, as {:stage :steps [[path value] …] :reaches #{stages}
  :settles? bool}. `given` maps paths to the values the reviewer passes.
  A block's candidates are tried in order and the first whose dry run
  derives the stage and loses no stage already reached is its plan.
  :reaches is what the dry run adds, and :settles? whether it leaves the
  ticket settled (`tik.next/settled-reached?`)."
  [process events t roles who given]
  (let [state (red/ticket-state events)
        before (stage/effective-reached process events t roles)]
    (vec
     (for [block (explain/explain process events t roles before)
           :when (seq (:missing block))
           :let [p (first
                    (for [steps (reasons-candidates (:missing block) state roles who given)
                          :when (seq steps)
                          :let [after (dry-run process events t roles who steps)]
                          :when (and (contains? after (:stage block))
                                     (empty? (:lost (stage-delta before after))))]
                      {:stage (:stage block) :steps steps
                       :reaches (set/difference after before)
                       :settles? (next-lens/settled-reached? process after)}))]
           :when p]
       p))))

(defn distinct-plans
  "`plans` grouped by the set of facts they sign: each group keeps its
  first plan in block order, with :reaches the union over the group, so
  twin stages that one signature completes are one plan. Settling groups
  come first, then block order."
  [plans]
  (let [groups (group-by (comp set :steps) plans)
        order (distinct (map (comp set :steps) plans))]
    (vec (sort-by (comp not :settles?)
                  (for [k order
                        :let [[p :as ps] (get groups k)]]
                    (assoc p :reaches (reduce set/union (map :reaches ps))))))))

(defn plan
  "What `who` would sign on one ticket: its one distinct plan (see
  `plans`, `distinct-plans`), or nil when there is none or the reviewer
  has more than one to choose between."
  [process events t roles who given]
  (let [ps (distinct-plans (plans process events t roles who given))]
    (when (= 1 (count ps)) (first ps))))

;; ----------------------------------------------------------- definitions

(defn- published-by?
  "Does a publication signature over the archived definition `hash`
  verify as `who`'s, against the store's actors registry?"
  [hash who]
  (contains? (definition-publishers hash) who))

(defn unsigned-definitions
  "The store's current definitions that lint clean and carry no
  publication signature of `who`, as {:process :hash}. A definition with
  lint errors stays unsigned and is reported on stderr. `wanted?` is
  called with {:process :hash}."
  [who wanted?]
  (vec
   (for [nm (available-processes)
         :let [proc (load-process nm)
               hash (process/process-hash proc)]
         :when (wanted? {:process nm :hash hash})
         :let [errors (filter #(= :error (:level %)) (lint/lint proc))]
         :when (or (empty? errors)
                   (binding [*out* *err*]
                     (println (str "tik review: " nm " does not lint, so it stays"
                                   " unsigned: " (:msg (first errors))))
                     false))
         :when (not (published-by? hash who))]
     {:process nm :hash hash})))

(defn sign-definition!
  "Archive the definition `nm` by hash and publish it with the composite
  key `key` under tik-process. Returns the hash."
  [key nm]
  (let [hash (archive-process! (load-process nm))]
    (publish-definition! key hash)
    hash))

;; --------------------------------------------------------------- tickets

(defn- process-name
  "The name of the process definition `proc`."
  [proc] (some-> (:process/id proc) name))

(def ^:dynamic *inbox*
  "The reviewer's inbox as a server derived it, bound in direct mode,
  where the private store holds only the tickets it names: their
  :blocked-by and the list of what waits on the reviewer come from it."
  nil)

(defn- inbox-entries
  "The ticket entries of `inbox`: its :waiting-on and :tickets, and the
  unlocks of its :items."
  [inbox]
  (concat (:waiting-on inbox) (:tickets inbox) (mapcat :unlocks (:items inbox))))

(defn- served-blocked-by
  "The upstreams the served `inbox` names for ticket `id`."
  [inbox id]
  (some #(when (= (str id) (str (:ticket %))) (seq (:blocked-by %)))
        (inbox-entries inbox)))

(defn blocked-by-fn
  "The upstreams a ticket waits on, from [id state]: what the served
  inbox names in direct mode, else the unmet dependencies over `s` at
  `t`, as `tik next` reads them."
  [s t]
  (if *inbox*
    (let [inbox *inbox*] (fn [id _] (served-blocked-by inbox id)))
    (fn [id state] (seq (inspect/unmet-deps s t id state)))))

(defn choice-pin
  "The pin of choosing `stage` on the ticket {:id :heads}:
  `ID@HEADS@STAGE`."
  [{:keys [id heads]} stage]
  (str id "@" (str/join "+" (sort (map str heads))) "@" (name stage)))

(defn waiting-tickets
  "What waits for `who` on the open tickets, as {:tickets :choices}.

  A ticket with one distinct plan (`distinct-plans`) is a :tickets entry
  {:id :title :process :stage :steps :heads :reaches :settles?}. One with
  several is a :choices entry {:id :title :process :heads :options
  [{:stage :steps :reaches :settles? :pin}]} and is signed only through a
  choice: `chosen` maps a ticket {:id :heads} to the stages its
  `ID@HEADS@STAGE` pins name, and a named stage turns that plan into a
  :tickets entry, also on a ticket with one plan. A choice naming no
  plan's stage is reported on stderr.

  `blocked-by` gives the upstreams a ticket's dependencies wait on, from
  [id state]. No stage derivation reads a dependency, so a blocked
  ticket is still planned; only its settling plans are offered, as `tik
  next` offers only its settling actions. A ticket whose log lacks
  ancestors is left out, since its dry run could disagree with the
  replica that holds the whole story. `wanted?` is called with
  {:process :id :heads}."
  ([s t who given-raw wanted?]
   (waiting-tickets s t who given-raw wanted?
                    {:blocked-by (blocked-by-fn s t) :chosen (constantly #{})}))
  ([s t who given-raw wanted? {:keys [blocked-by chosen]}]
   (let [rows (for [id (sort-by str (store/ticket-ids s))
                    :let [row (ticket-row s t id)]
                    :when (and (nil? (:error row)) (not (:settled? row)))
                    :let [{:keys [events process roles state missing-parents]} (ticket-ctx s id)
                          pname (process-name process)
                          heads (set (dag/heads events))
                          item {:process pname :id (str id) :heads heads}]
                    :when (and (empty? missing-parents) (wanted? item))
                    :let [given (into {} (for [[k v] given-raw
                                               :let [path (parse-key k)]
                                               :when (contains? (:process/facts process) path)]
                                           [path (typed-value process path v)]))
                          blocked? (seq (blocked-by id state))
                          ps (cond->> (distinct-plans (plans process events t roles who given))
                               blocked? (filterv :settles?))
                          named (chosen item)
                          entry {:id id :title (:title state) :process pname :heads heads}]
                    :when (or (seq ps) (seq named))]
                (if (seq named)
                  (let [hits (filter #(contains? named (:stage %)) ps)]
                    (doseq [st named
                            :when (not-any? #(= st (:stage %)) ps)]
                      (binding [*out* *err*]
                        (println (str "tik review: " (choice-pin entry st)
                                      " names no stage that waits only on " who))))
                    (cond
                      (= 1 (count hits)) [:ticket (merge entry (first hits))]
                      (seq hits) (binding [*out* *err*]
                                   (println (str "tik review: " id " is chosen more than once;"
                                                 " signed nothing on it")))))
                  (if (= 1 (count ps))
                    [:ticket (merge entry (first ps))]
                    [:choice (assoc entry :options
                                    (mapv #(assoc % :pin (choice-pin entry (:stage %))) ps))])))
         by (group-by first (remove nil? rows))]
     {:tickets (mapv second (:ticket by))
      :choices (mapv second (:choice by))})))

(defn- unmet-reasons
  "The reasons of ticket `id`'s blocks toward `stages` that `who` cannot
  discharge with `given`."
  [s t id stages who given-raw]
  (let [{:keys [events process roles state]} (ticket-ctx s id)
        given (into {} (for [[k v] given-raw
                             :let [path (parse-key k)]
                             :when (contains? (:process/facts process) path)]
                         [path (typed-value process path v)]))]
    (vec (distinct
          (for [{:keys [stage missing]} (explain/explain process events t roles)
                :when (contains? stages stage)
                r missing
                :when (empty? (reason-candidates r state roles who given))]
            (assoc r :stage stage))))))

(defn unbatchable
  "What waits on `who` by `inbox` (`tik.next/inbox` for the reviewer) yet
  is in neither `tickets` nor `choices`, as [{:id :title :process :owes
  [{:action :stage}] :reasons [reason]}], the reasons those of the owed
  stages the reviewer cannot discharge with `given`, narrowed by
  `wanted?` as the batch is. Which tickets wait is the inbox's answer, so
  review and `tik next` cannot disagree."
  [s t who given-raw wanted? inbox tickets choices]
  (let [listed (into #{} (map (comp str :id)) (concat tickets choices))
        owing (for [e (concat (:waiting-on inbox) (:tickets inbox))
                    :when (not (listed (str (:ticket e))))]
                e)]
    (vec (for [[tid es] (group-by (comp str :ticket) owing)
               :let [id (parse-uuid tid)
                     owes (vec (distinct (for [e es o (:owes e)]
                                           (select-keys o [:action :stage]))))
                     {:keys [events process state]} (ticket-ctx s id)]
               :when (wanted? {:process (process-name process) :id tid
                               :heads (set (dag/heads events))})]
           {:id id :title (or (:title (first es)) (:title state))
            :process (process-name process)
            :owes owes
            :reasons (unmet-reasons s t id (set (map :stage owes)) who given-raw)}))))

(defn reviewer-inbox
  "The inbox of `who`: the served one in direct mode, else derived over
  the store as `tik next --actor` derives it."
  [s t who]
  (or *inbox*
      (next-lens/inbox (:per-ticket (inspect/inbox-tickets s t false)) who)))

(defn approve!
  "Record a plan's steps as signed facts of `who`, one chained event each."
  [s {:keys [id steps]} opts]
  (doseq [[path value] steps]
    (append!* s (event/assert-fact
                 {:ticket id :actor (actor opts) :at (now)
                  :parents (dag/heads (store/events s id))
                  :path path :value value})
              opts)))

;; ----------------------------------------------------------------- batch

(defn- registry-id
  "The identity-registry ticket a batch delegation goes on: `--registry`,
  else the store's only one."
  [s opts]
  (if-let [ref (:registry opts)]
    (resolve-id s ref)
    (let [ids (distinct (keep :event/ticket (registry-events s)))]
      (case (count ids)
        0 (die (str "a batch review delegates on an identity-registry ticket, and the"
                    " store has none — mint one with\n"
                    "  tik new identity-registry --title 'identity registry'"))
        1 (first ids)
        (die "the store has several identity-registry tickets — pass --registry <id>")))))

(defn moved
  "The ids of `shown` tickets whose heads in `current` (id -> heads)
  differ from the heads they were listed with: something happened on them
  that the reviewer did not see."
  [shown current]
  (into [] (keep (fn [{:keys [id heads]}]
                   (when (not= (set heads) (set (get current id))) id)))
        shown))

(defn- with-throwaway-key
  "Calls f with {:key-file :public-key}: a composite key generated for one
  batch in a fresh directory only this user can enter, which is removed
  with the key when f returns or throws, and also when the JVM exits while
  f runs (briko.exit), so a die inside leaves no key behind. A key that
  cannot be made dies, naming why, before f runs."
  [f]
  (let [dir (try (Files/createTempDirectory "tik-batch-key"
                                            (into-array FileAttribute
                                                        [(PosixFilePermissions/asFileAttribute
                                                          (PosixFilePermissions/fromString "rwx------"))]))
                 (catch Exception e
                   (die (str "could not make the throwaway key: " (or (ex-message e) (str e))))))]
    (exit/call-with-cleanup
     (fn [] (bfs/delete-tree! dir))
     {:name "tik review: remove the throwaway key"}
     (fn []
       (let [kf (str (.resolve ^Path dir "key"))
             made (try (composite-key/generate! kf)
                       (catch clojure.lang.ExceptionInfo e
                         (die (str "could not make the throwaway key: " (ex-message e)))))]
         (f {:key-file kf :public-key (:public-key made)}))))))

(defn touch-key
  "The security key that adds the touch signature a store with
  `{:delegation {:require-touch true}}` asks of a delegation: --touch-key,
  else TIK_TOUCH_KEY, else nil. A review is the maintainer's own
  command and never runs inside a multi-store backend's store context,
  so the variable is read from the environment."
  [opts]
  (let [k (or (:touch-key opts) (System/getenv "TIK_TOUCH_KEY"))]
    (when-not (str/blank? (str k)) (str k))))

(defn touch-signature
  "The touch signature of the delegation `d` (ADR 0055 point 10): an
  SSHSIG by the security key in `key` over the delegation's stored bytes
  in the tik-event namespace, {:name :signature}. It adds user presence
  beside the delegator's composite signature and never trusts a
  delegation alone. Dies, before anything is stored, when the key is not
  a security key or `actors` does not register it for the delegator,
  since a touch no reader credits leaves the batch untrusted."
  [key d]
  (let [bytes (.getBytes (canonical/emit (dissoc d :event/id)) "UTF-8")
        sig (try (sign/sign-bytes key bytes sign/namespace-event)
                 (catch Exception e
                   (die (str "the touch signature failed: " (or (ex-message e) (str e))
                             " - nothing was written"))))
        actors (io/file (root) "actors")]
    (when-not (some-> (sshsig/signer-key-type sig) (str/starts-with? "sk-"))
      (die (str key " is not a security key, so it adds no touch - nothing was written")))
    (when-not (and (.isFile actors)
                   (true? (sign/verify-text (slurp actors) bytes sig (:event/actor d)
                                            sign/namespace-event)))
      (die (str key " is not registered for " (:event/actor d) " in actors, so its touch"
                " counts for nobody - nothing was written")))
    {:name (str (:event/id d) ".sig." (sign/signature-fingerprint sig)) :signature sig}))

(defn approve-batch!
  "Sign one delegation with the reviewer's key, then every step of
  `tickets` with a throwaway key it names. A store that requires a touch
  gets the security key's touch signature beside the delegation
  (`touch-signature`), made before anything is stored. Each fact's parents are the
  heads the reviewer was shown, because the delegation's scope names
  exactly those; chaining the facts would put all but the first outside
  it. The throwaway key is a composite key (ADR 0055) that lives only
  while the batch is signed (`with-throwaway-key`). Returns the
  delegation event."
  [s tickets opts]
  (let [who (actor opts)
        reg (registry-id s opts)
        heads (into {} (for [{:keys [id heads]} tickets] [id heads]))
        stale (moved tickets (into {} (for [{:keys [id]} tickets]
                                        [id (set (dag/heads (store/events s id)))])))
        _ (when (seq stale)
            (die (str "signed nothing: " (str/join ", " (map #(subs (str %) 0 8) stale))
                      " changed after the list was drawn; review again")))]
    (with-throwaway-key
      (fn [{tkey :key-file pk :public-key}]
        (let [at (now)
              not-after (.plus ^java.time.Instant at ^java.time.Duration delegation/max-window)
              d (event/add-attestation
                 {:ticket reg :actor who :at at
                  :parents (dag/heads (store/events s reg))
                  :claim {:claim delegation/claim-type
                          :delegation/public-key (composite-key/public-key-line pk)
                          :delegation/not-after not-after
                          :delegation/scope (set (for [[id hs] heads h hs] [id h]))
                          :delegation/facts (set (for [{:keys [steps]} tickets
                                                       [path _] steps]
                                                   path))}})]
          (let [touch (when (:require-touch (delegation-trust/policy (root)))
                        (touch-signature (or (touch-key opts)
                                             (die (str "this store requires a touch on every delegation"
                                                       " (oidc.edn :require-touch): pass --touch-key"
                                                       " or set TIK_TOUCH_KEY to a security key"
                                                       " - nothing was written")))
                                         d))]
            (append!* s d opts)
            (when touch
              (store/put-sidecar! s reg (:name touch) (:signature touch))))
          (doseq [{:keys [id steps]} tickets
                  [path value] steps
                  :let [t (now)]]
            (when (.isAfter ^java.time.Instant t not-after)
              (die (str "the delegation expired before " (subs (str id) 0 8)
                        " was signed; review the rest again")))
            (append!* s (event/assert-fact {:ticket id :actor who :at t
                                            :parents (get heads id)
                                            :path path :value value})
                      (assoc opts :key tkey)))
          d)))))

;; --------------------------------------------------------------- command

(defn heads-pin
  "A ticket's heads as the text a pin names: the event ids, sorted, joined
  by `+`."
  [heads]
  (str/join "+" (sort (map str heads))))

(defn pin
  "The pin naming `item` exactly as it is now: `NAME@HASH` for a
  definition {:process :hash}, `ID@HEADS` for a ticket {:id :heads}, and
  `ID@HEADS@STAGE` for the choice of a stage {:id :heads :choice stage}."
  [{:keys [process hash id heads choice]}]
  (cond
    (and id choice) (choice-pin {:id id :heads heads} choice)
    id (str id "@" (heads-pin heads))
    :else (str process "@" hash)))

(defn- pinned?
  "Does the item {:process :hash} or {:id :heads} match the pin
  `[left right stage?]`? A definition matches its name and the hash it
  has now, a ticket its full id and the heads it has now, so a pin never
  names what changed or arrived after it was written. A third part names
  a stage and matches only a ticket."
  [[left right stage] {:keys [process hash id heads]}]
  (if id
    (and (= left id) (= right (heads-pin heads)))
    (and (nil? stage) (= left process) (= right (str hash)))))

(defn- pins
  "The `@` filters of `filters`, each split into at most three parts."
  [filters]
  (keep #(when (str/includes? % "@") (str/split % #"@" 3)) filters))

(defn wanted-fn
  "Positional filters as a predicate over an item, {:process :hash} for a
  definition or {:process :id :heads} for a ticket. A process name selects
  its definition and its tickets, a prefix of a ticket id that ticket, and
  a pin `NAME@HASH`, `ID@HEADS` or `ID@HEADS@STAGE` exactly that
  definition or ticket while it is unchanged. No filters means
  everything."
  [filters]
  (if (empty? filters)
    (constantly true)
    (let [pins (pins filters)
          plain (remove #(str/includes? % "@") filters)]
      (fn [{:keys [process id] :as item}]
        (boolean (or (some #(pinned? % item) pins)
                     (some #(or (= % process) (and id (str/starts-with? id %)))
                           plain)))))))

(defn chosen-fn
  "Positional filters as a function from a ticket {:id :heads} to the set
  of stages its `ID@HEADS@STAGE` pins name while its heads are those."
  [filters]
  (let [choices (filter #(= 3 (count %)) (pins filters))]
    (fn [item]
      (set (for [[_ _ stage :as p] choices
                 :when (and (:id item) (pinned? p (update item :id str)))]
             (keyword stage))))))

(defn- show-path
  "The fact path `path` written with dots."
  [path] (str/join "." (map name path)))

(defn- print-steps
  "Print the facts `steps` signs, indented."
  [steps]
  (doseq [[path value] steps]
    (println (str "       " (show-path path) " = " (pr-str value)))))

(defn- print-list
  "Print the numbered list of `definitions` and `tickets` waiting for review."
  [definitions tickets]
  (let [n (atom 0)]
    (doseq [{:keys [process hash]} definitions]
      (println (format "%3d  definition %-24s %s…" (swap! n inc) process (shash hash))))
    (doseq [{:keys [id title process stage steps]} tickets]
      (println (format "%3d  %-10s %-24s %s" (swap! n inc) (subs (str id) 0 8)
                       (str process " → " (name stage)) title))
      (print-steps steps))))

(defn- print-choices
  "Print the tickets that need a choice, each option with its pin."
  [choices]
  (when (seq choices)
    (println "needs a choice (name one pin to sign it):")
    (doseq [{:keys [id title process options]} choices]
      (println (format "     %-10s %-24s %s" (subs (str id) 0 8) process title))
      (doseq [{:keys [stage steps pin]} options]
        (println (str "     → " (name stage) "  " pin))
        (print-steps steps)))))

(defn- print-unbatchable
  "Print what waits on the reviewer but cannot be batched, with why."
  [rows]
  (when (seq rows)
    (println "waits on you, cannot be batched:")
    (doseq [{:keys [id title process reasons]} rows]
      (println (format "     %-10s %-24s %s" (subs (str id) 0 8) (str process) title))
      (doseq [{:keys [path reason expected stage]} reasons]
        (println (str "       " (name stage) ": "
                      (if path (show-path path) "-") ": " (name reason)
                      (when (some? expected) (str " (expected " (pr-str expected) ")"))))))))

(defn- confirmed?
  "Ask whether to sign all `n` as `who`, and whether the answer was yes."
  [n who]
  (print (str "Sign all " n " as " who "? [y/N] "))
  (flush)
  (contains? #{"y" "Y" "yes"} (some-> (read-line) str/trim)))

(defn cmd-review
  "review [k=v …] [PROCESS|TICKET|PIN …] [--list] [--yes]: list what waits
  on this actor alone, then sign it in one batch. A ticket with more than
  one plan is signed only through its `ID@HEADS@STAGE` choice pin."
  [{:keys [pos opts]}]
  (let [s (the-store)
        t (now)
        who (actor opts)
        {given true filters false} (group-by #(str/includes? % "=") pos)
        given (for [kv given] (str/split kv #"=" 2))
        wanted? (wanted-fn filters)
        definitions (unsigned-definitions who wanted?)
        {:keys [tickets choices]}
        (waiting-tickets s t who given wanted?
                         {:blocked-by (blocked-by-fn s t) :chosen (chosen-fn filters)})
        stuck (when (:list opts)
                (unbatchable s t who given wanted? (reviewer-inbox s t who) tickets choices))
        total (+ (count definitions) (count tickets))]
    (cond
      (emit-data opts (cond-> {:definitions definitions :tickets tickets :choices choices}
                        (:list opts) (assoc :unbatchable stuck)))
      nil

      (and (zero? total) (empty? choices) (empty? stuck)) (println "nothing waits for" who)

      :else
      (do
        (print-list definitions tickets)
        (print-choices choices)
        (print-unbatchable stuck)
        (when-not (or (:list opts) (zero? total))
          (when (and (seq definitions) (nil? (signing-key opts)))
            (die "publishing a definition needs a key: pass --key or set TIK_KEY"))
          (when (and (:batch opts) (seq tickets) (nil? (signing-key opts)))
            (die "a batch review signs its delegation: pass --key or set TIK_KEY"))
          (when (and (:batch opts) (seq tickets))
            (registry-id s opts))
          (if-not (or (:yes opts) (confirmed? total who))
            (println "signed nothing")
            (do
              (doseq [{nm :process} definitions]
                (sign-definition! (signing-key opts) nm)
                (println "published" nm))
              (if (and (:batch opts) (seq tickets))
                (let [d (approve-batch! s tickets opts)]
                  (println (str "delegated " (count tickets) " ticket(s) to a throwaway key"
                                " under delegation " (shash (:event/id d)) "…")))
                (doseq [p tickets] (approve! s p opts)))
              (doseq [{:keys [id stage] :as p} tickets]
                (let [{:keys [events process roles]} (ticket-ctx s id)
                      reached (stage/effective-reached process events (now) roles)]
                  (println (str (if (contains? reached stage) "approved " "signed, but not yet ")
                                (:process p) " " (subs (str id) 0 8) " → "
                                (name stage))))))))))))
