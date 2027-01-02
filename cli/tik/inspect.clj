;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.inspect
  "The single-ticket lenses (plus the inbox): status (derived stage,
  facts, links, what's next), explain (what evidence is missing and who
  can act), causal (which signed events made each reached stage true),
  log (the event history), and next (the inbox across tickets, ranked by
  what unlocks the most). Read-only renderings of the derivation over
  tik.cli-core."
  (:require [clojure.string :as str]
            [tik.args :refer [parse-value]]
            [tik.causal :as causal]
            [tik.cli-core :refer [*chosen-instant?* cache-flush! call-with-cache-rows display-title eval-instant link-facts
                                  link-row link-row-lines link-target-ids load-ticket now print-uncredited resolve-id
                                  resolve-id-soft the-store ticket-ctx ticket-row ticket-row-alone]]
            [tik.derivation-cache :as dc]
            [tik.explain :as explain]
            [tik.next :as next-lens]
            [tik.render :refer [emit-data paint-explain shash sid tint]]
            [tik.stage :as stage]
            [tik.store.protocol :as store]))

(defn unmet-links
  "The `[:link :depends-on]` facts among `links` whose upstream is not
  settled, as {:target :tid}: `resolve-target` maps a target to its ticket id
  or nil, `settled?` answers for a resolved id. An unresolvable target
  counts as unmet; never call a ticket ready on an unknown dependency."
  [links resolve-target settled?]
  (for [{:keys [rel target]} links
        :when (= :depends-on rel)
        :let [tid (resolve-target target)]
        :when (not (and tid (settled? tid)))]
    {:target target :tid tid}))

(defn unmet-deps
  "The tickets this one `[:link :depends-on]`s that are NOT yet settled —
  the cross-ticket blockers `next` respects. Pure derivation over the
  store; the per-ticket kernel is untouched (dependency-readiness needs
  many logs, so it lives in porcelain). A caller that already folded the
  ticket passes its `state`, which holds the link facts, and one that
  resolves the same targets again passes `resolve-target`, a memo of
  resolve-id-soft over `s`. Whether an upstream is settled is read from
  its derivation cache row, which ticket-row derives again whenever the
  row does not answer for the upstream's log at `t`."
  ([s t id] (unmet-deps s t id (:state (ticket-ctx s id))))
  ([s t id state] (unmet-deps s t id state #(resolve-id-soft s %)))
  ([s t _id state resolve-target]
   (unmet-links (link-facts state)
                resolve-target
                #(:settled? (ticket-row-alone s t %)))))

(defn rows-resolver
  "resolve-id-soft over the ids of derived `rows` instead of the store:
  the uuid a full id or a unique prefix names, or nil. The rows of one
  pass list every ticket of the store, so both answer alike."
  [rows]
  (let [ids (mapv (comp str :id) rows)
        full (into {} (map (juxt (comp str :id) :id)) rows)]
    (fn [target]
      (let [p (str target)]
        (or (when (= 36 (count p)) (get full p))
            (when-not (str/blank? p)
              (let [hits (into [] (comp (filter #(str/starts-with? % p)) (take 2)) ids)]
                (when (= 1 (count hits)) (get full (first hits))))))))))

(defn warm-blocked-by
  "A function from one of the derived `rows` of a whole store to what its
  ticket waits on: per `[:link :depends-on]` upstream that is not settled,
  its id, or the reference itself when it names no ticket. Readiness is
  read off the same rows, so nothing is derived for it."
  [rows]
  (let [resolve-target (rows-resolver rows)
        settled (into #{} (comp (filter :settled?) (map :id)) rows)]
    (fn [{:keys [links]}]
      (mapv #(or (:tid %) (:target %)) (unmet-links links resolve-target settled)))))

(defn- warm-instant
  "The instant a single-ticket lens run with `opts` answers from warm
  records at, or nil when it reads the ticket itself: outside a server's
  request, and at an instant the caller chose, since a record answers
  for the instant it was derived at."
  [opts]
  (when (and dc/*warm* (not (:at opts)))
    (now)))

(defn- warm-record
  "The record a single-ticket lens answers ticket `id` from at the
  `warm-instant` `t` instead of reading its log (ADR 0052). nil without
  such an instant, and for a ticket that does not derive or whose
  explain fails (dc/unexplained): its record holds no blocks, which
  would read as an empty frontier, so the lens reads the ticket itself
  and fails as a one-shot command does."
  [s t id]
  (when t
    (let [record (dc/record-of s t id)]
      (when (and record (not (dc/unexplained record)))
        record))))

(defn- warm-row
  "The row function of a server's request (see `status-view`): the board
  row of a linked ticket, read off its record, which dc/record-of
  derives again when it no longer answers for the ticket's log, the
  store's trust or `t`. A row lists the current stages sorted, where a
  record holds them as a set."
  [s t]
  (fn [id]
    (if-let [record (dc/record-of s t id)]
      (update record :current #(vec (sort-by str %)))
      (ticket-row-alone s t id))))

(defn- cold-status-view
  "status-view from the ticket's own log, read and folded here: `ctx` is
  its load-ticket."
  [s t {:keys [id events state process roles missing-parents uncredited]}]
  (let [reached (stage/effective-reached process events t roles)
        lens (dc/lens-fields state process uncredited)]
    {:id id
     :title (display-title state)
     ;; the PINNED definition names the rules — after a migration the
     ;; create-time label would lie
     :rules {:process (or (:process/id process) (:process state))
             :version (:version lens)
             :hash (:process-hash state)}
     :current (vec (stage/current-stages process reached))
     :reached (vec (sort-by str reached))
     :link-facts (link-facts state)
     :facts (:facts lens)
     :blocks (explain/explain process events t roles reached state)
     :missing-parents missing-parents
     :uncredited (:uncredited lens)
     :row-of #(ticket-row-alone s t %)
     ;; the dependencies are among the links, so one pass over the
     ;; cache file reads every row both need
     :with-rows call-with-cache-rows}))

(defn- warm-status-view
  "status-view from the ticket's warm `record`: nothing is read or
  derived for the ticket itself, and a linked ticket's row is its own
  record."
  [s t {:keys [id title process-id process-hash current reached links blocks missing-parents lens]}]
  {:id id
   :title title
   :rules {:process process-id :version (:version lens) :hash process-hash}
   :current (vec current)
   :reached (vec (sort-by str reached))
   :link-facts links
   :facts (:facts lens)
   :blocks blocks
   :missing-parents missing-parents
   :uncredited (:uncredited lens)
   :row-of (warm-row s t)
   :with-rows (fn [_ids f] (f))})

(defn- at-instant
  "What ticket-ctx takes for a command evaluating at `t`: the instant, when
  --at chose one, since the role register answers as it stood then."
  [opts t]
  (when (:at opts) {:at t}))

(defn- status-view
  "[view t]: what tik status shows about the ticket `ref` names, before
  any of it is printed, and the instant it holds at. The view has one
  shape and two sources: a one-shot command reads and folds the ticket
  (`cold-status-view`), a server's request reads the ticket's warm record
  (`warm-status-view`).

    :id :title :rules :current :reached :facts :blocks
    :missing-parents :uncredited   as tik status --edn names them
    :link-facts   the ticket's [{:rel :target}] link facts
    :row-of       a function from a linked ticket's id to its board row
                  (:title :current :depth :settled?)
    :with-rows    (fn [ids f]) calling f where the rows of `ids` are
                  cheapest to look up"
  [s ref opts]
  (let [id (resolve-id s ref)
        warm-t (warm-instant opts)]
    (if-let [record (warm-record s warm-t id)]
      [(warm-status-view s warm-t record) warm-t]
      (let [t (eval-instant opts)
            ctx (assoc (ticket-ctx s id (at-instant opts t)) :id id)]
        [(cold-status-view s t ctx) t]))))

(defn- status*
  "cmd-status once the row cache is bound for its instant."
  [{:keys [pos opts]}]
  (let [s (the-store)
        [{:keys [id title rules current reached facts blocks missing-parents uncredited
                 row-of with-rows] :as view} t]
        (status-view s (first pos) opts)
        ;; the dependencies and every link row name targets, as a uuid
        ;; or as text; each is resolved once for the whole command
        resolve-text (memoize #(resolve-id-soft s %))
        resolve-target #(resolve-text (str %))
        links (:link-facts view)
        [blocked shown-links]
        (with-rows
         (link-target-ids links resolve-target)
         #(vector (vec (unmet-links links resolve-target (comp :settled? row-of)))
                  (vec (sort-by :sort (mapv (fn [l] (link-row s t l resolve-target row-of)) links)))))
        data {:ticket id
              ;; the name a row of tik ls gives the same value, so one
              ;; filter reads both outputs
              :id id
              :title title
              :rules rules
              :current current
              :reached reached
              :blocked blocked
              :facts facts
              :links shown-links
              :blocks blocks
              ;; the qualifier travels with the answer: a machine reader
              ;; must be able to tell a complete derivation from a
              ;; mid-sync one without parsing stderr
              :missing-parents missing-parents
              ;; events the store does not credit stay in the log and
              ;; contribute nothing (ADR 0055 point 6)
              :uncredited uncredited
              :at (when (:at opts) t)}]
    (when-not (emit-data opts data)
     (println "ticket: " id)
    (println "title:  " title)
    ;; the hash is the RULE SET's identity, never the ticket's — label
    ;; it so nobody misreads the pin as a mutable ticket id
    (println "rules:  " (:process rules)
             (str "v" (:version rules))
             (str "(pinned @ " (some-> (:hash rules) shash)
                  "…)"))
    (println "stage:  " (str/join ", " (map name current))
             (str "(reached: " (str/join ", " (map name reached)) ")"))
    (when (seq missing-parents)
      (println "log:    " (str "INCOMPLETE — " (count missing-parents)
                               " referenced ancestor(s) absent; this view"
                               " may show conflicts a complete log resolves")))
    (print-uncredited uncredited)
    (when-let [deps (seq blocked)]
      (println "blocked:"
               (str/join ", "
                         (map (fn [{:keys [target tid]}]
                                (str (if tid (sid tid) target)
                                     (if tid " (not settled)" " (unresolved)")))
                              deps))
               "— :depends-on an upstream ticket that is not done"))
    (println "facts:")
    ;; links and the title override render in their own homes, so
    ;; :facts leaves them out
    (doseq [[path {:keys [status value by note]}] (sort-by (comp pr-str first) facts)]
      (println " " path "=" (pr-str value)
               (case status
                 :present   (str "(by " by ")")
                 :disputed  (str "[DISPUTED by " by ": " note "]")
                 :retracted (str "[retracted by " by "]")
                 :conflicted "[CONFLICTED]"
                 "")))
    (when-let [rows (seq shown-links)]
      (let [counts (->> rows (map :stage) (partition-by identity)
                        (map #(str (str/replace (first %) #"[()]" "")
                                   " " (count %))))]
        (println (str "links:  (" (str/join " · " counts) ")"))
        (doseq [line (link-row-lines rows
                                     (when (string? (:links opts))
                                       (parse-value (:links opts))))]
          (println "  " line))))
    (when (:at opts)
      (println (tint "33" (str "as of:   " t "  (time travel — nothing is stored)"))))
    (println)
    (print (paint-explain
            (explain/render blocks))))
    (cache-flush!)))

(defn cmd-status
  "tik status: one ticket's derived stage, facts, links and frontier. At
  an --at instant nothing is read from or written to the row cache."
  [{:keys [opts] :as argv}]
  (binding [*chosen-instant?* (some? (:at opts))]
    (status* argv)))

(defn- no-frontier
  "Why explain has nothing to say. It covers the FRONTIER — unreached
  stages whose prerequisites are all reached — so an empty result means
  either a finished ticket or a definition whose remaining stages can
  never be enabled. Those are opposite situations, and silence renders
  them identically on the surface people read before asking a human
  anything."
  [process reached]
  (let [stages (:process/stages process)
        unreached (remove (comp reached :stage/id) stages)
        known (into #{} (map :stage/id) stages)
        dangling (for [s unreached
                       a (:after s [])
                       :when (not (contains? known a))]
                   (str (:stage/id s) " waits on " a))]
    (cond
      (empty? unreached)
      "nothing is missing — every stage is reached"

      (seq dangling)
      (str "no stage is reachable: " (str/join ", " dangling)
           " — no such stage in this process. `tik lint` names it.")

      :else
      (str "no stage is reachable: all " (count unreached)
           " unreached stage(s) wait on another unreached stage —"
           " a cycle or an unenterable branch. `tik lint` names it."))))

(defn- explain-view
  "What tik explain shows about the ticket `ref` names, before any of it
  is printed, from the ticket's own log for a one-shot command and from
  its warm record inside a server's request (`warm-record`):

    :blocks       the frontier's blocks
    :roles        the resolved roles, for --actor
    :uncredited   the events the store does not credit, nil or empty
                  when there are none
    :no-frontier  a delay of the words for an empty frontier"
  [s ref opts]
  (let [id (resolve-id s ref)]
    (if-let [{:keys [blocks roles reached lens] :as record} (warm-record s (warm-instant opts) id)]
      {:blocks blocks
       :roles roles
       :uncredited (:uncredited lens)
       :no-frontier (delay (no-frontier (dc/definition-of record) reached))}
      (let [t (eval-instant opts)
            {:keys [events process roles state uncredited]} (ticket-ctx s id (at-instant opts t))
            reached (stage/effective-reached process events t roles)]
        {:blocks (explain/explain process events t roles reached state)
         :roles roles
         :uncredited uncredited
         :no-frontier (delay (no-frontier process reached))}))))

(defn cmd-explain [{:keys [pos opts]}]
  (let [{:keys [blocks roles uncredited no-frontier]} (explain-view (the-store) (first pos) opts)
        ;; `for-actor` narrows each block's :missing and counts the rest
        ;; as :hidden — it never drops a block, so an empty result here
        ;; is always the frontier's own emptiness, never the filter's
        blocks (if-let [who (:actor opts)]
                 (explain/for-actor blocks roles who)
                 blocks)]
    ;; an event the store does not credit is named after the blocks, as
    ;; one more element, so a reader of the stage blocks is undisturbed
    (when-not (emit-data opts (cond-> (vec blocks) (seq uncredited) (conj {:uncredited uncredited})))
      (if (seq blocks)
        (print (paint-explain (explain/render blocks)))
        (println @no-frontier))
      (print-uncredited uncredited))))

(defn cmd-causal
  "Which signed events made each reached stage true — forensics: the
  auditor's 'prove it' rendered from the same fold as everything else."
  [{:keys [pos opts]}]
  (let [s (the-store)
        t (eval-instant opts)
        {:keys [events process roles]} (load-ticket s (first pos) (at-instant opts t))
        by-id (into {} (map (juxt :event/id identity)) events)
        blocks (causal/causal process events t roles)]
    (when-not (emit-data opts blocks)
      (doseq [{:keys [stage support]} blocks]
        (println (str (tint "32" (str stage)) " is supported by:"))
        (if (empty? support)
          (println "  nothing — no guards, reachable by structure alone")
          (doseq [{:keys [via events note]} support]
            (println (str "  " (pr-str via)))
            (doseq [eid events
                    :let [e (by-id eid)]]
              (println (tint "2" (str "    ← " (shash eid) "… "
                                      (name (:event/type e)) " by "
                                      (:event/actor e) " @ "
                                      (:event/at e)))))
            (when note
              (println (tint "2" (str "    ← " note))))))))))

(defn cmd-log
  "The evidence timeline: stored events interleaved with DERIVED stage
  transitions, computed at render time from the evolve fold and never
  stored — the one law applied to the UI's own furniture. The timeline
  holds the events derivation credits; every other event is named after
  it with the reason it contributes nothing. `seen`, when given, is
  called with the ticket's load-ticket, for a caller that states what
  the answer was read from."
  [{:keys [pos opts seen]}]
  (let [s (the-store)
        {:keys [events process roles uncredited] :as ctx} (load-ticket s (first pos))
        _ (when seen (seen ctx))
        timeline (:timeline (stage/evolve process events roles (now)))
        entries (for [[prev entry] (map vector (cons nil timeline) timeline)
                      :let [e (first (filter #(= (:event-id entry) (:event/id %))
                                             events))
                            gained (sort-by str (remove (:reached prev #{})
                                                        (:reached entry)))]]
                  {:at (:event/at e) :type (:event/type e)
                   :actor (:event/actor e) :body (:event/body e)
                   :derived (vec gained)})]
    (when-not (emit-data opts (vec entries))
      (doseq [{:keys [at type actor body derived]} entries]
        (println (str at) (name type) actor (pr-str body))
        (doseq [stage-id derived]
          (println (str at) "derived —"
                   (str "stage " stage-id " became reachable"))))
      (print-uncredited uncredited))))

(defn- cold-inbox-tickets
  "inbox-tickets for a one-shot command: settled? from the disk-cached
  row, the full fold for every live ticket. Each live ticket's log is
  read and folded once; its links and contributions come from that fold."
  [s t include-settled?]
  (let [rows (for [id (store/ticket-ids s)] [id (ticket-row s t id)])
        errors (vec (for [[id row] rows :when (:error row)]
                      {:ticket id :error (:error row)}))
        live-ids (for [[id row] rows
                       :when (nil? (:error row))
                       :when (or include-settled? (not (:settled? row)))]
                   id)]
    {:per-ticket (vec (for [id live-ids
                            :let [{:keys [events state process roles]} (ticket-ctx s id)
                                  reached (stage/effective-reached process events t roles)
                                  blocks (explain/explain process events t roles reached state)
                                  ;; an upstream that does not resolve names
                                  ;; its reference: an unknown dependency
                                  ;; never reads as met
                                  blocked-by (mapv #(or (:tid %) (:target %))
                                                   (unmet-deps s t id state))]]
                        (cond-> (assoc (next-lens/contributions id process events t roles reached blocks)
                                       :title (display-title state)
                                       :roles roles)
                          (seq blocked-by) (assoc :blocked-by blocked-by))))
     :errors errors
     :settled (when-not include-settled?
                (count (filter (comp :settled? second) rows)))}))


(defn- warm-inbox-tickets
  "inbox-tickets inside a server request, from the warm records of the
  request (ADR 0052). Each record carries its ticket's contributions,
  roles and links; whether an upstream is settled is another ticket's
  record, so :blocked-by is read from the same rows per request, and an
  unchanged ticket's log is never read."
  [s t include-settled?]
  (let [rows (:rows (dc/warm-records s t))
        live (filter #(and (nil? (dc/unexplained %)) (or include-settled? (not (:settled? %)))) rows)
        blocked-by-of (warm-blocked-by rows)]
    {:per-ticket (vec (for [{:keys [title roles contributions last-event-ms] :as row} live
                            :let [blocked-by (blocked-by-of row)]]
                        ;; a record outlives the instant it was derived
                        ;; at, so how long its ticket has been quiet is
                        ;; measured again at `t`
                        (cond-> (assoc contributions :title title :roles roles
                                       :stale-ms (max 0 (- (inst-ms t) (or last-event-ms 0))))
                          (seq blocked-by) (assoc :blocked-by blocked-by))))
     :errors (vec (for [{:keys [id] :as row} rows
                        :let [error (dc/unexplained row)]
                        :when error]
                    {:ticket id :error error}))
     :settled (when-not include-settled?
                (count (filter #(and (nil? (dc/unexplained %)) (:settled? %)) rows)))}))

(defn inbox-tickets
  "The per-ticket input of the inbox lenses (`tik next` and the board's
  per-role view): the `contributions` of every live ticket, each with
  its :title, its resolved :roles, and :blocked-by when an upstream
  ticket it `[:link :depends-on]`s is not settled yet. With
  `include-settled?` settled tickets are derived too. The cache answers
  settled? from a directory listing, so only live tickets pay for the
  full contributions fold. Returns {:per-ticket [...] :errors [{:ticket
  :error}] :settled n}, :settled counting the settled tickets skipped (nil
  when none were)."
  [s t include-settled?]
  (if dc/*warm*
    (warm-inbox-tickets s t include-settled?)
    (cold-inbox-tickets s t include-settled?)))

(def ^:private next-group-size
  "How many tickets one group of tik next names before it says how many
  more it holds."
  5)

(defn- print-capped
  "Print `print-one` over the first next-group-size of `xs`, then how
  many remain."
  [indent xs print-one]
  (run! print-one (take next-group-size xs))
  (when (> (count xs) next-group-size)
    (println (str indent "… and " (- (count xs) next-group-size) " more"))))

(defn- step-line
  "One owed step: the action, the stage it reaches and its runbook."
  [{:keys [action stage hint overwrites? revises?]}]
  (str (name (first action)) " " (pr-str (second action)) " -> " stage
       (when overwrites? (tint "31" "  (overrides a settled fact)"))
       (when revises? (tint "2" "  (re-signs a held fact)"))
       (when hint (tint "2" (str "  (see: " hint ")")))))

(defn- ticket-head
  "A ticket's heading line: short id, title and the stages it stands in."
  [ticket title stages]
  (str "  " (sid ticket) "  " (tint "1" (or title "(untitled)"))
       "  " (tint "2" (str "[" (str/join " " (sort-by str stages)) "]"))))

(defn- print-owes [owes]
  (if (seq owes)
    (println (str "      next: " (step-line (first owes))
                  (when (next owes) (tint "2" (str "  (+" (dec (count owes)) " more)")))))
    (println (tint "2" "      nothing to set here; the runbook of the stage says what to do"))))

(defn- print-items
  "The inbox items grouped by action, each with the first tickets it
  unlocks."
  [items]
  (doseq [{:keys [action who unlocks stale-ms overwrites? revises?]} items
          :let [days (quot (or stale-ms 0) 86400000)]]
    (println (format "%-42s unlocks %d%s%s%s"
                     (str (tint "1" (str (name (first action)) " "
                                         (pr-str (second action))))
                          (when (not= :anyone who)
                            (tint "2" (str "  ("
                                           (str/join ", " (sort who))
                                           ")"))))
                     (count unlocks)
                     (if (>= days 2)
                       (tint "33" (str "  (quiet " days "d)"))
                       "")
                     (if overwrites?
                       (tint "31" "  (overrides a settled fact)")
                       "")
                     (if revises?
                       (tint "2" "  (re-signs a held fact)")
                       "")))
    (print-capped "    " unlocks
                  (fn [{:keys [ticket title stage hint overwrites]}]
                    (println (str "    " (sid ticket) " -> " stage
                                  (when title (str "  " title))
                                  (when (seq overwrites)
                                    (str "  replacing "
                                         (str/join ", "
                                                   (for [[p v] (sort-by (comp pr-str key)
                                                                        overwrites)]
                                                     (str p " = " (pr-str v))))))
                                  (when hint (tint "2" (str "  (see: " hint ")")))))))))

(defn- print-inbox
  "The text rendering of tik.next/inbox: whatever waits on the selection
  first, then the main path (grouped by ticket when an actor or role is
  selected, by action otherwise), then the escape hatches."
  [{:keys [waiting-on tickets items]} selection]
  (let [escapes (filter :escape? items)
        main (remove :escape? items)]
    (when (seq waiting-on)
      (println (tint "1" (str "Waiting on " (or selection "a role") ":")))
      (print-capped "  " waiting-on
                    (fn [{:keys [ticket title stages roles owes]}]
                      (println (str (ticket-head ticket title stages)
                                    (tint "2" (str "  waits on "
                                                   (str/join ", " (sort-by str roles))))))
                      (print-owes owes))))
    (if selection
      (when (seq tickets)
        (println (tint "1" "Next on the main path:"))
        (print-capped "  " tickets
                      (fn [{:keys [ticket title current owes]}]
                        (println (ticket-head ticket title current))
                        (print-owes owes))))
      (when (seq main)
        (println (tint "1" "Next on the main path:"))
        (print-items main)))
    (when (seq escapes)
      (println (tint "1" "Escape hatches:"))
      (print-items escapes))))

(defn cmd-next
  "The inbox: the tickets waiting on the selection, then frontier actions
  across every ticket sorted by unlock count, escape hatches last,
  filtered by --actor when given. A rendering of tik.next — plus
  a cross-ticket step: a ticket whose `[:link :depends-on]` upstream is
  not yet settled is held back as blocked, not offered as work."
  [{:keys [opts]}]
  (let [s (the-store)
        t (now)
        {:keys [per-ticket errors settled]} (inbox-tickets s t (:all opts))
        _ (binding [*out* *err*]
            (doseq [{:keys [ticket error]} errors]
              (println (str "skipping " (sid ticket) ": " error))))
        deps-blocked (filter (comp seq :blocked-by) per-ticket)
        {:keys [items waiting waiting-on] :as inbox}
        (next-lens/inbox per-ticket (:actor opts)
                         {:include-settled? (:all opts)
                          :role (some-> (:role opts) parse-value)})
        settled (or settled (:settled inbox))]
    (when-not (emit-data opts inbox)
      (if (and (empty? items) (empty? waiting-on))
        (println "Nothing actionable"
                 (if (:actor opts) (str "for " (:actor opts)) "right now")
                 "right now.")
        (print-inbox inbox (or (:actor opts) (:role opts))))
      ;; waiting and blocked are reported whether or not anything is
      ;; actionable — a fully dependency-blocked store must still say so
      (when (seq waiting)
        (println (str "waiting: " (count waiting)
                      " stage(s) gated on time or upstream stages")))
      (when (seq deps-blocked)
        (println (str "blocked: " (count deps-blocked)
                      " ticket(s) waiting on an upstream ticket"
                      " (:depends-on not yet settled)")))
      (when (and (pos? (or settled 0)) (not (:all opts)))
        (println (str "settled: " settled
                      " finished ticket(s) hidden (--all shows their"
                      " escape hatches)"))))
    (cache-flush!)))
