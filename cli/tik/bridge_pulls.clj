;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bridge-pulls
  "The `:pulls` source of `tik bridge github`: every unsettled ticket with
  a github.com [:pr :url] is watched, one GraphQL query per repository
  reads its pull request, and a ticket whose pull request, its
  mergeability or whose own events changed since its last probe, or whose
  last probe reclaimed facts for another role than :reclaim names, has its
  process probe run again (tik.storeops/probe-ticket!).
  The probe asserts what it reads as facts signed by the bridge actor, so
  the ticket's stages move without anybody polling GitHub, and `tik
  notify` hints the change to whoever waits on it.

  The decisions are pure (tik.github-pulls); this namespace reads the
  store, posts the queries, runs the probes and keeps the cursor. GitHub
  enters as `post-for` (owner -> post-json), the probe as `probe!` (ticket
  context, base instant -> result) and time as `now`, so the sweep is testable without
  a network, a process or a clock."
  (:require [clojure.string :as str]
            [tik.bridge-cursor :as cursor]
            [tik.cli-core :as core]
            [tik.github-pulls :as pulls]
            [tik.next :as next-lens]
            [tik.probe-record :as record]
            [tik.reduce :as red]
            [tik.render :refer [sid]]
            [tik.slot :as slot]
            [tik.storeops :as storeops])
  (:import (java.io File)
           (java.time Duration Instant)))

(def defaults
  "The bounds of one sweep. 200 tickets is about seven times the 29
  unsettled tickets with a pr.url in the metio store on 2026-12-01; 50 pull requests a
  query keeps an answer near 47 KB; 20 probes at the two to five seconds
  a change-family probe takes fit well inside the 10-minute cadence the
  bridge runs at, and the 5-minute budget stops starting probes before
  the next sweep is due."
  {:max-tickets 200
   :max-probes 20
   :batch 50
   :budget "PT5M"
   :min-interval "PT1M"})

(def floor-interval
  "The shortest :min-interval a :pulls block may set. GitHub is the
  shared resource here: whatever timer or pipeline runs the bridge, the
  source reads it at most once a minute."
  (Duration/ofMinutes 1))

(defn- repo-owner
  "The owner of an explicit :repos entry, a string or {:repo …}."
  [r]
  (first (str/split (str (if (map? r) (:repo r) r)) #"/" 2)))

(defn config
  "The settings of the `:pulls` block of `cfg` (github.edn), defaults
  filled in. :owners defaults to the :orgs entries and the owners of the
  :repos entries: the accounts the bridge was set up to read. A bound that
  is not a positive integer, a :budget or :min-interval that is not an
  ISO-8601 duration, a :min-interval below `floor-interval`, and a
  :reclaim that is not a keyword throw. So does a :reclaim beside :pulls
  instead of in it, which would leave facts with their signers silently."
  [cfg]
  (when (contains? cfg :reclaim)
    (throw (ex-info "the github config takes :reclaim in the :pulls block, not beside it"
                    {:reason :pulls/config})))
  (let [p (merge defaults (:pulls cfg))
        owners (or (:owners p)
                   (distinct (concat (:orgs cfg) (map repo-owner (:repos cfg)))))]
    (doseq [k [:max-tickets :max-probes :batch]
            :let [v (get p k)]]
      (when-not (and (int? v) (pos? (long v)))
        (throw (ex-info (str ":pulls " k " must be a positive integer, not " (pr-str v))
                        {:reason :pulls/config}))))
    (when (and (contains? p :reclaim) (not (keyword? (:reclaim p))))
      (throw (ex-info (str ":pulls :reclaim must be a role keyword, not " (pr-str (:reclaim p)))
                      {:reason :pulls/config})))
    (when-not (and (sequential? owners) (every? string? owners))
      (throw (ex-info ":pulls :owners must be a list of account names" {:reason :pulls/config})))
    (let [duration (fn [k]
                     (try (Duration/parse (str (get p k)))
                          (catch Exception _
                            (throw (ex-info (str ":pulls " k " is not an ISO-8601 duration: "
                                                 (pr-str (get p k)))
                                            {:reason :pulls/config})))))
          interval (duration :min-interval)]
      (when (neg? (compare interval floor-interval))
        (throw (ex-info (str ":pulls :min-interval " (:min-interval p) " is below PT1M;"
                             " the source reads GitHub at most once a minute")
                        {:reason :pulls/config})))
      (assoc p
             :owners (vec owners)
             :budget (duration :budget)
             :min-interval interval))))

;; ---------------------------------------------------------------- cursor

(defn default-cursor-file
  "Where the cursor of the store at `root` lives (tik.bridge-cursor)."
  ^File [root]
  (cursor/cursor-file root "pulls"))

(defn- instant-or-nil
  "The Instant `x` spells, or nil."
  [x]
  (try (some-> x str Instant/parse)
       (catch Exception _ nil)))

(defn- read-attempted
  "The :attempted map of a cursor with its times as Instants, or {} when
  any part of it is malformed: it only orders the due tickets."
  [m]
  (let [parsed (when (map? m) (update-vals m instant-or-nil))]
    (if (and (every? string? (keys parsed)) (every? some? (vals parsed)))
      (or parsed {})
      {})))

(defn read-cursor
  "The cursor kept in `f`: {:tickets {ticket-id cursor-key} :attempted
  {ticket-id Instant} :swept-at Instant-or-nil}. :attempted holds the
  start of the last sweep that began each ticket's probe, :swept-at that
  of the last sweep that read GitHub. A missing or unreadable cursor
  reads as empty; losing it costs one probe per watched ticket and lets
  the next sweep read GitHub at once."
  [^File f]
  (let [c (cursor/read-cursor f "probing every watched ticket")
        t (:tickets c)]
    (if (and (= 1 (:tik/pulls-cursor c)) (map? t)
             (every? string? (keys t)) (every? string? (vals t)))
      {:tickets t
       :attempted (read-attempted (:attempted c))
       :swept-at (instant-or-nil (:swept-at c))}
      {:tickets {} :attempted {} :swept-at nil})))

(defn- write-cursor!
  "Write the cursor through tik.bridge-cursor, so a crash leaves the old
  cursor or the new one."
  [^File f tickets attempted ^Instant swept-at]
  (cursor/write-cursor! f (cond-> {:tik/pulls-cursor 1
                                   :tickets (into (sorted-map) tickets)
                                   :attempted (into (sorted-map) (update-vals attempted str))}
                            swept-at (assoc :swept-at (str swept-at)))))

;; ---------------------------------------------------------------- sweep

(defn candidates
  "Every unsettled ticket of the store contexts `ctxs` that records a
  [:pr :url], as {:id :url :probe? :ctx} for tik.github-pulls/watch-list.
  :probe? says whether its process, as it stands now, declares a probe."
  [ctxs ^Instant t]
  (vec (for [{:keys [events state process roles] :as ctx} ctxs
             :let [url (red/fact-value state [:pr :url])]
             :when (some? url)
             :when (not (next-lens/settled? process events t roles))]
         {:id (:id ctx)
          :url url
          :probe? (some? (:probe (core/current-definition state)))
          :ctx ctx})))

(def ^:private skip-lines
  "How a skipped ticket is reported."
  {:not-github "is not a github.com pull request"
   :foreign-owner "belongs to an account outside :pulls :owners"
   :no-probe "has a process that declares no probe"})

(defn- read-repo!
  "The snapshots of one batch, {:snapshots :unresolved}; {:unreadable
  message} when GitHub cannot resolve the repository for this token; or
  nil after reporting why the repository could not be read."
  [post-for {:keys [owner name numbers]} report]
  (try
    (pulls/read-answer numbers ((post-for owner) {:query (pulls/query numbers)
                                                  :variables {:owner owner :name name}}))
    (catch Exception e
      (if (= :pulls/unreadable (:reason (ex-data e)))
        {:unreadable (ex-message e)}
        (do (report (str owner "/" name) e)
            nil)))))

(defn- report-unreadable!
  "Print one line per repository GitHub cannot resolve, naming how many
  tickets of `watch` wait on it, and count it as :unreadable. `replies`
  are the [batch answer] pairs of the sweep's `batches`. When every batch
  is unreadable that is an error too: a token that sees no repository at
  all has lost its access."
  [{:keys [bump report]} watch batches replies]
  (let [repo-key (juxt (comp pulls/owner-key :owner) :name)
        waiting (update-vals (group-by repo-key watch) #(count (distinct (map :id %))))
        unreadable (filter (comp :unreadable second) replies)
        repos (sort-by key (group-by (comp repo-key first) unreadable))]
    (doseq [[k [[{:keys [owner name]} {message :unreadable}]]] repos]
      (bump :unreadable)
      (println (str "unreadable https://github.com/" owner "/" name ": " message "; "
                    (waiting k) " watched ticket(s) wait on it")))
    (when (and (seq batches) (= (count unreadable) (count batches)))
      (report "pulls" (ex-info (str "GitHub resolved none of the " (count repos)
                                    " watched repositories; the token may have lost access")
                               {})))))

(defn- log-ids
  "The ids of every event in the log of the ticket context `ctx`."
  [ctx]
  (map :event/id (:log ctx)))

(defn- due-note
  "Why a ticket was probed although its pull request itself reads as
  before, for the `probed` line; nil when the pull request changed or is
  new to the cursor."
  [due mergeable]
  (when-not (some due [:new :pull])
    (str " (" (str/join ", " (cond-> []
                               (:events due) (conj "ticket events")
                               (:mergeable due) (conj (str "mergeable " mergeable))
                               (:reclaim due) (conj "reclaim")))
         ")")))

(defn- read-and-probe!
  "The part of a sweep that reads GitHub, one query per batch, runs the
  due probes until :max-probes or the :budget, and writes the cursor with
  `t0`, the sweep's start, as :swept-at.

  Every probe gets one base instant for its facts, the start of the
  epoch-aligned :min-interval window that holds `t0`: replicas that read
  GitHub in the same window then claim the same instants (ADR 0021).

  A probed ticket's cursor entry covers the log the sweep read plus the
  events the probe appended. The probe's own facts therefore do not make
  the ticket due again, while an event that somebody else stored in the
  meantime does; reading the log again after the probe would hide it."
  [{:keys [post-for probe! probed-digest stranded now cursor-file bump report] :as env} pcfg
   {:keys [batches watch cursor attempted by-id ^Instant t0]}]
  (let [deadline (.plus t0 ^Duration (:budget pcfg))
        base (Instant/ofEpochMilli
              (slot/slot-start (.toEpochMilli t0) (.toMillis ^Duration (:min-interval pcfg))))
        replies (vec (keep (fn [b] (when-let [a (read-repo! post-for b report)] [b a]))
                           batches))
        _ (report-unreadable! env watch batches replies)
        answers (remove (comp :unreadable second) replies)
        snapshots (into {} (for [[{:keys [owner name]} a] answers
                                 [n snap] (:snapshots a)]
                             [(pulls/snapshot-key owner name n) snap]))
        _ (doseq [[{:keys [owner name]} a] answers
                  [n why] (:unresolved a)]
            (bump :unresolved)
            (println (str "unresolved https://github.com/" owner "/" name "/pull/" n ": " why)))
        {:keys [probe deferred unchanged]}
        (pulls/plan {:watch watch
                     :snapshots snapshots
                     :events (into {} (for [{:keys [id]} watch]
                                        [(str id) (record/events-digest (log-ids (by-id id)))]))
                     :cursor cursor
                     :probed (when probed-digest
                               (into {} (for [{:keys [id]} watch
                                              :let [d (probed-digest id)]
                                              :when d]
                                          [(str id) d])))
                     :attempted attempted
                     :max-probes (:max-probes pcfg)
                     :reclaim (:reclaim pcfg)})
        probed (atom {})
        tried (atom [])
        needs (atom #{})]
    (doseq [_ unchanged] (bump :unchanged))
    (doseq [{:keys [id url fingerprint mergeable due]} probe]
      (if (.isAfter ^Instant (now) deadline)
        (do (bump :deferred)
            (println (str "defer " (sid id) ": the sweep's :budget is spent")))
        (let [ctx (by-id id)
              _ (swap! tried conj id)
              {:keys [outcome reason need problem facts reclaimed appended gained label] :as result}
              (probe! ctx base)]
          (when-let [line (storeops/left-behind-line result)]
            (binding [*out* *err*] (println line)))
          (case outcome
            :ran (do (bump :probed)
                     (swap! probed assoc id
                            (pulls/cursor-key fingerprint
                                              (record/events-digest (concat (log-ids ctx) appended))
                                              (pulls/settled-mergeable mergeable facts)
                                              (:reclaim pcfg)))
                     (println (str "probed " (sid id) " " label " for " url
                                   (due-note due mergeable)
                                   (when-let [landed (seq (concat
                                                           (for [[k v] facts]
                                                             (str k "=" (pr-str v)))
                                                           (for [[k v] reclaimed]
                                                             (str k "=" (pr-str v) " (reclaimed)"))))]
                                     (str ": " (str/join ", " landed)))
                                   (when (seq gained)
                                     (str " -> " (str/join ", " (map name gained)))))))
            (:unprobeable :blocked)
                     (do (bump outcome)
                         (when need (swap! needs conj need))
                         (println (str "cannot probe " (sid id) ": " reason)))
            (report (str "probe of " (sid id)) (ex-info (str problem) {}))))))
    (doseq [id deferred]
      (bump :deferred)
      (println (str "defer " (sid id) ": over :max-probes " (:max-probes pcfg))))
    (write-cursor! cursor-file
                   (pulls/next-cursor cursor watch @probed)
                   (pulls/next-attempted attempted watch @tried t0)
                   t0)
    (when (seq @needs)
      (doseq [message (stranded @needs)]
        (report "pulls" (ex-info message {}))))))

(defn sweep!
  "One sweep of the pulls source over the store contexts `ctxs`: a ticket
  is probed when its pull request, GitHub's settled answer on whether it
  conflicts, or its own events changed, or when :reclaim names another role
  than its last probe ran with. `env` holds :post-for (owner -> post-json),
  :probe! (ticket context and base instant -> a tik.storeops/probe-ticket!
  result), :stranded (the needs that blocked a ticket -> a message per
  need this host meets for no open ticket, tik.storeops/stranded),
  :probed-digest (ticket id -> what its last probe read, or nil,
  tik.probe-record/probed-digest), which may be absent, :now
  (-> Instant), :cursor-file and
  the tally functions :bump and :report. Prints one line per skipped,
  unresolved, probed or deferred ticket and per unreadable repository, and
  returns nothing; the tally carries the outcome.

  GitHub is read at most once per :min-interval: a sweep that starts
  sooner after the last one that read it reads nothing and probes
  nothing (:rested), however often the bridge runs. A sweep with no
  ticket to watch reads nothing either.

  A repository that cannot be read, and a probe that fails, count as
  errors and leave their tickets' cursor entries as they were, so the next
  sweep tries again. A ticket whose probe this host cannot run
  counts as :blocked, and one with nothing to probe as :unprobeable;
  neither fails the sweep, but each message of :stranded is an error. A pull request GitHub cannot resolve counts as
  :unresolved without failing the sweep: it is a fact of one ticket, which
  its own probe reports too, and must not hide every other failure.

  A repository GitHub cannot resolve, because the token cannot see it or
  it does not exist, counts as :unreadable without failing the sweep; its
  tickets are not probed and keep their cursor entries. A sweep in which
  every repository read is unreadable is an error, so a token that sees
  nothing cannot pass for a quiet sweep."
  [ctxs {:keys [now cursor-file bump] :as env} pcfg]
  (let [t0 ^Instant (now)
        cands (candidates ctxs t0)
        {:keys [watch skipped over]} (pulls/watch-list cands (:owners pcfg) (:max-tickets pcfg))
        {cursor :tickets :keys [attempted swept-at]} (read-cursor cursor-file)
        batches (pulls/batches watch (:batch pcfg))]
    (doseq [{:keys [id url reason]} skipped]
      (bump :skipped)
      (println (str "skip " (sid id) ": " (pr-str url) " " (skip-lines reason))))
    (when (pos? (long over))
      (bump :over-cap)
      (println (str over " watched ticket(s) over :max-tickets " (:max-tickets pcfg)
                    " left for a raised cap")))
    (cond
      ;; nothing to read; a ticket that settled still leaves the cursor
      (empty? batches) (when (or (seq cursor) (seq attempted))
                         (write-cursor! cursor-file {} {} swept-at))

      (pulls/rested? swept-at t0 (:min-interval pcfg))
      (do (bump :rested)
          (println (str "pulls: GitHub was last read at " swept-at
                        ", within :min-interval " (:min-interval pcfg) "; nothing read")))

      :else
      (read-and-probe! env pcfg {:batches batches :watch watch :cursor cursor
                                 :attempted attempted :t0 t0
                                 :by-id (into {} (map (juxt :id :ctx)) cands)}))))
