;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bridge-pulls
  "The `:pulls` source of `tik bridge github`: every unsettled ticket with
  a github.com [:pr :url] is watched, one GraphQL query per repository
  reads its pull request, and a pull request that changed since the last
  sweep re-runs the ticket's own process probe (tik.storeops/probe-ticket!).
  The probe asserts what it reads as facts signed by the bridge actor, so
  the ticket's stages move without anybody polling GitHub, and `tik
  notify` hints the change to whoever waits on it.

  The decisions are pure (tik.github-pulls); this namespace reads the
  store, posts the queries, runs the probes and keeps the cursor. GitHub
  enters as `post-for` (owner -> post-json), the probe as `probe!` (ticket
  context -> result) and time as `now`, so the sweep is testable without
  a network, a process or a clock."
  (:require [briko.edn :as edn]
            [briko.fs :as bfs]
            [briko.paths :as paths]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [read-edn-file]]
            [tik.canonical :as canonical]
            [tik.github-pulls :as pulls]
            [tik.next :as next-lens]
            [tik.reduce :as red]
            [tik.render :refer [sid]]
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
  ISO-8601 duration, and a :min-interval below `floor-interval` throw."
  [cfg]
  (let [p (merge defaults (:pulls cfg))
        owners (or (:owners p)
                   (distinct (concat (:orgs cfg) (map repo-owner (:repos cfg)))))]
    (doseq [k [:max-tickets :max-probes :batch]
            :let [v (get p k)]]
      (when-not (and (int? v) (pos? (long v)))
        (throw (ex-info (str ":pulls " k " must be a positive integer, not " (pr-str v))
                        {:reason :pulls/config}))))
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
  "Where the cursor of the store at `root` lives: one file per store
  under $XDG_STATE_HOME/tik/bridge-github, named by a hash of the store's
  canonical path, so two stores bridged from one account never share a
  cursor."
  ^File [root]
  (let [canon (str (.getCanonicalFile (io/file (str root))))]
    (io/file (paths/state-home) "tik" "bridge-github"
             (str "pulls-" (subs (canonical/sha256-hex canon) 0 16) ".edn"))))

(defn read-cursor
  "The cursor kept in `f`: {:tickets {ticket-id fingerprint} :swept-at
  Instant-or-nil}, the latter the start of the last sweep that read
  GitHub. A missing or unreadable cursor reads as empty; losing it costs
  one probe per watched ticket and lets the next sweep read GitHub at
  once."
  [^File f]
  (let [empty-cursor {:tickets {} :swept-at nil}]
    (if (.isFile f)
      (try (let [c (read-edn-file f)
                 t (:tickets c)]
             (if (and (= 1 (:tik/pulls-cursor c)) (map? t)
                      (every? string? (keys t)) (every? string? (vals t)))
               {:tickets t
                :swept-at (try (some-> (:swept-at c) str Instant/parse)
                               (catch Exception _ nil))}
               empty-cursor))
           (catch Exception e
             (binding [*out* *err*]
               (println (str "pulls cursor " f " unreadable, probing every watched ticket: "
                             (ex-message e))))
             empty-cursor))
      empty-cursor)))

(defn- write-cursor!
  "Write the cursor beside itself and move it into place, so a crash
  leaves the old cursor or the new one."
  [^File f tickets ^Instant swept-at]
  (.mkdirs (.getParentFile f))
  (bfs/atomic-write! (str f) (edn/write-string (cond-> {:tik/pulls-cursor 1
                                                        :tickets (into (sorted-map) tickets)}
                                                 swept-at (assoc :swept-at (str swept-at))))))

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
          :probe? (some? (:probe (storeops/current-definition state)))
          :ctx ctx})))

(def ^:private skip-lines
  "How a skipped ticket is reported."
  {:not-github "is not a github.com pull request"
   :foreign-owner "belongs to an account outside :pulls :owners"
   :no-probe "has a process that declares no probe"})

(defn- read-repo!
  "The snapshots of one batch, {:snapshots :unresolved}, or nil after
  reporting why the repository could not be read."
  [post-for {:keys [owner name numbers]} report]
  (try
    (pulls/read-answer numbers ((post-for owner) {:query (pulls/query numbers)
                                                  :variables {:owner owner :name name}}))
    (catch Exception e
      (report (str owner "/" name) e)
      nil)))

(defn- read-and-probe!
  "The part of a sweep that reads GitHub, one query per batch, runs the
  due probes until :max-probes or the :budget, and writes the cursor with
  `t0`, the sweep's start, as :swept-at."
  [{:keys [post-for probe! now cursor-file bump report]} pcfg
   {:keys [batches watch cursor by-id ^Instant t0]}]
  (let [deadline (.plus t0 ^Duration (:budget pcfg))
        answers (keep (fn [b] (when-let [a (read-repo! post-for b report)] [b a]))
                      batches)
        snapshots (into {} (for [[{:keys [owner name]} a] answers
                                 [n snap] (:snapshots a)]
                             [(pulls/snapshot-key owner name n) snap]))
        _ (doseq [[{:keys [owner name]} a] answers
                  [n why] (:unresolved a)]
            (bump :unresolved)
            (println (str "unresolved https://github.com/" owner "/" name "/pull/" n ": " why)))
        {:keys [probe deferred unchanged]} (pulls/plan watch snapshots cursor (:max-probes pcfg))
        probed (atom {})]
    (doseq [_ unchanged] (bump :unchanged))
    (doseq [{:keys [id url fingerprint]} probe]
      (if (.isAfter ^Instant (now) deadline)
        (do (bump :deferred)
            (println (str "defer " (sid id) ": the sweep's :budget is spent")))
        (let [{:keys [outcome reason problem facts gained label]} (probe! (by-id id))]
          (case outcome
            :ran (do (bump :probed)
                     (swap! probed assoc id fingerprint)
                     (println (str "probed " (sid id) " " label " for " url
                                   (when (seq facts)
                                     (str ": " (str/join ", " (for [[k v] facts]
                                                                (str k "=" (pr-str v))))))
                                   (when (seq gained)
                                     (str " -> " (str/join ", " (map name gained)))))))
            :blocked (do (bump :blocked)
                         (println (str "cannot probe " (sid id) ": " reason)))
            (report (str "probe of " (sid id)) (ex-info (str problem) {}))))))
    (doseq [id deferred]
      (bump :deferred)
      (println (str "defer " (sid id) ": over :max-probes " (:max-probes pcfg))))
    (write-cursor! cursor-file (pulls/next-cursor cursor watch @probed) t0)))

(defn sweep!
  "One sweep of the pulls source over the store contexts `ctxs`. `env`
  holds :post-for (owner -> post-json), :probe! (ticket context -> a
  tik.storeops/probe-ticket! result), :now (-> Instant), :cursor-file and
  the tally functions :bump and :report. Prints one line per skipped,
  unresolved, probed or deferred ticket and returns nothing; the tally
  carries the outcome.

  GitHub is read at most once per :min-interval: a sweep that starts
  sooner after the last one that read it reads nothing and probes
  nothing (:rested), however often the bridge runs. A sweep with no
  ticket to watch reads nothing either.

  A repository that cannot be read, and a probe that fails, count as
  errors and leave their tickets' cursor entries as they were, so the next
  sweep tries again. A pull request GitHub cannot resolve counts as
  :unresolved without failing the sweep: it is a fact of one ticket, which
  its own probe reports too, and must not hide every other failure."
  [ctxs {:keys [now cursor-file bump] :as env} pcfg]
  (let [t0 ^Instant (now)
        cands (candidates ctxs t0)
        {:keys [watch skipped over]} (pulls/watch-list cands (:owners pcfg) (:max-tickets pcfg))
        {cursor :tickets swept-at :swept-at} (read-cursor cursor-file)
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
      (empty? batches) (when (seq cursor) (write-cursor! cursor-file {} swept-at))

      (pulls/rested? swept-at t0 (:min-interval pcfg))
      (do (bump :rested)
          (println (str "pulls: GitHub was last read at " swept-at
                        ", within :min-interval " (:min-interval pcfg) "; nothing read")))

      :else
      (read-and-probe! env pcfg {:batches batches :watch watch :cursor cursor :t0 t0
                                 :by-id (into {} (map (juxt :id :ctx)) cands)}))))
