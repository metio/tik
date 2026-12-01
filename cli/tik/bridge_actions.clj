;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bridge-actions
  "The incremental sweep of the `:actions` source of `tik bridge github`
  (ADR 0046). Each repository's newest page of completed runs is read
  with the ETag of the last sweep that synced it; a 304 skips the
  repository, which then costs nothing against GitHub's primary rate
  limit, and any other answer syncs every active workflow in full, as a
  sweep without a cursor does.

  The decisions are pure (tik.github-actions); this namespace reads and
  writes the cursor (tik.bridge-cursor) and drives the reads. GitHub
  enters as `read!` (owner, path, query, etag -> a
  tik.forge/conditional-getter answer), the sync of one workflow as
  `sync!`, the last rate limit an owner's token reported as `rate-of`
  and time as `now`, so the sweep is testable without a network, a store
  or a clock."
  (:require [tik.bridge-cursor :as cursor]
            [tik.github :as gh]
            [tik.github-actions :as ga]
            [tik.github-pulls :as pulls])
  (:import (java.time Instant)))

(defn- sync-target!
  "Read one target's runs listing and, when it changed, sync each active
  workflow. Returns the result `ga/record` takes; prints one line per
  outcome."
  [{:keys [read! sync! bump print-outcome]} {:keys [repo branch]} etag ^Instant since]
  (let [owner (gh/owner-of repo)
        [path q] (gh/runs-path repo branch)
        {:keys [modified? body] :as answer} (read! owner path q etag)]
    (if-not modified?
      (do (bump :unchanged) {:outcome :unchanged})
      (let [outcomes (doall (for [wf (gh/active-workflow-ids body since)
                                  r (sync! repo branch wf)]
                              (do (bump (:outcome r))
                                  (print-outcome r)
                                  r)))]
        (if (some #(= :unknown-start (:outcome %)) outcomes)
          {:outcome :failed}
          {:outcome :synced :etag (:etag answer)})))))

(defn- defer!
  "Count and print one target left for the next sweep."
  [bump {:keys [repo branch]} why]
  (bump :deferred)
  (println (str "defer " repo "@" branch ": " why)))

(defn sweep!
  "One sweep of the `:actions` source over `targets` ({:repo :branches},
  tik.github/targets). `env` holds :read!, :sync! (repo, branch,
  workflow id -> tik.bridge-sync/sync-streaks! outcomes), :rate-of (owner
  -> the last tik.forge/rate its token reported), :now, :cursor-file,
  :fingerprint (tik.github-actions/fingerprint), :since (the lookback's
  start) and the tally functions :bump and :report, plus :print-outcome.
  `acfg` is tik.github-actions/config of the `:actions` block.

  GitHub is read at most once per :min-interval. Targets are read in
  tik.github-actions/order. Once an owner's token reports fewer than
  :reserve requests left, or GitHub refuses one for its rate limit, that
  owner's remaining targets are deferred: each is printed and counted,
  the shortfall is reported as one error, and their cursor entries stay
  as they were, so the next sweep reads them first. A target that fails
  is reported and loses its cursor entry, so the next sweep reads it in
  full. The cursor is written even when the sweep throws."
  [targets {:keys [now cursor-file fingerprint since bump report rate-of] :as env} acfg]
  (let [t0 ^Instant (now)
        {:keys [swept-at repos]} (ga/from-edn (cursor/read-cursor cursor-file
                                                                  "reading every repository in full")
                                              fingerprint)
        units (for [{:keys [repo branches]} targets, b branches] {:repo repo :branch b})]
    (if (pulls/rested? swept-at t0 (:min-interval acfg))
      (do (bump :rested)
          (println (str "actions: GitHub was last read at " swept-at
                        ", within :min-interval " (:min-interval acfg) "; nothing read")))
      (let [state (atom {:repos (ga/prune repos units) :stopped {}})]
        (try
          (doseq [{:keys [repo branch] :as unit} (ga/order units repos)
                  :let [owner (gh/owner-of repo)
                        k (ga/target-key repo branch)]]
            (when-not (get-in @state [:stopped owner])
              (when (ga/low? (rate-of owner) (:reserve acfg))
                (swap! state assoc-in [:stopped owner]
                       (str "the token of " owner " has " (:remaining (rate-of owner))
                            " requests left, below :reserve " (:reserve acfg)))))
            (if-let [why (get-in @state [:stopped owner])]
              (defer! bump unit why)
              (let [result (try
                             (sync-target! env unit (ga/etag->send (get repos k) t0 (:max-age acfg))
                                           since)
                             (catch Exception e
                               (report (str repo "@" branch) e)
                               (when (:rate-limited? (ex-data e))
                                 (swap! state assoc-in [:stopped owner]
                                        (str "GitHub refused " owner "'s token for its rate limit")))
                               {:outcome :failed}))]
                (swap! state update :repos ga/record k result (now)))))
          (doseq [[owner why] (sort (:stopped @state))]
            (report (str "actions sweep of " owner)
                    (ex-info (str why "; its remaining repositories are deferred to the next sweep")
                             {})))
          (finally
            (cursor/write-cursor! cursor-file (ga/to-edn fingerprint t0 (:repos @state)))))))))
