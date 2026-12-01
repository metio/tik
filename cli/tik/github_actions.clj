;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.github-actions
  "The pure decisions of the incremental `:actions` source of `tik bridge
  github` (ADR 0046): which repositories a sweep may skip, which it reads
  first, when it stops, and what the cursor holds afterwards.

  The cursor decides when a repository is read, never what is written.
  A repository whose list of completed runs on a branch answers 304 to
  the ETag of the last sweep that synced it has the same runs it had
  then, so syncing it again would append nothing. Every other answer, and
  every repository without a usable cursor entry, is synced exactly as a
  sweep without a cursor syncs it, so the events stay a pure function of
  GitHub's history."
  (:require [clojure.string :as str]
            [tik.canonical :as canonical])
  (:import (java.time Duration Instant)))

(def defaults
  "The settings of an `:actions` block that shape the incremental sweep.
  :max-age P1D reads every repository in full at least once a day, so a
  change the run listing does not show (a re-run beyond its first page)
  waits a day at most. :reserve 1000 stops a sweep while a fifth of
  GitHub's 5000 requests an hour remain for the agents that share the
  token. :min-interval PT1M is the floor the :pulls source keeps too."
  {:max-age "P1D"
   :reserve 1000
   :min-interval "PT1M"})

(def floor-interval
  "The shortest :min-interval an `:actions` block may set."
  (Duration/ofMinutes 1))

(def ^:private max-etag-chars
  "The longest ETag kept in the cursor. GitHub's are a quoted SHA-256 in
  hex, 66 characters."
  256)

(defn config
  "The settings of the `:actions` block `acfg`, defaults filled in and
  durations parsed. A :max-age or :min-interval that is not an ISO-8601
  duration, a :min-interval below `floor-interval`, a :max-age that is
  not positive and a :reserve that is not a non-negative integer throw."
  [acfg]
  (let [a (merge defaults acfg)
        duration (fn [k]
                   (try (Duration/parse (str (get a k)))
                        (catch Exception _
                          (throw (ex-info (str ":actions " k " is not an ISO-8601 duration: "
                                               (pr-str (get a k)))
                                          {:reason :actions/config})))))
        ^Duration max-age (duration :max-age)
        interval (duration :min-interval)]
    (when-not (and (int? (:reserve a)) (<= 0 (long (:reserve a))))
      (throw (ex-info (str ":actions :reserve must be a non-negative integer, not "
                           (pr-str (:reserve a)))
                      {:reason :actions/config})))
    (when-not (pos? (.toMillis max-age))
      (throw (ex-info ":actions :max-age must be positive" {:reason :actions/config})))
    (when (neg? (compare interval floor-interval))
      (throw (ex-info (str ":actions :min-interval " (:min-interval a) " is below PT1M;"
                           " the source reads GitHub at most once a minute")
                      {:reason :actions/config})))
    (assoc a :max-age max-age :min-interval interval)))

(defn fingerprint
  "A hash of everything that shapes the events a sync writes: the
  process and its definition, the bridge actor, the conclusion sets, the
  lookback and the history depth. A cursor written under another
  fingerprint is ignored, so a changed setting reads every repository
  again instead of trusting answers judged under the old one."
  [{:keys [process version process-hash actor]} acfg]
  (canonical/sha256-hex
   (pr-str (into (sorted-map)
                 {:process (str process) :version version :process-hash process-hash
                  :actor actor
                  :failing (vec (sort (:failing acfg))) :green (vec (sort (:green acfg)))
                  :lookback (str (or (:lookback acfg) "P14D"))
                  :max-pages (or (:max-pages acfg) 5)}))))

(defn target-key
  "The cursor key of one repository and branch."
  [repo branch]
  (str repo "@" branch))

(defn- instant
  "`s` as an Instant, or nil when it is not one."
  [s]
  (try (some-> s str Instant/parse) (catch Exception _ nil)))

(defn- entry
  "A cursor entry as read back, or nil when it is unusable: a string
  ETag of at most `max-etag-chars` and a :verified-at instant, the time
  the sync it belongs to read GitHub; :checked-at is optional."
  [e]
  (when (map? e)
    (let [etag (:etag e)
          verified (instant (:verified-at e))]
      (when (and (string? etag) (not (str/blank? etag))
                 (<= (count etag) max-etag-chars) verified)
        (cond-> {:etag etag :verified-at verified}
          (instant (:checked-at e)) (assoc :checked-at (instant (:checked-at e))))))))

(defn from-edn
  "The cursor `c` (EDN as written by `to-edn`, or nil) as {:swept-at
  Instant-or-nil :repos {key entry}}. A cursor of another version is
  empty; one of another `fp` keeps only :swept-at; an unusable entry is
  dropped, so only that repository is read in full."
  [c fp]
  (let [ok? (= 1 (:tik/actions-cursor c))
        repos (when (and ok? (= fp (:config c)) (map? (:repos c)))
                (into {} (for [[k e] (:repos c)
                               :let [e (entry e)]
                               :when (and (string? k) e)]
                           [k e])))]
    {:swept-at (when ok? (instant (:swept-at c)))
     :repos (or repos {})}))

(defn to-edn
  "The cursor as EDN: instants as strings, entries sorted by key."
  [fp swept-at repos]
  (cond-> {:tik/actions-cursor 1
           :config fp
           :repos (into (sorted-map)
                        (for [[k e] repos]
                          [k (cond-> {:etag (:etag e) :verified-at (str (:verified-at e))}
                               (:checked-at e) (assoc :checked-at (str (:checked-at e))))]))}
    swept-at (assoc :swept-at (str swept-at))))

(defn etag->send
  "The ETag a sweep at `now` sends for the cursor entry `e`, or nil to
  read the repository in full: no entry, an entry verified :max-age or
  longer ago, and one verified after `now` (a clock set back) are read
  in full."
  [e ^Instant now ^Duration max-age]
  (when-let [^Instant v (:verified-at e)]
    (when (and (not (.isAfter v now))
               (.isBefore now (.plus v max-age)))
      (:etag e))))

(defn order
  "`targets` ({:repo :branch}) in the order a sweep reads them: never
  checked first, then the longest unchecked, then by key. A sweep that
  stops early therefore leaves the repositories it reached last for
  the front of the next one, and none waits behind the others for good."
  [targets repos]
  (sort-by (fn [{:keys [repo branch]}]
             (let [k (target-key repo branch)
                   ^Instant c (get-in repos [k :checked-at])]
               [(if c 1 0) (if c (.toEpochMilli c) 0) k]))
           targets))

(defn record
  "`repos` after one target's `result` at `now`:
    {:outcome :unchanged}        a 304: the entry stays, checked now;
    {:outcome :synced :etag e}   a full sync without an error or an
                                 unknown streak start: the new ETag,
                                 verified and checked now, or no entry
                                 when GitHub sent none;
    {:outcome :failed}           no entry, so the next sweep reads the
                                 repository in full."
  [repos k {:keys [outcome etag]} ^Instant now]
  (case outcome
    :unchanged (if (contains? repos k) (assoc-in repos [k :checked-at] now) repos)
    :synced (if (and (string? etag) (<= (count etag) max-etag-chars))
              (assoc repos k {:etag etag :verified-at now :checked-at now})
              (dissoc repos k))
    :failed (dissoc repos k)))

(defn prune
  "`repos` without the entries of targets a sweep no longer has, such as
  a deleted, archived or excluded repository."
  [repos targets]
  (select-keys repos (map (fn [{:keys [repo branch]}] (target-key repo branch)) targets)))

(defn low?
  "Has the primary rate limit fallen below `reserve`, by the last
  answer's `rate` ({:remaining n}, possibly empty)?"
  [rate reserve]
  (boolean (when-let [r (:remaining rate)] (< (long r) (long reserve)))))
