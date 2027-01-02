;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.probe-record
  "What the last probe of a ticket read: one small file per ticket, per
  actor that signs for the probe and per role it reclaims facts for, under
  $XDG_STATE_HOME/tik/probed/<store>/<actor and role>/<ticket>.edn. It
  holds a digest of the event ids of the log the probe ran on, its own
  facts included.

  Everything that probes on its own accord compares the digest with the
  log as it stands: equal means no event came after that probe. So
  `bridge github` and the change-driven pipelines of `tik-server backend`
  leave alone what the other has just probed, and a probe's own facts make
  no ticket due.

  A record is an operational cursor and never evidence (ADR 0013): it
  decides when a probe runs, no derivation reads it, and losing one costs
  one probe. It sits outside the store, and outside the cursor of any one
  source, because those drop the tickets they do not watch. A leaf that
  both the CLI and tik-server link."
  (:require [briko.edn :as edn]
            [briko.fs :as bfs]
            [briko.paths :as paths]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical])
  (:import (java.io File)))

(defn events-digest
  "The content address of a set of event ids, whatever their order or
  repetition. It is taken over every event of a ticket's log, credited or
  not, so it changes exactly when the log gains an event. The newest
  event would miss one synced in with an older :at, and the heads would
  miss a parent stored after its child."
  [ids]
  (canonical/sha256-hex (str/join "\n" (sort (distinct ids)))))

(defn directory
  "Where the records of the store at `root` lie for probes that `actor`
  signs and that reclaim for the role keyword `role`, or nil. Both are
  named by a hash: the store's canonical path and an actor's name may hold
  characters no file name takes."
  ^File [root actor role]
  (let [canon (str (.getCanonicalFile (io/file (str root))))
        short-hash #(subs (canonical/sha256-hex %) 0 16)]
    (io/file (paths/state-home) "tik" "probed" (short-hash canon)
             (short-hash (pr-str [(str actor) role])))))

(defn- record-file
  ^File [root actor role ticket]
  (io/file (directory root actor role) (str ticket ".edn")))

(defn probed-digest
  "The digest recorded for `ticket`, or nil without a record. A record
  that does not read as one counts as none."
  [root actor role ticket]
  (let [f (record-file root actor role ticket)]
    (when (.isFile f)
      (let [m (try (canonical/parse (slurp f)) (catch Exception _ nil))]
        (when (and (map? m) (= 1 (:tik/probed m)) (string? (:events m)))
          (:events m))))))

(defn record!
  "Keep `digest` for `ticket`, replacing the record in one step, so a
  crash leaves the old one or the new one."
  [root actor role ticket digest]
  (let [f (record-file root actor role ticket)]
    (.mkdirs (.getParentFile f))
    (bfs/atomic-write! (str f) (edn/write-string {:tik/probed 1 :events digest}))))

(defn- baseline-file
  ^File [root actor role]
  (io/file (directory root actor role) "baseline"))

(defn baseline?
  "Did `baseline!` run for these records?"
  [root actor role]
  (.isFile (baseline-file root actor role)))

(defn baseline!
  "Note that every ticket there was had its record written, so a ticket
  without one is new from here on."
  [root actor role]
  (let [f (baseline-file root actor role)]
    (.mkdirs (.getParentFile f))
    (bfs/atomic-write! (str f) "")))

(defn prune!
  "Remove the records of every ticket for which `keep?`, a function of the
  ticket id as a string, answers false."
  [root actor role keep?]
  (doseq [^File f (.listFiles (directory root actor role))
          :let [[_ id] (re-matches #"([0-9a-f-]{36})\.edn" (.getName f))]
          :when (and id (not (keep? id)))]
    (.delete f)))
