;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bridge-cursor
  "Where a polling bridge source keeps what it has already read, outside
  the store: one EDN file per store and source under
  $XDG_STATE_HOME/tik/bridge-<bridge>. A cursor is never evidence (ADR
  0013); it only decides when a source reads its remote again, so a lost
  or unreadable cursor costs one full read and never an event."
  (:require [briko.edn :as edn]
            [briko.fs :as bfs]
            [briko.paths :as paths]
            [clojure.java.io :as io]
            [tik.args :refer [read-edn-file]]
            [tik.canonical :as canonical])
  (:import (java.io File)))

(defn cursor-file
  "The cursor of `source` (\"pulls\", \"actions\") of `bridge` (by
  default \"github\") for the store at `root`, under
  $XDG_STATE_HOME/tik/bridge-<bridge>, named by a hash of the store's
  canonical path, so two stores bridged from one account never share a
  cursor."
  (^File [root source] (cursor-file root "github" source))
  (^File [root bridge source]
   (let [canon (str (.getCanonicalFile (io/file (str root))))]
     (io/file (paths/state-home) "tik" (str "bridge-" bridge)
              (str source "-" (subs (canonical/sha256-hex canon) 0 16) ".edn")))))

(defn read-cursor
  "The EDN map kept in `f`, or nil when it is missing, unreadable or not
  a map. An unreadable cursor is reported on stderr naming `fallback`,
  what the source does instead."
  [^File f fallback]
  (when (.isFile f)
    (try (let [c (read-edn-file f)]
           (when (map? c) c))
         (catch Exception e
           (binding [*out* *err*]
             (println (str "cursor " f " unreadable, " fallback ": " (ex-message e))))
           nil))))

(defn write-cursor!
  "Write the map `m` to `f` beside itself and move it into place, so a
  crash leaves the old cursor or the new one."
  [^File f m]
  (.mkdirs (.getParentFile f))
  (bfs/atomic-write! (str f) (edn/write-string m)))
