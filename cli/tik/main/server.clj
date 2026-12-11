;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.main.server
  "The AOT entry point of a server-only native image, built to measure
  what splitting the binary would gain (ADR 0048). It runs the
  long-running verbs only. tik.backend runs a single-store pipeline and
  tik.mcp every tool through tik.cli/run-argv in process, so the whole
  verb table is still reachable from here."
  (:require [briko.composite.bc]
            [briko.http]
            [briko.json]
            [cheshire.core]
            [cheshire.factory]
            [org.httpkit.server]
            [tik.backend]
            [tik.cache-row]
            [tik.cli :as cli]
            [tik.cli-core :refer [process-exit!]]
            [tik.mcp]
            [tik.notifier]
            [tik.serve]
            [tik.store.sqlite-jdbc]
            [tik.sync-server])
  (:gen-class))

(def verbs
  "The verbs this image runs."
  #{"serve" "backend" "notify" "mcp"})

(defn -main
  "Run one server verb; any other verb belongs to the tik CLI."
  [& args]
  (if-not (verbs (first args))
    (binding [*out* *err*]
      (println "usage: tik-server serve|backend|notify|mcp …")
      (process-exit! 2))
    (do (apply cli/-main args)
        ;; httpkit's thread pool (serve) is non-daemon
        (if (= "serve" (first args)) (flush) (process-exit! 0)))))
