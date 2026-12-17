;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.main.server
  "The AOT entry point of tik-server (ADR 0048), whose verbs are
  tik.server's. It closes the dynamic seams those verbs reach via
  requiring-resolve, as tik.main.cli does for the CLI, because GraalVM's
  closed world needs every namespace on the table at build time."
  (:require [briko.composite.bc]
            [briko.http]
            [briko.json]
            [cheshire.core]
            [cheshire.factory]
            [tik.cache-row]
            [tik.cli-core :refer [process-exit!]]
            [tik.http-jetty]
            [tik.self :as self]
            [tik.server :as server]
            [tik.store.sqlite-jdbc]
            [tik.sync-server])
  (:gen-class))

(defn -main
  "Run one server verb and exit, except serve, whose HTTP threads keep the
  process alive."
  [& args]
  (self/verify-cli-build!)
  (server/run (vec args))
  ;; the HTTP front end's threads (serve) are non-daemon
  (if (= "serve" (first args)) (flush) (process-exit! 0)))
