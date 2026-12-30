;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.main
  "The AOT entry point of tik.jar, which runs every verb of both native
  binaries, tik (tik.main.cli) and tik-server (tik.main.server), in one
  JVM (ADR 0048). Its one job is closing the dynamic seams: the CLI
  reaches cheshire, the HTTP front end tik.http-jetty and the
  derivation cache's entry reader tik.cache-row, briko.json reaches
  cheshire.core and cheshire.factory, and briko.composite reaches its
  BouncyCastle backend briko.composite.bc, via requiring-resolve (so
  babashka loads them lazily from its builtins), but an AOT build needs
  every namespace on the table at build time — required here,
  resolvable there."
  (:require [briko.composite.bc]
            [briko.http]
            [briko.json]
            [cheshire.core]
            [cheshire.factory]
            [tik.backend]
            [tik.cache-row]
            [tik.bridge-pimdir]
            [tik.cli :as cli]
            [tik.cli-core :refer [process-exit!]]
            [tik.http-jetty]
            [tik.desktop-notifier]
            [tik.dispatcher]
            [tik.mcp]
            [tik.notifier]
            [tik.rederive-service]
            [tik.serve]
            [tik.skill-verify]
            [tik.store.sqlite-jdbc]
            [tik.sync-server]
            [tik.webhook-github])
  (:gen-class))

(defn -main
  "Run the CLI with `args`; every command but serve then exits the process."
  [& args]
  (apply cli/-main args)
  ;; the HTTP front end's threads (tik serve) are non-daemon; every other
  ;; command must exit when -main returns instead of hanging on it
  (if (= "serve" (first args))
    (flush)
    (process-exit! 0)))
