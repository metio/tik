;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.main.cli
  "The AOT entry point of the tik CLI (ADR 0048). It closes the dynamic
  seams the CLI reaches via requiring-resolve (cheshire, the derivation
  cache's entry reader tik.cache-row, briko.json's cheshire backend,
  briko.composite's BouncyCastle backend), because GraalVM's closed world
  needs every namespace on the table at build time. It links no listener:
  serve, backend, notify, mcp, webhook, `rederive --serve` and
  `bridge github --webhook` belong to tik-server, and for one deprecation
  period this binary runs them through it (`shim`)."
  (:require [briko.composite.bc]
            [briko.http]
            [briko.json]
            [cheshire.core]
            [cheshire.factory]
            [tik.bridge-pimdir]
            [tik.cache-row]
            [tik.cli :as cli]
            [tik.cli-core :refer [process-exit!]]
            [tik.desktop-notifier]
            [tik.mcp-auth]
            [tik.self :as self]
            [tik.skill-verify]
            [tik.store.sqlite-jdbc])
  (:import (java.util List))
  (:gen-class))

(defn shim
  "Run `form`, the tik-server form of a CLI argv (tik.self/server-form):
  say on stderr where the verb went, run tik-server with this process's
  stdin, stdout and stderr and the form's environment, stop it when this
  process is stopped, and return its exit code. Without a tik-server
  beside this tik or on PATH, say where the verb went and return 2."
  [{:keys [verb argv env]}]
  (let [cmd (self/command! :server)
        what (str "tik-server " (first argv) " …")]
    (binding [*out* *err*]
      (if-not cmd
        (do (println (str "tik: '" verb "' runs in tik-server: " what
                          " — no tik-server beside this tik or on PATH"))
            2)
        (do (println (str "tik: '" verb "' moved to tik-server; running " what
                          " (this shim goes away after the deprecation period)"))
            (flush)
            (let [pb (.inheritIO (ProcessBuilder. ^List (self/argv cmd (self/runtime-properties) argv)))
                  _ (.putAll (.environment pb) ^java.util.Map env)
                  p (.start pb)
                  hook (Thread. ^Runnable #(when (.isAlive p) (.destroy p) (.waitFor p)))]
              (.addShutdownHook (Runtime/getRuntime) hook)
              (.waitFor p)))))))

(defn -main
  "Run the CLI with `args` and exit; a server verb runs through tik-server."
  [& args]
  (if-let [form (self/server-form args)]
    (process-exit! (shim form))
    (do (apply cli/-main args)
        (process-exit! 0))))
