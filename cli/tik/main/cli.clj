;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.main.cli
  "The AOT entry point of a CLI-only native image, built to measure what
  splitting the binary would gain (ADR 0048). It closes the same dynamic
  seams as tik.main except the long-running verbs: serve, backend,
  notify and mcp are not on the table, so the image carries neither
  http-kit's server nor the board's HTTP, WebAuthn or MCP parsing."
  (:require [briko.composite.bc]
            [briko.http]
            [briko.json]
            [cheshire.core]
            [cheshire.factory]
            [tik.cache-row]
            [tik.cli :as cli]
            [tik.cli-core :refer [process-exit!]]
            [tik.mcp-auth]
            [tik.skill-verify]
            [tik.store.sqlite-jdbc])
  (:gen-class))

(def server-verbs
  "The verbs this image refuses: each runs in tik-server."
  #{"serve" "backend" "notify" "mcp"})

(defn -main
  "Run the CLI with `args` and exit; a server verb says where it lives."
  [& args]
  (if (server-verbs (first args))
    (binding [*out* *err*]
      (println (str "tik: '" (first args) "' runs in tik-server: tik-server "
                    (first args) " …"))
      (process-exit! 2))
    (do (apply cli/-main args)
        (process-exit! 0))))
