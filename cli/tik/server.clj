;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.server
  "tik-server's verbs (ADR 0048): the ones that listen or hold
  connections for others. It never links the CLI's verb table (tik.cli):
  every write, every pipeline run and every GitHub delivery is a child
  process of the tik built from the same commit, which the server checks
  before it starts (tik.self/cli-build-problem)."
  (:require [clojure.string :as str]
            [tik.args :refer [parse-args switch-flags]]
            [tik.backend :as backend]
            [tik.build-info :as build-info]
            [tik.cli-core :refer [exit!]]
            [tik.mcp :as mcp]
            [tik.notifier :as notifier]
            [tik.rederive-service :as rederive-service]
            [tik.self :as self]
            [tik.serve :as serve]
            [tik.webhook-github :as webhook]))

(def usage
  "tik-server — the listeners of tik, built from the same commit as the tik
  CLI, which they start for every write

  tik-server serve [--port N] [--host H]         the live board over HTTP (read-only;
                   [--mcp-token-file F]          /tickets.edn, /board.edn, /explain/<id>.edn),
                   [--mcp-origin URL]            and MCP on /mcp behind a bearer token or a
                   [--surfaces http,mcp,sync]    signed connection assertion for --mcp-origin,
                                                 and the sync API of ADR 0050 below /v1/
  tik-server mcp                                 MCP over stdio: the frontier as an agent's
                                                 gated tool surface (TIK_ACTOR/TIK_KEY)
  tik-server backend [--config pipelines.edn]    the supervised server: run your pipelines as
                                                 a delegate, each a tik child; a config with
                                                 :stores serves several stores, each with its
                                                 own key, actor, board and MCP
  tik-server notify [run] [--config notify.edn]  push a HINT of every verified stage change
                    [--socket P]                 to local subscribers on a private Unix
                                                 socket (no network)
  tik-server notify watch [--store S]            subscribe: one JSON line per hint
                    [--where SEL] [--facts a,b]
  tik-server notify channel [--store S]          subscribe as a Claude Code channel
  tik-server webhook github [--config F]         GitHub workflow_run deliveries, HMAC-checked
                    [--port N] [--host H]        and synced by `tik bridge github --delivery`
  tik-server rederive [--port N] [--host H]      `tik rederive` over HTTP for any bundle
  tik-server version [--edn]                     this build: its commit and kernel digest")

(def known-flags
  "Every flag a server verb reads; any other is refused before a verb runs."
  #{"config" "edn" "facts" "help" "host" "mcp-origin" "mcp-token-file" "port"
    "socket" "store" "surfaces" "ttl" "verbose" "where" "actor"})

(def verbs
  "The verbs tik-server runs."
  ["serve" "mcp" "backend" "notify" "webhook" "rederive" "version"])

(defn- starts-tik?
  "Does `verb` with `opts` start the tik CLI, so refuse to start without a
  nameable tik of this build? MCP runs every tool as a tik child and the
  webhook syncs every delivery with one; serve's board and sync API run
  in-process, so serve starts tik only when it serves MCP. backend checks
  the CLI its config names itself."
  [verb opts]
  (case verb
    ("mcp" "webhook") true
    "serve" (contains? (serve/served-surfaces opts) "mcp")
    false))

(defn- refuse!
  "Print `message` on stderr as tik-server's and exit with `code`."
  [code message]
  (binding [*out* *err*] (println (str "tik-server: " message)))
  (exit! code))

(defn- check-flags!
  "Refuse flags no server verb reads, and valued flags given no value."
  [verb {:keys [opts]}]
  (when-let [unknown (seq (sort (remove known-flags (map name (keys opts)))))]
    (refuse! 1 (str "unknown flag(s) " (str/join ", " (map #(str "--" %) unknown))
                    " for '" verb "' — nothing ran; `tik-server help` lists every verb")))
  (when-let [bare (seq (sort (for [[k v] opts :when (and (true? v) (not (switch-flags (name k))))] (name k))))]
    (refuse! 1 (str (str/join ", " (map #(str "--" %) bare)) " need(s) a value for '" verb "' — nothing ran"))))

(defn dispatch
  "Run the server verb `verb` with `parsed` arguments."
  [verb parsed]
  (case verb
    "serve" (serve/cmd-serve parsed)
    "mcp" (mcp/-main)
    "backend" (backend/cmd-backend parsed)
    "notify" (notifier/cmd-notify parsed)
    "webhook" (webhook/cmd-webhook parsed)
    "rederive" (rederive-service/cmd-rederive-service parsed)
    "version" (build-info/cmd-version parsed)))

(defn run
  "Run tik-server with `args`: a verb this binary runs, or the usage.
  Every refusal and escape exits through exit!, as the CLI's do."
  [args]
  (let [[verb & more] args
        parsed (parse-args (vec more))]
    (cond
      (or (contains? #{nil "help" "--help" "-h"} verb) (:help (:opts parsed)))
      (do (println usage) (exit! (if verb 0 2)))

      (and (not-any? #{verb} verbs) (self/cli-verbs verb))
      (refuse! 2 (str "'" verb "' is not a server verb; the tik CLI runs it: tik " verb " …"))

      (not-any? #{verb} verbs)
      (refuse! 2 (str "'" verb "' is not a verb of tik-server or tik; tik-server runs "
                      (str/join ", " verbs) " — `tik-server help` shows each"))

      :else
      (do (check-flags! verb parsed)
          (when (starts-tik? verb (:opts parsed))
            (when-not (self/cli-command!)
              (refuse! 2 (str "refusing to start: '" verb "' runs the tik CLI and this tik-server"
                              " cannot name the tik executable; put tik beside tik-server or on PATH")))
            (when-let [problem (self/cli-build-problem)]
              (refuse! 2 (str "refusing to start: " problem))))
          (if (System/getenv "TIK_DEBUG")
            (dispatch verb parsed)
            (try
              (dispatch verb parsed)
              (catch clojure.lang.ExceptionInfo e
                (if (contains? (ex-data e) :tik.cli/exit)
                  (throw e)
                  (refuse! 1 (ex-message e))))
              (catch Throwable e
                (refuse! 1 (str "unexpected error (" (.getSimpleName (class e)) "): "
                                (or (ex-message e) "no message")
                                "\n  this is a bug in tik — TIK_DEBUG=1 shows the trace")))))))))
