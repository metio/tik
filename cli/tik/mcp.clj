;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.mcp
  "An MCP server over stdio, and over HTTP inside `tik serve`: the process
  definition as the agent's authorization boundary, spoken in the Model
  Context Protocol.

  Tools: tik_board, tik_explain, tik_actions, tik_new, tik_assert,
  tik_attest. tik_new mints only under a definition somebody other than
  the agent published, and takes the ticket's repository as an argument:
  the server's working directory says nothing about the ticket, so it is
  never read.
  tik_assert/tik_attest are GATED — an action outside what the frontier
  admits for the agent's actor is refused with the admissible set, so
  boundary enforcement never depends on the prompt (H7's kill criterion
  says exactly that). The agent's actor comes from TIK_ACTOR; with
  TIK_KEY set every accepted action lands as a signed event — the
  accountability trail is the ticket itself (PLAN §12/§13).

  Prompts: work-ticket, which hands the agent a ticket's frontier as tik
  explain derives it and the runbook of its first frontier stage that
  names one, with completion over the ids of the open tickets.

  Resources: the agent skill in the repository's `skills/` tree, served
  through the Skills extension (skills/list, skills/get, and
  resources/read under skill://), with a manifest signed by TIK_KEY; see
  tik.skills. A client without the extension sees the same files as
  ordinary resources, and the server instructions name the SKILL.md URI.

  briko answers the protocol: both eras of it (the legacy initialize
  handshake, and the modern revisions whose every request carries its
  version and capabilities in `_meta`), logging, and the legacy sessions,
  which over HTTP are minted on initialize and named in Mcp-Session-Id. A tool
  call's refusal, and the warnings a successful call printed, also reach
  the client as log messages.

  Run: TIK_ROOT=… TIK_ACTOR=agent-x TIK_KEY=… tik mcp
  (or `bb mcp` from the dev shell — the same loop on either runtime), or
  `tik serve --mcp-token-file F` for one shared server on /mcp."
  (:require [briko.fs :as bfs]
            [briko.json :as json]
            [briko.loopback :as loopback]
            [briko.mcp :as mcp]
            [briko.mcp.completion :as completion]
            [briko.mcp.http :as http]
            [briko.mcp.logging :as logging]
            [briko.mcp.prompts :as prompts]
            [briko.mcp.session :as session]
            [briko.mcp.stdio :as stdio]
            [briko.skill-catalog :as catalog]
            [clojure.string :as str]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.context :as context]
            [tik.skills :as skills])
  (:import (java.nio.file Files LinkOption Path Paths)))

;; A message is read within 1 MiB: every tool call writes at most one
;; event, and tik.api refuses to read an event over 1 MiB. briko.mcp reads
;; it through briko.json, so a message naming a key twice is refused and
;; the server never acts on one of two readings of it, and writes every
;; response with each hidden code point escaped, so tool output reaches
;; the agent without invisible or reordering characters.
(def max-message-bytes
  "The longest JSON-RPC message read, in UTF-8 bytes, on stdio and /mcp."
  (* 1024 1024))

(def ^:private max-runbook-bytes
  "The longest runbook the work-ticket prompt embeds."
  (* 256 1024))

;; ------------------------------------------------------------ the CLI

(def ^:private cli-lock
  "Held around every in-process CLI run: the CLI was written for one
  invocation per process, so two runs never overlap."
  (Object.))

(defn run-cli
  "Runs a tik CLI invocation IN-PROCESS (cli/run-argv), one at a time:
  the same dispatch the binary uses, output captured, exit trapped — no
  subprocess, so an MCP tool call costs a function call, not a fresh
  babashka startup. Returns {:exit :out :err}."
  [argv]
  (locking cli-lock (cli/run-argv (mapv str argv))))

(defn- in-store
  "`f` called inside the store context `ctx`, or as it is without one. A
  request runs on a thread of its own, which inherits no binding, so a
  store's server names its store explicitly."
  [ctx f]
  (if ctx (context/with-store ctx (f)) (f)))

;; ------------------------------------------------------------ the tools

(def ^:private read-only {:readOnlyHint true})

(def ^:private writes {:readOnlyHint false :destructiveHint false :idempotentHint false})

(def ^:private tool-defs
  [{:name "tik_board"
    :description "All open tickets with derived stages (JSON)."
    :annotations read-only
    :inputSchema {:type "object" :properties {}}}
   {:name "tik_explain"
    :description "What evidence a ticket is missing, per frontier stage (JSON, ADR 0016 contract)."
    :annotations read-only
    :inputSchema {:type "object"
                  :properties {:ticket {:type "string"}}
                  :required ["ticket"]}}
   {:name "tik_actions"
    :description "The actions the frontier admits for THIS agent on a ticket — the authorization boundary, derived."
    :annotations read-only
    :inputSchema {:type "object"
                  :properties {:ticket {:type "string"}}
                  :required ["ticket"]}}
   {:name "tik_new"
    :description "Mint a ticket of a process, signed as this agent. Refused unless the process definition is published (signed) by somebody other than this agent. Name the git repository directly below the store that the work happens in as repo; omit it for work without one. Returns the new id, the context facts it inherited and similar open tickets (JSON)."
    :annotations writes
    :inputSchema {:type "object"
                  :properties {:process {:type "string"}
                               :title {:type "string"}
                               :repo {:type "string"}}
                  :required ["process" "title"]}}
   {:name "tik_assert"
    :description "Assert a fact (dotted key, EDN value). Refused unless the frontier admits it for this agent."
    :annotations writes
    :inputSchema {:type "object"
                  :properties {:ticket {:type "string"}
                               :key {:type "string"}
                               :value {:type "string"}}
                  :required ["ticket" "key" "value"]}}
   {:name "tik_attest"
    :description "Record an attestation claim (EDN). Refused unless admitted."
    :annotations writes
    :inputSchema {:type "object"
                  :properties {:ticket {:type "string"}
                               :claim {:type "string"}}
                  :required ["ticket" "claim"]}}])

(def ^:private required-arguments
  "Each tool's required arguments, from its input schema."
  (into {} (map (fn [t] [(:name t) (get-in t [:inputSchema :required])])) tool-defs))

(defn- actor
  "The actor the agent acts as: TIK_ACTOR, `agent` without one."
  []
  (or (context/env "TIK_ACTOR") "agent"))

;; every tool speaks JSON: an MCP client is a JSON transport, so the tool
;; payload is JSON too (--format json), not tik's native EDN.
;;
;; The agent's text never reaches the flag parser: flag values travel as
;; --flag=value, which is split once and never re-read, and positionals
;; follow a lone --, after which nothing is a flag. Otherwise a title of
;; "--edn" or a ticket argument of "--key=…" would be read as an option.
(defn tool-argv
  "The CLI invocation of tool `tool-name` with `args` (string keys, as
  briko checked them against the input schema) for the agent
  `actor-name`, or {:refused message} when a required argument is blank:
  it would reach the CLI as an empty placeholder."
  [tool-name {:strs [ticket key value claim process title repo] :as args} actor-name]
  (let [as-agent (fn [& flags] (concat flags [(str "--actor=" actor-name) "--format=json"]))]
    (if-let [blank (seq (filter #(str/blank? (get args %)) (required-arguments tool-name)))]
      {:refused (str "missing required argument(s): " (str/join ", " blank))}
      (case tool-name
        "tik_new" (concat ["new"]
                          (as-agent (str "--title=" title)
                                    (if (str/blank? repo) "--no-repo" (str "--repo=" repo))
                                    "--published-only")
                          ["--" process])
        "tik_board" ["ls" "--format=json"]
        "tik_explain" ["explain" "--format=json" "--" ticket]
        "tik_actions" (concat ["agent"] (as-agent) ["--" "actions" ticket])
        "tik_assert" (concat ["agent"] (as-agent) ["--" "set" ticket (str key "=" value)])
        "tik_attest" (concat ["agent"] (as-agent) ["--" "attest" ticket claim])))))

(defn- tool-call
  "The briko.mcp :call of the tool `tool-name`: the CLI's output as
  text, a refusal or a failed run as a tool error. A refusal is also
  logged at warning, and what a successful run printed on stderr at
  notice."
  [tool-name {:keys [run ctx]}]
  (fn [args request]
    (let [argv (in-store ctx #(tool-argv tool-name args (actor)))
          {:keys [exit out err]} (if (map? argv)
                                   {:exit 1 :out "" :err (:refused argv)}
                                   (in-store ctx #(run argv)))
          failed? (not (zero? exit))
          text (if failed? (str out err) out)]
      (cond
        failed? (logging/log! request "warning" {:tool tool-name :refused text} {:logger "tik"})
        (not (str/blank? err)) (logging/log! request "notice" {:tool tool-name :stderr err} {:logger "tik"}))
      {:text text :error? failed?})))

;; ------------------------------------------------------------ the prompt

(defn read-runbook
  "The text of the runbook `hint` names below the store root `root`, or
  nil when it names no regular file there within max-runbook-bytes. A
  hint leading outside the root, through a symbolic link or to one names
  nothing."
  [root hint]
  (try
    (let [^Path p (Paths/get (bfs/resolve-within root hint) (make-array String 0))]
      (when (and (Files/isRegularFile p (into-array [LinkOption/NOFOLLOW_LINKS]))
                 (<= (Files/size p) max-runbook-bytes))
        (String. (Files/readAllBytes p) "UTF-8")))
    (catch clojure.lang.ExceptionInfo _ nil)))

(defn- cli-json
  "The JSON value a successful CLI run printed, or the -32602 refusal
  naming what the CLI said."
  [{:keys [exit out err]} what]
  (if (zero? exit)
    (json/parse-string out)
    (mcp/rpc-error! mcp/invalid-params (str what ": " (str/trim (str out err))))))

(defn work-ticket-text
  "The work-ticket prompt for ticket `id`: its frontier as tik explain
  derives it (`frontier`, parsed JSON) and the runbook of its first
  stage that names one, read with `runbook` (hint -> text or nil)."
  [id frontier runbook]
  (let [{:strs [stage hint]} (first (filter #(get % "hint") frontier))
        text (when hint (runbook hint))]
    (str "Work tik ticket " id ".\n\n"
         "The stages it can reach next and the evidence each still misses (tik_explain):\n\n"
         (json/write-string frontier) "\n\n"
         (cond
           text (str "The runbook of stage " stage " (" hint "):\n\n" text "\n\n")
           hint (str "The runbook of stage " stage " is " hint ", which this server cannot read.\n\n")
           :else "No stage names a runbook.\n\n")
         "Check what you may record with tik_actions, record each fact with tik_assert, "
         "and call tik_explain again after each one: the derivation, not this text, says what is missing.")))

(defn- work-ticket
  "The work-ticket prompt definition over the CLI runner `run`, reading
  runbooks below the store root of `ctx` with `runbook`."
  [{:keys [run ctx runbook]}]
  {:name "work-ticket"
   :title "Work a tik ticket"
   :description "The evidence a ticket still misses for each stage it can reach next, and the runbook of the first of them."
   :arguments [{:name "ticket" :description "The ticket id, or a prefix naming one ticket" :required true}]
   :get (fn [{:strs [ticket]} _]
          (when (str/blank? ticket) (mcp/rpc-error! mcp/invalid-params "work-ticket needs a ticket"))
          (let [frontier (cli-json (in-store ctx #(run ["explain" "--format=json" "--" ticket])) "tik explain")
                root (in-store ctx core/root)]
            {:description (str "Work tik ticket " ticket)
             :messages [{:role "user"
                         :content {:type "text"
                                   :text (work-ticket-text ticket frontier #(runbook root %))}}]}))})

(defn- open-ticket-ids
  "A completer of the work-ticket argument: the ids of the open tickets
  that start with what the user typed, in board order."
  [{:keys [run ctx]}]
  (fn [value _ _]
    (let [{:keys [exit out]} (in-store ctx #(run ["ls" "--format=json"]))]
      (if (zero? exit)
        (vec (for [{:strs [id] settled "settled?"} (json/parse-string out)
                   :when (and (string? id) (not settled) (str/starts-with? id (str value)))]
               id))
        []))))

;; ------------------------------------------------------------ the server

(def ^:private server-info {:name "tik" :version "1"})

(def ^:private instructions
  (str "tik serves its agent skill as MCP resources. Before working with a tik store, "
       "read skill://tik/SKILL.md with resources/read and resolve the files it names "
       "relative to skill://tik/. Each skill entry carries its manifest signature in "
       "_meta under " skills/meta-key "; `tik skill verify` checks it against the "
       "store's actors file. The work-ticket prompt hands you a ticket's frontier and runbook."))

(def ^:private cache-hints {:ttlMs 300000 :cacheScope "public"})

(defn- manifest-signer
  "The skill catalog's :sign: each manifest signed with the store's
  TIK_KEY as its TIK_ACTOR, read inside the store context `ctx`."
  [ctx]
  (fn [entry]
    (in-store ctx #(skills/sign-manifest entry {:key (context/env "TIK_KEY") :actor (actor)}))))

(defn options
  "The options of `server` and the transports, the real implementation
  of each: the in-process CLI, the store's manifest signer, runbooks
  read from disk, the skill catalog of this build, a fresh session
  registry and a log limiter. `ctx` is the store context a multi-store
  backend serves, nil otherwise.

  There is no in-flight registry, so requests run one after another and
  none can be cancelled. Every CLI run holds one lock, so running
  requests side by side would gain nothing. And briko.mcp.inflight frees
  a request before its answer is written, so briko.mcp.stdio/serve,
  which waits for the registry to empty once its input ends, can return
  before the last answer is out: a client that pipes its requests and
  closes stdin loses it."
  [ctx]
  {:ctx ctx
   :run run-cli
   :sign (manifest-signer ctx)
   :runbook read-runbook
   :catalog skills/catalog
   :sessions (session/registry)
   :limiter (logging/limiter)})

(defn server
  "The briko.mcp server of one store: the tools, the work-ticket prompt
  and its completion, the skill catalog and logging.
  `opts` (see `options`): :run, argv -> {:exit :out :err}; :sign, a
  manifest entry -> its _meta value; :runbook, (root hint) -> text or
  nil; :catalog, a briko.skill-catalog catalog; :ctx, the store context
  or nil; :sessions and :limiter, the session registry and the log
  limiter, each optional."
  [{:keys [catalog sign sessions limiter] :as opts}]
  (mcp/server
   {:server-info server-info
    :instructions instructions
    :cache cache-hints
    :features [(mcp/tools (mapv #(assoc % :call (tool-call (:name %) opts)) tool-defs))
                       (prompts/feature [(work-ticket opts)])
                       (completion/feature {:prompts {"work-ticket" {"ticket" (open-ticket-ids opts)}}})
                       (catalog/feature catalog {:sign sign})
               (logging/feature (cond-> {} sessions (assoc :sessions sessions) limiter (assoc :limiter limiter)))]}))

(defn serve-stdio
  "Answers one JSON-RPC message per line of the port's input until it
  ends (see briko.mcp.stdio/serve), and the connection is one legacy
  session. `opts` as `options` returns them, plus :port, the stdio port
  (the process's stdin and stdout unless given). Requests run one after
  another, in the order they arrived (see `options`)."
  [{:keys [sessions port] :as opts}]
  (stdio/serve (server opts) (cond-> {:max-message-bytes max-message-bytes :sessions sessions}
                               port (assoc :port port))))

;; ------------------------------------------------------------ over HTTP

(defn- own-origin?
  "Whether `origin` is this server's own on `port`."
  [port origin]
  (contains? #{(str "http://127.0.0.1:" port) (str "http://localhost:" port)} origin))

(defn guard
  "The guard of /mcp: a request carrying an Origin other than the
  server's own is refused with 403, so a web page cannot drive the
  server through DNS rebinding, and one without the bearer `token` with
  401. The calls write as TIK_ACTOR, so the token is what stands between
  anything that can reach the port and that actor's signature."
  [token port]
  (fn [{:keys [headers] :as request}]
    (let [origin (get headers "origin")]
      (if (and origin (not (own-origin? port origin)))
        (:origin loopback/refusals)
        (loopback/bearer-refusal token request)))))

(defn whole-responder
  "A briko.mcp.http/Responder that answers in one piece, for a ring
  server that takes a response map, delivered to the promise `result`:
  a stream of events becomes one text/event-stream body, the
  notifications of the request and then its response."
  [result]
  (let [events (StringBuilder.)
        headers (volatile! nil)]
    (reify http/Responder
      (respond! [_ response] (deliver result response))
      (open-stream! [_ hs] (vreset! headers hs))
      (send-event! [_ data] (.append events (str "data: " data "\n\n")) true)
      (close-stream! [_] (deliver result {:status 200 :headers @headers :body (str events)})))))

(defn http-endpoint
  "The ring handler of /mcp for one store: MCP's Streamable HTTP
  transport through briko.mcp.http/serve!, each request answered whole
  (see `whole-responder`) on the thread that called the handler.
  `token` is the bearer token, refused unless
  it is an RFC 6750 token of at least 32 characters, `port` the port
  served, and `ctx` the store context of a multi-store backend, nil
  otherwise. `overrides` replaces any of `options`, for tests."
  ([cfg] (http-endpoint cfg nil))
  ([{:keys [token port ctx]} overrides]
   (let [token (loopback/token token)
         {:keys [sessions] :as opts} (merge (options ctx) overrides)
         srv (server opts)
         serve-opts {:guard (guard token port)
                     :max-message-bytes max-message-bytes
                     :sessions sessions}]
     (fn [{:keys [request-method headers body]}]
       (let [result (promise)]
         (http/serve! srv {:method request-method :headers headers :body body}
                      (whole-responder result) serve-opts)
         @result)))))

(defn reader-port
  "A briko.mcp.stdio port reading the java.io.Reader `in` and writing
  each line to the java.io.Writer `out`, flushed. The text is read as
  chars and handed on as UTF-8, a surrogate pair never split across two
  reads, so a buffer of at least 8 bytes always holds what one read
  takes."
  [^java.io.Reader in ^java.io.Writer out]
  (reify stdio/Port
    (read-bytes [_ buf]
      (let [^bytes buf buf
            chars (char-array (max 1 (dec (quot (alength buf) 4))))
            n (.read in chars)]
        (if (neg? n)
          -1
          (let [last-char (aget chars (dec n))
                extra (when (Character/isHighSurrogate last-char)
                        (let [c (.read in)] (when-not (neg? c) (char c))))
                text (cond-> (String. chars 0 (int n)) extra (str extra))
                ^bytes encoded (.getBytes ^String text java.nio.charset.StandardCharsets/UTF_8)]
            (System/arraycopy encoded 0 buf 0 (alength encoded))
            (alength encoded)))))
    (write-line [_ line]
      (.write out (str line "\n"))
      (.flush out))))

(defn -main
  "tik mcp: the MCP server over stdio for the store TIK_ROOT names or
  discovery finds, reading *in* and writing *out*, so a caller that
  binds them, such as tik.cli/run-argv capturing the output, talks to
  the same loop the binary runs."
  [& _]
  (serve-stdio (assoc (options nil) :port (reader-port *in* *out*))))
