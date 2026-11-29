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
  the client as log messages. Over stdio, `notifications/cancelled`
  cancels a request that has not begun its CLI run (see `run-cli`); /mcp
  cancels nothing (see `http-endpoint`).

  Run: TIK_ROOT=… TIK_ACTOR=agent-x TIK_KEY=… tik mcp
  (or `bb mcp` from the dev shell — the same loop on either runtime), or
  `tik serve --mcp-token-file F` for one shared server on /mcp."
  (:require [briko.fs :as bfs]
            [briko.json :as json]
            [briko.loopback :as loopback]
            [briko.mcp :as mcp]
            [briko.mcp.completion :as completion]
            [briko.mcp.http :as http]
            [briko.mcp.inflight :as inflight]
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
  (:import (java.nio.file Files LinkOption Path Paths)
           (java.util.concurrent TimeUnit)
           (java.util.concurrent.locks ReentrantLock)))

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

(def ^:private ^ReentrantLock cli-lock
  "Held around every in-process CLI run: the CLI was written for one
  invocation per process, so two runs never overlap. Fair, so waiting
  requests take it in the order they began to wait."
  (ReentrantLock. true))

(def ^:private lock-poll-ms
  "How long a waiting run blocks on the lock before it checks again
  whether its request was cancelled."
  50)

(defn run-locked
  "Runs `argv` with `cli` (argv -> {:exit :out :err}) while holding
  `lock`, a java.util.concurrent.locks.Lock. Returns what `cli`
  returned, or :cancelled when `cancelled?` (a function of no arguments)
  held at one of the two safe points before the run began: while the
  run waited for the lock, checked every lock-poll-ms, and once it held
  the lock, just before `cli` starts.

  A run that has begun is never interrupted, so a write either lands
  whole or never starts: the CLI checks the frontier and appends its
  event as one step, which a cancellation inside it would cut in two.
  The second check runs under the lock, so no other run can begin
  between it and the start of this one."
  [^java.util.concurrent.locks.Lock lock cli argv cancelled?]
  (loop []
    (cond
      (cancelled?) :cancelled
      (.tryLock lock lock-poll-ms TimeUnit/MILLISECONDS)
      (try
        (if (cancelled?) :cancelled (cli argv))
        (finally (.unlock lock)))
      :else (recur))))

(defn run-cli
  "Runs a tik CLI invocation IN-PROCESS (cli/run-argv), one at a time
  under cli-lock: the same dispatch the binary uses, output captured,
  exit trapped — no subprocess, so an MCP tool call costs a function
  call, not a fresh babashka startup. Returns {:exit :out :err}, or
  :cancelled when `cancelled?` (never true unless given) held before
  the run began (see `run-locked`)."
  ([argv] (run-cli argv (constantly false)))
  ([argv cancelled?]
   (run-locked cli-lock #(cli/run-argv (mapv str %)) argv cancelled?)))

(defn- in-store
  "`f` called inside the store context `ctx`, or as it is without one. A
  request runs on a thread of its own, which inherits no binding, so a
  store's server names its store explicitly."
  [ctx f]
  (if ctx (context/with-store ctx (f)) (f)))

(defn- run-for
  "Runs `argv` with the runner `run` for the briko.mcp request
  `request`, inside the store context `ctx`: :cancelled once the request
  is cancelled before the run began (see `run-cli`)."
  [run ctx request argv]
  (in-store ctx #(run argv (fn [] (mcp/cancelled? request)))))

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
  notice. A request cancelled before its run began runs nothing and
  returns a tool error, which briko drops: a cancelled request is
  answered nothing."
  [tool-name {:keys [run ctx]}]
  (fn [args request]
    (let [argv (in-store ctx #(tool-argv tool-name args (actor)))
          result (if (map? argv)
                   {:exit 1 :out "" :err (:refused argv)}
                   (run-for run ctx request argv))]
      (if (= :cancelled result)
        {:text "cancelled before it ran" :error? true}
        (let [{:keys [exit out err]} result
              failed? (not (zero? exit))
              text (if failed? (str out err) out)]
          (cond
            failed? (logging/log! request "warning" {:tool tool-name :refused text} {:logger "tik"})
            (not (str/blank? err)) (logging/log! request "notice" {:tool tool-name :stderr err} {:logger "tik"}))
          {:text text :error? failed?})))))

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
  "The JSON value a successful CLI run `result` printed, the -32602
  refusal naming what the CLI said, or a -32603 error for a run
  cancelled before it began, which briko drops unanswered."
  [result what]
  (when (= :cancelled result)
    (mcp/rpc-error! mcp/internal-error (str what ": cancelled before it ran")))
  (let [{:keys [exit out err]} result]
    (if (zero? exit)
      (json/parse-string out)
      (mcp/rpc-error! mcp/invalid-params (str what ": " (str/trim (str out err)))))))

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
   :get (fn [{:strs [ticket]} request]
          (when (str/blank? ticket) (mcp/rpc-error! mcp/invalid-params "work-ticket needs a ticket"))
          (let [frontier (cli-json (run-for run ctx request ["explain" "--format=json" "--" ticket]) "tik explain")
                root (in-store ctx core/root)]
            {:description (str "Work tik ticket " ticket)
             :messages [{:role "user"
                         :content {:type "text"
                                   :text (work-ticket-text ticket frontier #(runbook root %))}}]}))})

(defn- open-ticket-ids
  "A completer of the work-ticket argument: the ids of the open tickets
  that start with what the user typed, in board order; none when the
  board cannot be read or the request was cancelled before the run."
  [{:keys [run ctx]}]
  (fn [value _ request]
    (let [result (run-for run ctx request ["ls" "--format=json"])]
      (if (and (map? result) (zero? (:exit result)))
        (vec (for [{:strs [id] settled "settled?"} (json/parse-string (:out result))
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
  registry, a log limiter and a fresh in-flight registry. `ctx` is the
  store context a multi-store backend serves, nil otherwise.

  With the in-flight registry each stdio request runs on a thread of
  its own, so `notifications/cancelled` reaches it while it waits for
  the CLI lock (see `run-cli`). `serve-stdio` waits for every request
  it started, each bounded by the registry's deadline, before it
  returns, so a client that pipes its requests and closes stdin still
  reads every answer.
  `http-endpoint` leaves the registry out (see there)."
  [ctx]
  {:ctx ctx
   :run run-cli
   :sign (manifest-signer ctx)
   :runbook read-runbook
   :catalog skills/catalog
   :sessions (session/registry)
   :limiter (logging/limiter)
   :inflight (inflight/registry)})

(defn server
  "The briko.mcp server of one store: the tools, the work-ticket prompt
  and its completion, the skill catalog, logging and, with an in-flight
  registry, cancellation.
  `opts` (see `options`): :run, (argv cancelled?) -> {:exit :out :err}
  or :cancelled (see `run-cli`); :sign, a manifest entry -> its _meta
  value; :runbook, (root hint) -> text or nil; :catalog, a
  briko.skill-catalog catalog; :ctx, the store context or nil;
  :sessions, :limiter and :inflight, the session registry, the log
  limiter and the in-flight registry, each optional."
  [{:keys [catalog sign sessions limiter inflight] :as opts}]
  (mcp/server
   {:server-info server-info
    :instructions instructions
    :cache cache-hints
    :features (cond-> [(mcp/tools (mapv #(assoc % :call (tool-call (:name %) opts)) tool-defs))
                       (prompts/feature [(work-ticket opts)])
                       (completion/feature {:prompts {"work-ticket" {"ticket" (open-ticket-ids opts)}}})
                       (catalog/feature catalog {:sign sign})
                       (logging/feature (cond-> {} sessions (assoc :sessions sessions) limiter (assoc :limiter limiter)))]
                inflight (conj (inflight/feature inflight)))}))

(def ^:private stdio-shutdown-ms
  "How long serve-stdio lets requests still running finish once its
  input ended: as long as the in-flight registry lets any request run,
  so a client that pipes many requests and closes stdin reads every
  answer, however long the queue behind the CLI lock."
  (:deadline-ms inflight/defaults))

(defn serve-stdio
  "Answers one JSON-RPC message per line of the port's input until it
  ends (see briko.mcp.stdio/serve), and the connection is one legacy
  session. `opts` as `options` returns them, plus :port, the stdio port
  (the process's stdin and stdout unless given), and :shutdown-ms, how
  long requests may still run once the input ended (stdio-shutdown-ms
  unless given).

  With :inflight every request runs on a thread of its own, which
  inherits no dynamic binding (a store is named through :ctx), answers
  arrive in the order requests finish, and `notifications/cancelled`
  cancels a request that has not begun its CLI run; serve returns once
  every answer is written. Without it, requests run one after another
  on this thread."
  [{:keys [sessions port inflight shutdown-ms] :as opts}]
  (stdio/serve (server opts) (cond-> {:max-message-bytes max-message-bytes :sessions sessions}
                               port (assoc :port port)
                               inflight (assoc :inflight inflight
                                               :shutdown-ms (or shutdown-ms stdio-shutdown-ms)))))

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
  otherwise. `overrides` replaces any of `options`, for tests.

  /mcp runs without an in-flight registry, so its requests cannot be
  cancelled. briko keys a running request by its legacy session and
  JSON-RPC id, and a 2026-07-28 request carries no session: every
  modern client's request 1 would share the key [nil 1], so a second
  client's request would be refused as a duplicate while the first
  runs, and one client's `notifications/cancelled` could cancel
  another's request."
  ([cfg] (http-endpoint cfg nil))
  ([{:keys [token port ctx]} overrides]
   (let [token (loopback/token token)
         {:keys [sessions] :as opts} (dissoc (merge (options ctx) overrides) :inflight)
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
