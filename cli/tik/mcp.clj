;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.mcp
  "An MCP server over stdio, and over HTTP inside `tik-server serve`: the process
  definition as the agent's authorization boundary, spoken in the Model
  Context Protocol.

  Tools: tik_board, tik_explain, tik_actions, tik_next, tik_new,
  tik_assert, tik_attest, tik_prepare, tik_submit. tik_explain,
  tik_actions, tik_next, tik_prepare, tik_submit and the work-ticket
  prompt answer for the connection's actor and take no actor argument:
  over /mcp with an origin configured, the actor a signed connection
  assertion proves (tik.mcp-auth, ADR 0038), otherwise the server's own
  (see `connection-actor`).
  tik_prepare and tik_submit are how an agent writes without the server
  holding its key (ADR 0038 point 3, tik.submit): prepare returns the
  bytes of the event the frontier admits for the connection's actor, the
  agent signs them, and submit stores them once the admission gate
  (tik.admit) admits them for that actor.
  tik_new mints only under a definition somebody other than the agent
  published, and takes the ticket's repository as an argument: the
  server's working directory says nothing about the ticket, so it is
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
  the client as log messages. `notifications/cancelled` cancels a
  request that has not begun its CLI run (see `run-cli`): over stdio any
  request of the connection, over /mcp a request of the legacy session
  the notification names (see `http-endpoint`).

  Run: TIK_ROOT=… TIK_ACTOR=agent-x TIK_KEY=… tik-server mcp
  (or `bb mcp` from the dev shell — the same loop on either runtime), or
  `tik-server serve --mcp-token-file F` for one shared server on /mcp."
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
            [tik.cli-core :as core]
            [tik.context :as context]
            [tik.http-front :as front]
            [tik.mcp-auth :as mcp-auth]
            [tik.self :as self]
            [tik.skills :as skills]
            [tik.store-export :as export])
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
  "Held around every CLI run, so one server's writes land one after
  another, in the order their requests began to wait (the lock is fair)."
  (ReentrantLock. true))

(def ^:private lock-poll-ms
  "How long a waiting run blocks on the lock before it checks again
  whether its request was cancelled."
  50)

(def child-deadline-ms
  "How long one CLI child may run before it is stopped. The child runs
  under cli-lock, and the request deadline of briko.mcp.inflight abandons
  a request without stopping its thread or its child, so a hung child
  without a deadline of its own would keep every later tool call waiting
  until the server restarts. It is shorter than the request deadline, so
  a child that begins at once is stopped, and its error answered, before
  its request is abandoned."
  240000)

(defn run-locked
  "Runs `argv` with `cli` (argv -> {:exit :out :err}) while holding
  `lock`, a java.util.concurrent.locks.Lock. Returns what `cli`
  returned, or :cancelled when `cancelled?` (a function of no arguments)
  held at one of the two safe points before the run began: while the
  run waited for the lock, checked every lock-poll-ms, and once it held
  the lock, just before `cli` starts.

  A run that has begun is never cancelled: the CLI checks the frontier
  and appends its event as one step, which a cancellation inside it would
  cut in two. `cli` may bound its own run, as child-cli does with
  child-deadline-ms, which also bounds how long one run holds the lock.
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

(defn child-cli
  "Runs `argv` with this build's tik CLI as a child process (ADR 0048),
  with the environment of this thread's store context, and returns
  {:exit :out :err}. What a tool may do is decided by the CLI's gate in
  that child, the one place it is decided; this server parses no verb.

  A child still running after child-deadline-ms is stopped with its
  process tree and answered with exit 124 and an :err naming the
  deadline. A write stopped that way may have stored its event without
  its signature, so its caller checks with tik_explain whether it
  landed."
  [argv]
  (if-let [cmd (self/cli-command!)]
    (self/run-captured (self/argv cmd (self/runtime-properties) (mapv str argv))
                       (merge (context/child-env-options) {:timeout-ms child-deadline-ms}))
    {:exit 1 :out ""
     :err "tik: this server cannot name the tik executable to run; put tik beside tik-server or on PATH\n"}))

(defn run-cli
  "Runs a tik CLI invocation with `cli` (argv -> {:exit :out :err},
  child-cli unless given), one at a time under cli-lock. Returns
  {:exit :out :err}, or :cancelled when `cancelled?` (never true unless
  given) held before the run began (see `run-locked`)."
  ([argv] (run-cli argv (constantly false)))
  ([argv cancelled?] (run-cli child-cli argv cancelled?))
  ([cli argv cancelled?]
   (run-locked cli-lock cli argv cancelled?)))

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
    :description "What evidence a ticket is missing, per frontier stage, for THIS agent (JSON, ADR 0016 contract; what other actors provide is counted as :hidden)."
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
   {:name "tik_next"
    :description "The inbox of THIS agent: every action the frontier admits for the connection's actor across the open tickets, most unlocking first (JSON)."
    :annotations read-only
    :inputSchema {:type "object" :properties {}}}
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
                  :required ["ticket" "claim"]}}
   {:name "tik_prepare"
    :description "The event that records one action for THIS agent, for the agent to sign with its own key: give key and value to assert a fact, or claim to attest. Refused unless the frontier admits the action for the connection's actor. Returns the event's id and its exact bytes as event-base64, and writes nothing; sign the decoded bytes with your composite key (tik key sign) and pass both to tik_submit (JSON)."
    :annotations read-only
    :inputSchema {:type "object"
                  :properties {:ticket {:type "string"}
                               :key {:type "string"}
                               :value {:type "string"}
                               :claim {:type "string"}}
                  :required ["ticket"]}}
   {:name "tik_submit"
    :description "Store an event signed by THIS agent: event is the event-base64 tik_prepare returned, signature the base64 composite signature tik key sign printed, pq_signature the base64 of an ML-DSA-65 signature where the store requires one. Stored only when the bytes, their parents, the signature, the connection's actor and the store's write policy all admit it; answers every verdict (JSON)."
    :annotations writes
    :inputSchema {:type "object"
                  :properties {:ticket {:type "string"}
                               :event {:type "string"}
                               :signature {:type "string"}
                               :pq_signature {:type "string"}}
                  :required ["ticket" "event" "signature"]}}])

(def ^:private required-arguments
  "Each tool's required arguments, from its input schema."
  (into {} (map (fn [t] [(:name t) (get-in t [:inputSchema :required])])) tool-defs))

(defn- actor
  "The server's own actor, the one its writes sign as: TIK_ACTOR, `agent`
  without one."
  []
  (or (context/env "TIK_ACTOR") "agent"))

(def ^:private writing-tools #{"tik_new" "tik_assert" "tik_attest"})

(defn connection-actor
  "Whom the briko.mcp `request` is answered for: {:actor a} or
  {:refused reason}. With `origin` configured, a request whose
  Authorization carries a connection assertion (tik.mcp-auth) is answered
  for the actor it proves, judged against the store the current context
  names; every other request (stdio, which runs as its caller, and the
  shared bearer token) for the server's own actor. A tool argument never
  names the actor, so an identity-dependent read answers only for an
  actor proven by a signature or by holding the server's token."
  [request origin]
  (let [v (get-in request [:headers "authorization"])]
    (if (and origin (mcp-auth/assertion? v))
      (mcp-auth/check-request request origin)
      {:actor (actor)})))

(defn write-refusal
  "Why the server does not run the writing tool `tool-name` for the
  connection actor `who`, or nil. The server signs only with its own key
  as its own actor, so a connection proven as anybody else may read but
  not write through it: an event signed as the server's actor would
  claim an authorship the connection never had."
  [tool-name who]
  (when (and (writing-tools tool-name) (not= who (actor)))
    (str tool-name ": this server signs only as " (actor) "; the connection is " who
         ", whose events it cannot sign - record them with tik_prepare, sign, then tik_submit")))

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
  [tool-name {:strs [ticket key value claim process title repo event signature pq_signature] :as args} actor-name]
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
        "tik_explain" (concat ["explain"] (as-agent) ["--" ticket])
        "tik_actions" (concat ["agent"] (as-agent) ["--" "actions" ticket])
        "tik_next" (concat ["next"] (as-agent))
        "tik_assert" (concat ["agent"] (as-agent) ["--" "set" ticket (str key "=" value)])
        "tik_attest" (concat ["agent"] (as-agent) ["--" "attest" ticket claim])
        "tik_prepare" (cond
                        (= (str/blank? claim) (str/blank? key))
                        {:refused "tik_prepare: give key and value to assert a fact, or claim to attest, not both"}
                        (str/blank? claim)
                        (if (some? value)
                          (concat ["prepare"] (as-agent) ["--" "set" ticket (str key "=" value)])
                          {:refused "tik_prepare: a fact needs a value"})
                        :else (concat ["prepare"] (as-agent) ["--" "attest" ticket claim]))
        "tik_submit" (concat ["submit" (str "--as=" actor-name) "--format=json" "--" ticket event signature]
                             (when-not (str/blank? pq_signature) [pq_signature]))))))

(def ^:private write-tools
  "The tools whose run may store events, after which the store's git
  export, which only a multi-store backend runs, is asked to run soon."
  #{"tik_new" "tik_assert" "tik_attest" "tik_submit"})

(defn- tool-call
  "The briko.mcp :call of the tool `tool-name`: the CLI's output as
  text, a refusal or a failed run as a tool error. A refusal is also
  logged at warning, and what a successful run printed on stderr at
  notice. A request cancelled before its run began runs nothing and
  returns a tool error, which briko drops: a cancelled request is
  answered nothing."
  [tool-name {:keys [run ctx origin]}]
  (fn [args request]
    (let [argv (in-store ctx (fn []
                               (let [{who :actor refused :refused} (connection-actor request origin)]
                                 (cond
                                   refused {:refused (str tool-name ": the connection assertion does not hold: " (name refused))}
                                   (write-refusal tool-name who) {:refused (write-refusal tool-name who)}
                                   :else (tool-argv tool-name args who)))))
          result (if (map? argv)
                   {:exit 1 :out "" :err (:refused argv)}
                   (run-for run ctx request argv))]
      (if (= :cancelled result)
        {:text "cancelled before it ran" :error? true}
        (let [{:keys [exit out err]} result
              failed? (not (zero? exit))
              text (if failed? (str out err) out)]
          ;; a write may have stored events even when it exits non-zero (a
          ;; submit that admits part of its batch), so any run of one nudges
          (when (and ctx (write-tools tool-name))
            (export/nudge! (:root ctx)))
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
         "or with tik_prepare, your own signature and tik_submit when this server does not sign as you, "
         "and call tik_explain again after each one: the derivation, not this text, says what is missing.")))

(defn- work-ticket
  "The work-ticket prompt definition over the CLI runner `run`, reading
  runbooks below the store root of `ctx` with `runbook`."
  [{:keys [run ctx runbook origin]}]
  {:name "work-ticket"
   :title "Work a tik ticket"
   :description "The evidence a ticket still misses for each stage it can reach next, and the runbook of the first of them."
   :arguments [{:name "ticket" :description "The ticket id, or a prefix naming one ticket" :required true}]
   :get (fn [{:strs [ticket]} request]
          (when (str/blank? ticket) (mcp/rpc-error! mcp/invalid-params "work-ticket needs a ticket"))
          (let [{who :actor refused :refused} (in-store ctx #(connection-actor request origin))
                _ (when refused
                    (mcp/rpc-error! mcp/invalid-params (str "work-ticket: the connection assertion does not hold: " (name refused))))
                frontier (cli-json (run-for run ctx request ["explain" "--format=json" (str "--actor=" who) "--" ticket])
                                   "tik explain")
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
  of each: the CLI as a child process, the store's manifest signer, runbooks
  read from disk, the skill catalog of this build, a fresh session
  registry, a log limiter and a fresh in-flight registry. `ctx` is the
  store context a multi-store backend serves, nil otherwise.

  With the in-flight registry each stdio request runs on a thread of
  its own, so `notifications/cancelled` reaches it while it waits for
  the CLI lock (see `run-cli`). `serve-stdio` waits for every request
  it started, each bounded by the registry's deadline, before it
  returns, so a client that pipes its requests and closes stdin still
  reads every answer. `http-endpoint` runs its requests under the
  registry too (see there)."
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

(defn- unauthorized
  "The 401 answer to a connection assertion refused for `reason`: the
  scheme in WWW-Authenticate, so a client such as Claude Code re-runs its
  headers helper and retries, and the reason, a fixed keyword, in the
  body."
  [reason]
  {:status 401
   :headers {"Content-Type" "text/plain; charset=utf-8"
             "X-Content-Type-Options" "nosniff"
             "WWW-Authenticate" mcp-auth/scheme}
   :body (str "the connection assertion does not hold: " (name reason) "\n")})

(defn endpoint-guard
  "The guard of /mcp: a request whose Origin is not this loopback
  server's own is refused with 403, so a web page cannot drive the server
  through DNS rebinding; then a request is admitted when it carries a
  connection assertion that holds for `origin` (tik.mcp-auth, judged in
  the store context `ctx`) or the bearer `token`, and refused with 401
  otherwise. Either credential may be left out, not both."
  [{:keys [port token origin ctx]}]
  (when-not (or token origin)
    (throw (ex-info "/mcp needs a bearer token, a connection-assertion origin, or both"
                    {:reason :mcp/no-credential})))
  (when (and origin (not (mcp-auth/origin? origin)))
    (throw (ex-info (str "not an origin a connection assertion can name: " (pr-str origin))
                    {:reason :mcp/bad-origin})))
  (let [cfg (loopback/config {:host "127.0.0.1" :port port})
        token (when token (loopback/token token))]
    (fn [request]
      (or (loopback/origin-refusal cfg request)
          (let [v (get-in request [:headers "authorization"])]
            (cond
              (and origin (mcp-auth/assertion? v))
              (when-let [reason (:refused (in-store ctx #(mcp-auth/check-request request origin)))]
                (unauthorized reason))

              token (loopback/bearer-refusal token request)

              :else (unauthorized :mcp-auth/missing)))))))

(defn http-endpoint
  "The ring handler of /mcp for one store: MCP's Streamable HTTP
  transport through briko.mcp.http/handler, each request answered whole
  on the thread that called the handler. `token` is the bearer token,
  refused unless it is an RFC 6750 token of at least 32 characters;
  `origin` the server's configured origin, which turns on connection
  assertions (ADR 0038, tik.mcp-auth); at least one of them is given.
  `port` is the port served, and `ctx` the store context of a
  multi-store backend, nil otherwise. `overrides` replaces any of
  `options`, for tests.

  `endpoint-guard` admits a request. One that holds the token is
  answered for the server's own actor, TIK_ACTOR, and writes as it, so
  the token is what stands between anything that can reach the port and
  that actor's signature. One that carries an assertion is answered for
  the actor the assertion proves: tik_next, tik_explain, tik_actions and
  the work-ticket prompt answer for that actor, and the writing tools
  run only when it is the server's own (see `write-refusal`).

  Requests run under the in-flight registry of `options`: at most its
  :max-requests at once (503 beyond), each answered with an error past
  its deadline. A request of a legacy session is cancelled by
  `notifications/cancelled` on that session while it waits for the CLI
  lock (see `run-cli`). A request without a session runs in a scope of
  its own, so another client's request with the same id neither
  collides with it nor cancels it; a whole response cannot tell that its
  client went away, so such a request runs until it ends or its
  deadline passes."
  ([cfg] (http-endpoint cfg nil))
  ([{:keys [ctx origin] :as cfg} overrides]
   (let [admit (endpoint-guard cfg)
         ;; an admitted request may send a whole message; nothing of a
         ;; refused one is read past the front end's small limit
         guard (fn [request] (or (admit request) (front/allow-body! request (inc max-message-bytes))))
         {:keys [sessions inflight] :as opts} (merge (options ctx) {:origin origin} overrides)]
     (http/handler (server opts)
                   (cond-> {:guard guard
                            :max-message-bytes max-message-bytes
                            :sessions sessions}
                     inflight (assoc :inflight inflight))))))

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
  "tik-server mcp: the MCP server over stdio for the store TIK_ROOT names or
  discovery finds, reading *in* and writing *out*, so a caller that
  binds them, such as an in-process runner capturing the output, talks
  to the same loop the binary runs."
  [& _]
  (serve-stdio (assoc (options nil) :port (reader-port *in* *out*))))
