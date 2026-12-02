;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.serve
  "tik serve: the live board over HTTP, read-only. Serves the per-role
  inbox and passkey sign-in (tik.board-http, ADR 0047), the full board at
  /board (query/cmd-board), /tickets.edn (query/cmd-ls), and
  /explain/<id>.edn (inspect/cmd-explain) for tools — every response is a rendering of the
  same derivation, so nothing here is authoritative. With
  --mcp-token-file it also speaks MCP on /mcp (tik.mcp/http-endpoint), the
  one writing surface, gated by the frontier like `tik mcp`. httpkit and
  tik.mcp are resolved lazily so the namespace loads on babashka."
  (:require [briko.loopback :as loopback]
            [clojure.string]
            [tik.board-http :as board-http]
            [tik.cli-core :refer [*exit-fn* die resolve-id-soft the-store]]
            [tik.context :as context]
            [tik.inspect :as inspect]
            [tik.query :as query]))

(defn loopback-guard
  "The request guard of a server bound to `host` on `port`: a function of
  a request answering briko.loopback's refusal, or nil to let it through.
  A web page can reach 127.0.0.1 by making its own host name resolve
  there (DNS rebinding); the browser then sends that name as Host and lets
  the page read the answer, which here is a private store's board. A server
  bound to a loopback address (127.0.0.0/8, ::1 or localhost) therefore
  answers only requests whose Host names `localhost` or the address it is
  bound to, with its port (421 otherwise), and refuses a request whose
  Origin is another site's (403). One bound elsewhere was meant for other
  hosts and is not judged, so a board on 0.0.0.0 stays readable through
  127.0.0.1 by such a page: bind loopback to keep it private."
  [host port]
  (if (loopback/loopback-literal? (str host))
    (let [cfg (loopback/config {:host (str host) :port port})]
      (fn [request] (loopback/guard cfg request)))
    (constantly nil)))

(defn request-handler
  "The ring handler `tik serve` runs. A request must never reach a
  die/System-exit path: one hostile or unlucky GET would take the board
  down for every client. So each request runs with *exit-fn* bound to a
  throw, ids resolve softly (404, not exit), and anything that raises
  answers 500 with words, request-scoped. `mcp`, when given, is the
  ring handler of /mcp (tik.mcp/http-endpoint). The board's own routes
  (tik.board-http) keep their sessions in memory, one set per handler."
  [{:keys [host port board? mcp]}]
  (let [refusal (loopback-guard host port)
        board (board-http/handler {:host host :port port} (board-http/state))]
  (fn [{:keys [uri] :as request}]
    (binding [*exit-fn* (fn [code]
                          (throw (ex-info (str "tik exit " code) {:reason :tik/exit :code code})))]
          (try
            (cond
              (refusal request)
              (refusal request)

              (and mcp (= uri "/mcp"))
              (mcp request)

              (not board?)
              {:status 404 :body "tik: not found\n"}

              :else
              (or
               (board request)
               (cond
              (= uri "/tickets.edn")
              {:status 200
               :headers {"Content-Type" "application/edn"}
               :body (with-out-str
                       (query/cmd-ls {:opts {:edn true :all true}}))}

              (re-matches #"/explain/[0-9a-f-]+\.edn" uri)
              (let [prefix (second (re-matches #"/explain/([0-9a-f-]+)\.edn"
                                               uri))]
                (if-let [id (resolve-id-soft (the-store) prefix)]
                  {:status 200
                   :headers {"Content-Type" "application/edn"}
                   :body (with-out-str
                           (inspect/cmd-explain {:pos [(str id)] :opts {:edn true}}))}
                  {:status 404
                   :headers {"Content-Type" "text/plain; charset=utf-8"}
                   :body (str "tik: no unique ticket matching '" prefix
                              "'\n")}))

              :else {:status 404 :body "tik: not found\n"})))
            (catch Throwable e
              {:status 500
               :headers {"Content-Type" "text/plain; charset=utf-8"}
               :body (str "tik: " (or (ex-message e)
                                      (.getName (class e))) "\n")}))))))

(defn store-router
  "The ring handler a multi-store backend serves (ADR 0041). Each store
  answers below /s/<name>/ only — its board, /tickets.edn, /explain/…
  and, with a token, /mcp — and every request for it runs inside that
  store's context, so its derivation reads only that store and an MCP
  write signs only with that store's key as that store's actor. Each
  store's MCP checks its own bearer token, so a token opens exactly one
  store whichever path it is sent to. `stores` maps a name to
  {:ctx :token :board?}."
  [{:keys [host port stores]}]
  (let [endpoint (when (some :token (vals stores)) (requiring-resolve 'tik.mcp/http-endpoint))
        handlers (into {}
                       (for [[n {:keys [ctx token board?]}] stores]
                         [n {:ctx ctx
                             :handler (request-handler {:host host :port port :board? board?
                                                        :mcp (when token (endpoint {:token token :port port :ctx ctx}))})}]))
        guard (loopback-guard host port)]
    (fn [{:keys [uri] :as request}]
      (if-let [refusal (guard request)]
        refusal
        (let [[_ n rest] (re-matches #"/s/([^/]+)(/.*)?" (str uri))]
          (if-let [{:keys [ctx handler]} (get handlers n)]
            (if (nil? rest)
              ;; the board's links are relative to the store's directory
              {:status 308 :headers {"Location" (str "/s/" n "/")} :body ""}
              (context/with-store ctx (handler (assoc request
                                                    :uri (or rest "/")
                                                    :tik/base (str "/s/" n "/")
                                                    :tik/store n))))
            {:status 404
             :headers {"Content-Type" "text/plain; charset=utf-8"}
             :body "tik: not found; a store answers below /s/<store>/\n"}))))))

(defn start-store-router!
  "Serve `stores` on host:port; returns the function that stops it."
  [{:keys [host port] :as opts}]
  (let [run-server (requiring-resolve 'org.httpkit.server/run-server)]
    (run-server (store-router opts) {:port port :ip host})))

(defn cmd-serve
  "serve [--port N] [--host H] [--mcp-token-file F] [--surfaces http,mcp]:
  the live board over HTTP, and MCP on /mcp. --surfaces names what to
  serve: http (the board and its EDN) unless given, plus mcp when a token
  file is; a surface left out answers 404. --host is the address it
  listens on: 127.0.0.1 unless given when MCP is served, since /mcp writes
  over plain HTTP, else 0.0.0.0. GET / is the per-role inbox and
  GET /board the same HTML as `tik board`, both freshly derived per
  request, because derivation is cheap and caches lie eventually; on
  loopback a passkey signs a browser in as its bound actor (ADR 0047). /tickets.edn and
  /explain/<id>.edn expose the ADR 0016 data for tools. httpkit ships
  inside babashka: zero new dependencies, and READ-ONLY on purpose —
  writes stay with the signed CLI/bridge/MCP surfaces where authorship
  is enforced. The MCP token is the first line of --mcp-token-file, a
  file only its owner may access."
  [{:keys [opts]}]
  (let [port (if-let [p (:port opts)]
               (or (parse-long (str p))
                   (die (str "serve --port must be a number, got " p)))
               7777)
        token-file (:mcp-token-file opts)
        surfaces (if-let [given (:surfaces opts)]
                   (set (clojure.string/split (str given) #","))
                   (cond-> #{"http"} token-file (conj "mcp")))
        _ (when-let [unknown (seq (remove #{"http" "mcp"} surfaces))]
            (die (str "serve --surfaces knows http and mcp, not "
                      (clojure.string/join "," unknown))))
        _ (when (and (surfaces "mcp") (not token-file))
            (die "serve --surfaces mcp needs --mcp-token-file"))
        board? (contains? surfaces "http")
        ;; /mcp writes as TIK_ACTOR over plain HTTP, so without an explicit
        ;; --host it stays on this machine; the read-only board alone keeps
        ;; listening everywhere, as it always did.
        host (or (:host opts) (if (surfaces "mcp") "127.0.0.1" "0.0.0.0"))
        mcp (when-let [f (when (surfaces "mcp") token-file)]
              (try ((requiring-resolve 'tik.mcp/http-endpoint) {:token (loopback/read-token-file f) :port port})
                   (catch clojure.lang.ExceptionInfo e
                     (die (str "serve --mcp-token-file: " (ex-message e))))))
        handler (request-handler {:host host :port port :board? board? :mcp mcp})]
    ;; resolved once every option is checked, so a refused option is
    ;; reported even where httpkit is not on the classpath (the JVM suite)
    ((requiring-resolve 'org.httpkit.server/run-server) handler {:port port :ip host})
    (println (str "tik serves on http://" host ":" port ":"
                  (when board? " the board (read-only)")
                  (when (and board? mcp) " and")
                  (when mcp " MCP on /mcp")
                  "; ctrl-c stops"))
    @(promise)))
