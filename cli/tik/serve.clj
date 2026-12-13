;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.serve
  "tik-server serve: the live board over HTTP, read-only. Serves the per-role
  inbox and passkey sign-in (tik.board-http, ADR 0047), the full board at
  /board (query/cmd-board), /tickets.edn (query/cmd-ls), and
  /explain/<id>.edn (inspect/cmd-explain) for tools — every response is a rendering of the
  same derivation, so nothing here is authoritative. With
  --mcp-token-file or --mcp-origin it also speaks MCP on /mcp
  (tik.mcp/http-endpoint), the one writing surface, gated by the frontier
  like `tik-server mcp`. httpkit and tik.mcp are resolved lazily so the
  namespace loads on babashka."
  (:require [briko.loopback :as loopback]
            [clojure.string]
            [tik.board-http :as board-http]
            [tik.body-gate :as gate]
            [tik.cli-core :refer [*exit-fn* die now resolve-id-soft the-store]]
            [tik.context :as context]
            [tik.derivation-cache :as dc]
            [tik.inspect :as inspect]
            [tik.query :as query])
  (:import (java.io ByteArrayInputStream ByteArrayOutputStream)
           (java.net StandardProtocolFamily UnixDomainSocketAddress)
           (java.nio.channels ServerSocketChannel)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)
           (java.util.zip GZIPOutputStream)))

(def ^:private gzip-threshold
  "The smallest body worth compressing, in characters."
  8192)

(defn- gzip-bytes
  "`body`'s UTF-8 bytes compressed with gzip."
  ^bytes [^String body]
  (let [out (ByteArrayOutputStream.)]
    (with-open [z (GZIPOutputStream. out)]
      (.write z (.getBytes body "UTF-8")))
    (.toByteArray out)))

(defn gzipped
  "`response` compressed with gzip when `request` accepts it and the body
  is a string of at least gzip-threshold characters; otherwise unchanged.
  The board's HTML and EDN repeat stage and fact names on every card, so
  they shrink to a small fraction for a client that is not on loopback.
  A response carrying ::gzip (a delay of the compressed body, see
  `memo-body`) is compressed once for every request that shares it."
  [request {:keys [body] :as response}]
  (let [response' (dissoc response ::gzip)]
    (if (and (string? body)
             (>= (count body) gzip-threshold)
             (re-find #"\bgzip\b" (str (get-in request [:headers "accept-encoding"]))))
      (-> response'
          (assoc :body (ByteArrayInputStream. (if-let [z (::gzip response)] @z (gzip-bytes body))))
          (assoc-in [:headers "Content-Encoding"] "gzip")
          (assoc-in [:headers "Vary"] "Accept-Encoding"))
      response')))

(defn memo-body
  "The response `make` builds for entity tag `tag` at `uri`, kept in the
  atom `bodies` and answered again while the tag stays the same. The tag
  digests every input the body is rendered from (`tagged`), so an
  unchanged tag means the same bytes, and serializing a board of
  thousands of tickets once per change is enough. Only the last tag per
  uri is kept; a tag naming an uncached record never repeats, so such a
  body is simply replaced by the next one."
  [bodies uri tag make]
  (let [hit (get @bodies uri)]
    (if (= tag (:tag hit))
      (:response hit)
      (let [{:keys [body] :as r} (make)
            r (cond-> r (string? body) (assoc ::gzip (delay (gzip-bytes body))))]
        (swap! bodies assoc uri {:tag tag :response r})
        r))))

(defn etag-matches?
  "Does If-None-Match header value `header` name entity tag `tag`? The
  comparison is weak (RFC 9110 13.1.2): a list of tags, each with or
  without W/, or *."
  [header tag]
  (boolean
   (when header
     (some #(or (= "*" %) (= (str "\"" tag "\"") (clojure.string/replace % #"^W/" "")))
           (map clojure.string/trim (clojure.string/split header #","))))))

(defn- tagged
  "Answer 304 when `request` already holds entity tag `tag`, else the
  response `make` builds, carrying the tag. The tag digests every input
  of the derivation (tik.derivation-cache/records), so an unchanged tag
  means an unchanged answer. It is weak because gzip may encode the same
  answer as other bytes."
  [request tag make]
  (let [etag (str "W/\"" tag "\"")]
    (if (etag-matches? (get-in request [:headers "if-none-match"]) tag)
      {:status 304 :headers {"ETag" etag "Vary" "Accept-Encoding"}}
      (assoc-in (make) [:headers "ETag"] etag))))

(defn board-data
  "The board's data for a client that renders it itself: every ticket's
  derived record (id, title, process, current and reached stages,
  settled?, parked?, facts, what blocks each next stage, links, heads),
  from the warm derivation cache."
  [rows]
  (mapv #(dissoc % :haystack) rows))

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
  "The ring handler `tik-server serve` runs. A request must never reach a
  die/System-exit path: one hostile or unlucky GET would take the board
  down for every client. So each request runs with *exit-fn* bound to a
  throw, ids resolve softly (404, not exit), and anything that raises
  answers 500 with words, request-scoped. `mcp`, when given, is the
  ring handler of /mcp (tik.mcp/http-endpoint), and `sync-api` the one of the
  sync API below /v1/ (tik.sync-server/handler). The board's own routes
  (tik.board-http) keep their sessions in memory, one set per handler."
  [{:keys [host port board? mcp sync-api]}]
  (let [refusal (loopback-guard host port)
        board (board-http/handler {:host host :port port} (board-http/state))
        bodies (atom {})]
  (fn [{:keys [uri] :as request}]
    (binding [*exit-fn* (fn [code]
                          (throw (ex-info (str "tik exit " code) {:reason :tik/exit :code code})))
              dc/*warm* (dc/request-scope)]
          (try
            (gzipped
             request
             (cond
              (refusal request)
              (refusal request)

              (and mcp (= uri "/mcp"))
              (mcp request)

              (and sync-api (clojure.string/starts-with? (str uri) "/v1/"))
              (sync-api request)

              (not board?)
              {:status 404 :body "tik: not found\n"}

              :else
              (or
               (board request)
               (cond
              (= uri "/tickets.edn")
              (let [{:keys [tag]} (dc/warm-records (the-store) (now))]
                (tagged request tag
                        #(memo-body bodies uri tag
                                    (fn []
                                      {:status 200
                                       :headers {"Content-Type" "application/edn"}
                                       :body (with-out-str
                                               (query/cmd-ls {:opts {:edn true :all true}}))}))))

              (= uri "/board.edn")
              (let [{:keys [rows tag]} (dc/warm-records (the-store) (now))]
                (tagged request tag
                        #(memo-body bodies uri tag
                                    (fn []
                                      {:status 200
                                       :headers {"Content-Type" "application/edn"}
                                       :body (with-out-str (prn (board-data rows)))}))))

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

              :else {:status 404 :body "tik: not found\n"}))))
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
  store whichever path it is sent to, and its own connection assertions
  against its own actors and origin; a store with an origin also
  answers the sync API below /s/<name>/v1/ (tik.sync-server), whose
  assertions verify against that store's actors alone. `stores` maps a
  name to {:ctx :token :origin :board?}."
  [{:keys [host port stores]}]
  (let [endpoint (when (some #(or (:token %) (:origin %)) (vals stores)) (requiring-resolve 'tik.mcp/http-endpoint))
        sync-handler (when (some :origin (vals stores)) (requiring-resolve 'tik.sync-server/handler))
        handlers (into {}
                       (for [[n {:keys [ctx token origin board?]}] stores]
                         [n {:ctx ctx
                             :handler (request-handler {:host host :port port :board? board?
                                                        :mcp (when (or token origin)
                                                               (endpoint {:token token :origin origin :port port :ctx ctx}))
                                                        :sync-api (when origin (sync-handler origin))})}]))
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

(def unauthenticated-max-body
  "The largest request body read before the request's credentials are
  verified, in bytes: room for the board's sign-in posts (16 KiB) and
  small MCP calls, far below what a client may make the server hold once
  it is known."
  (* 64 1024))

(defn- credentialed?
  "Whether the request head `request` carries a connection assertion
  that holds for `origin` in the current store context, or the bearer
  `token` of /mcp. Judged from the headers alone, before the body is
  read."
  [request origin token]
  (let [v (get-in request [:headers "authorization"])
        assertion? (requiring-resolve 'tik.mcp-auth/assertion?)]
    (boolean
     (or (and origin (assertion? v)
              (:actor ((requiring-resolve 'tik.mcp-auth/check-request) request origin)))
         (and token (loopback/token-matches? (loopback/token token) v))))))

(defn serve-http!
  "Serve the ring `handler` on host:port and return the function that
  stops it. httpkit runs behind tik.body-gate on a Unix domain socket in
  a directory only this user may enter, with the sync API's limit as its
  :max-body; the gate listens on host:port and lets a request send more
  than unauthenticated-max-body only when `authenticated?` holds for its
  head, so a client nobody has verified cannot make the server read a
  large body."
  [handler {:keys [host port authenticated?]}]
  (let [run-server (requiring-resolve 'org.httpkit.server/run-server)
        large @(requiring-resolve 'tik.sync-server/max-request-bytes)
        dir (Files/createTempDirectory "tik-http" (make-array FileAttribute 0))
        path (.resolve dir "s")
        ;; a server stopped by a signal never calls the function returned;
        ;; files registered later are deleted first, the socket before its directory
        _ (.deleteOnExit (.toFile dir))
        _ (.deleteOnExit (.toFile path))
        address (UnixDomainSocketAddress/of path)
        stop-http (run-server handler {:address-finder (fn [] address)
                                       :channel-factory (fn [_] (ServerSocketChannel/open StandardProtocolFamily/UNIX))
                                       :max-body large})
        stop-gate (try (gate/start! {:host host :port port :backend address
                                     :small-limit unauthenticated-max-body :large-limit large
                                     :authenticated? authenticated?})
                       (catch Exception e
                         (stop-http)
                         (Files/deleteIfExists path)
                         (Files/deleteIfExists dir)
                         (throw e)))]
    (fn stop []
      (stop-gate)
      (stop-http)
      (Files/deleteIfExists path)
      (Files/deleteIfExists dir)
      nil)))

(defn start-store-router!
  "Serve `stores` on host:port and start warming each board's records;
  returns the function that stops it."
  [{:keys [host port stores] :as opts}]
  (let [stop (serve-http! (store-router opts)
                          {:host host :port port
                           :authenticated? (fn [request]
                                             (let [[_ n] (re-matches #"/s/([^/]+)(/.*)?" (str (:uri request)))]
                                               (if-let [{:keys [ctx token origin]} (get stores n)]
                                                 (context/with-store ctx (credentialed? request origin token))
                                                 false)))})]
    (doseq [{:keys [ctx board?]} (vals stores) :when board?]
      (context/with-store ctx (dc/warm-in-background!)))
    stop))

(defn cmd-serve
  "serve [--port N] [--host H] [--mcp-token-file F] [--mcp-origin URL]
  [--surfaces http,mcp,sync]: the live board over HTTP, MCP on /mcp and
  the sync API of ADR 0050 below /v1/. --surfaces names what to serve:
  http (the board and its EDN) unless given, plus mcp when a token file
  or an origin is and sync when an origin is; a surface left out answers
  404. The sync API authenticates every request by a connection
  assertion for --mcp-origin, so it needs one. --host is the address it listens on: 127.0.0.1 unless
  given when MCP is served, since /mcp writes over plain HTTP, else
  0.0.0.0. GET / is the per-role inbox and
  GET /board the same HTML as `tik board`, both from records the warm derivation cache re-derives whenever
  one of their inputs changed (ADR 0052); on
  loopback a passkey signs a browser in as its bound actor (ADR 0047). /tickets.edn,
  /board.edn and /explain/<id>.edn expose the ADR 0016 data for tools. httpkit ships
  inside babashka: zero new dependencies, and READ-ONLY on purpose —
  writes stay with the signed CLI/bridge/MCP surfaces where authorship
  is enforced. The MCP token is the first line of --mcp-token-file, a
  file only its owner may access. --mcp-origin is the origin this server
  is reached at, as its clients name it in their signed connection
  assertions (`tik mcp-auth`, ADR 0038): a request carrying one is
  answered for the actor it proves instead of TIK_ACTOR."
  [{:keys [opts]}]
  (let [port (if-let [p (:port opts)]
               (or (parse-long (str p))
                   (die (str "serve --port must be a number, got " p)))
               7777)
        token-file (:mcp-token-file opts)
        origin (:mcp-origin opts)
        surfaces (if-let [given (:surfaces opts)]
                   (set (clojure.string/split (str given) #","))
                   (cond-> #{"http"}
                     (or token-file origin) (conj "mcp")
                     origin (conj "sync")))
        _ (when-let [unknown (seq (remove #{"http" "mcp" "sync"} surfaces))]
            (die (str "serve --surfaces knows http, mcp and sync, not "
                      (clojure.string/join "," unknown))))
        _ (when (and (surfaces "mcp") (not (or token-file origin)))
            (die "serve --surfaces mcp needs --mcp-token-file or --mcp-origin"))
        _ (when (and (surfaces "sync") (not origin))
            (die "serve --surfaces sync needs --mcp-origin, the origin its clients' assertions name"))
        board? (contains? surfaces "http")
        ;; /mcp writes as TIK_ACTOR and the sync API stores what clients
        ;; submit, both over plain HTTP, so without an explicit --host they
        ;; stay on this machine; the read-only board alone keeps
        ;; listening everywhere, as it always did.
        host (or (:host opts) (if (or (surfaces "mcp") (surfaces "sync")) "127.0.0.1" "0.0.0.0"))
        token (when (and (surfaces "mcp") token-file)
                (try (loopback/read-token-file token-file)
                     (catch clojure.lang.ExceptionInfo e
                       (die (str "serve --mcp-token-file: " (ex-message e))))))
        mcp (when (surfaces "mcp")
              (try ((requiring-resolve 'tik.mcp/http-endpoint) {:token token :origin origin :port port})
                   (catch clojure.lang.ExceptionInfo e
                     (die (str "serve --mcp-origin: " (ex-message e))))))
        _ (when (and (surfaces "sync") (not ((requiring-resolve 'tik.mcp-auth/origin?) origin)))
            (die "serve --mcp-origin is an origin, http[s]://host[:port]"))
        sync-api (when (surfaces "sync") ((requiring-resolve 'tik.sync-server/handler) origin))
        handler (request-handler {:host host :port port :board? board? :mcp mcp :sync-api sync-api})]
    ;; resolved once every option is checked, so a refused option is
    ;; reported even where httpkit is not on the classpath (the JVM suite)
    (serve-http! handler {:host host :port port
                          :authenticated? #(credentialed? % origin token)})
    (when board? (dc/warm-in-background!))
    (println (str "tik serves on http://" host ":" port ": "
                  (clojure.string/join ", " (cond-> []
                                    board? (conj "the board (read-only)")
                                    mcp (conj "MCP on /mcp")
                                    sync-api (conj "the sync API on /v1/")))
                  "; ctrl-c stops"))
    @(promise)))
