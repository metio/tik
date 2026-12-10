;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.rederive
  "`tik rederive`: check an evidence bundle and recompute what its facts
  imply — once at a terminal, or over HTTP for as many bundles as ask.

  The service is the command in a loop, and that is the design rather
  than an implementation note. A verification service that becomes the
  authority has re-introduced exactly the trust the bundle removed, so
  every page it renders prints the two commands that reach the same
  answer without it, and it stores nothing whose loss would matter.

  The one thing it keeps is a cache, and the cache's key is what makes
  it legal under ADR 0013: the bundle's content address AND the minute
  the answer was computed for. Content alone would be wrong — a guard
  with a freshness window is satisfied by evidence that is fresh and
  unsatisfied by the same bytes later, so a derivation is a function of
  two inputs and may only be memoized on both. Keyed on both, an entry
  cannot go stale: its inputs are immutable, and the whole cache can be
  dropped at any moment with nothing lost but time."
  (:require [briko.http :as http]
            [briko.http.server :as server]
            [briko.lru :as lru]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.badge :as badge]
            [tik.bundle :as bundle]
            [tik.cli-core :refer [die exit! now]]
            [tik.identity-trust :as identity-trust])
  (:import (java.io File)
           (java.net URI)
           (java.nio.charset StandardCharsets)
           (java.security MessageDigest)
           (java.util Base64)
           (java.time Instant)))

;; --------------------------------------------------------------- caching

(def cache-limit
  "How many derivations the service keeps at once."
  512)

(def ^:private cache-ttl-ms
  "How long a derivation stays cached. Two minutes outlives the minute
  bucket an entry is keyed on, so an expired entry is one no request of
  the current minute can hit."
  120000)

(defn new-cache
  "A cache of derivations: digest+minute -> derivation. Disposable by
  construction (ADR 0013): every input is in the key, so an entry is
  either exactly right or absent, and dropping it costs only
  recomputation. It holds at most `cache-limit` entries and forgets the
  least recently used first, so a client sending many distinct bundles
  pushes out only the coldest answers; `opts` are briko.lru/cache's."
  ([] (new-cache nil))
  ([opts] (lru/cache cache-limit (merge {:ttl-ms cache-ttl-ms} opts))))

(def ^:private cache
  "The derivations the service has computed."
  (new-cache))

(defn- bucket
  "The minute a derivation was computed for. Coarser than the clock and
  finer than any freshness window a definition can express, so a cached
  answer is at most a minute behind a fresh one — and the page names the
  instant either way."
  [^Instant t]
  (quot (.getEpochSecond t) 60))

(defn cached
  "`(f)` memoized on [digest, minute] in `c` (the service's cache when
  not given). A digest-less input (a directory on disk, which can change
  under us) is never cached. Concurrent requests for one missing key run
  `f` once; a throwing `f` caches nothing."
  ([digest t f] (cached cache digest t f))
  ([c digest ^Instant t f]
   (if-not digest
     (f)
     (lru/through c [digest (bucket t)] f))))

;; ------------------------------------------------------ fetching a bundle

(def ^:private max-fetch-bytes (* 32 1024 1024))
(def ^:private max-redirects 4)

(defn- refuse! [msg]
  ;; never `die`: this runs inside request handling, and a hostile URL
  ;; must answer with a status rather than exit the process everyone else
  ;; is being served by
  (throw (ex-info msg {:reason :fetch/refused})))

(defn- check-url!
  "The URL a fetch is allowed to make, or a refusal naming why."
  ^URI [url]
  (let [^URI uri (try (URI. (str url)) (catch Exception _ nil))]
    (cond
      (nil? uri) (refuse! (str "not a URL: " url))
      (not= "https" (.getScheme uri))
      (refuse! "only https URLs are fetched — a bundle travels over the network")
      (str/blank? (str (.getHost uri))) (refuse! (str "no host in " url))
      :else uri)))

(defn- redacted
  "scheme://host[:port]/path of url: a query may carry a token, so it
  never reaches a message."
  [url]
  (let [u (URI. (str url))]
    (str (.getScheme u) "://" (.getHost u) (when (pos? (.getPort u)) (str ":" (.getPort u)))
         (.getRawPath u))))

(defn- host-of
  "The host of url, or the whole of it when it has none."
  [url]
  (or (when-let [^URI u (try (URI. (str url)) (catch Exception _ nil))] (.getHost u)) (str url)))

(defn fetch!
  "Download a bundle to a temp file. The fetch goes through briko.http
  with :public-only?: before the first request to an origin, the
  first one and every one a redirect leads to, its host is resolved
  once and refused unless every address is public, and the connection
  goes to the address that was checked, so a name that resolves
  elsewhere a moment later (DNS rebinding) cannot move it into a private
  network. Every hop must be https. The body is bounded while it is
  read, and the whole fetch, redirects and body included, by a deadline.
  `opts` may give the briko.http :transport and the briko.net :resolver,
  for tests."
  (^File [url] (fetch! url nil))
  (^File [url {:keys [transport resolver]}]
   ;; the URL is judged before any request is made: a refusal must not
   ;; depend on anything the fetch would need
   (let [start (check-url! url)
         resp (try (http/request :get (str start)
                                 (cond-> {:public-only? true
                                          :max-redirects max-redirects
                                          :max-bytes max-fetch-bytes
                                          :connect-timeout-ms 10000
                                          :timeout-ms 60000}
                                   transport (assoc :transport transport)
                                   resolver (assoc :resolver resolver)))
                   (catch clojure.lang.ExceptionInfo e
                     (if-not (http/refusal? e)
                       (throw e)
                       (let [{:keys [type limit] u :url} (ex-data e)]
                         (refuse! (case type
                                    ::http/too-large (str "the bundle at " u " is larger than "
                                                          limit " bytes")
                                    ::http/too-many-redirects (str "too many redirects fetching " (redacted url))
                                    ::http/address-refused (str "refusing to fetch " (host-of u)
                                                                " — it resolves inside a private network")
                                    (str "cannot fetch " u ": " (ex-message e))))))))
         status (:status resp)]
     (if (not= 200 status)
       (refuse! (str "fetching " (redacted (:url resp)) " answered " status))
       (let [f (File/createTempFile "tik-fetched" ".tgz")]
         (.deleteOnExit f)
         (io/copy ^bytes (:body resp) f)
         f)))))

;; ---------------------------------------------------------- the HTTP face

(defn- derivation-for
  "The derivation of one submitted bundle, cached on content and minute."
  [^File f t]
  (let [d (bundle/digest f)]
    (cached d t #(bundle/read-bundle f t))))

(def ^:private index-html
  (str "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
       "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
       "<title>Re-derive a tik evidence bundle</title>"
       "<style>" badge/page-css "</style></head><body><main>"
       "<h1>Re-derive an evidence bundle</h1>"
       "<p class=\"lede\">Hand this service a "
       "<a href=\"https://tik.projects.metio.wtf/evidence/bundle-format/\">tik"
       " evidence bundle</a> and it recomputes, per request, what the"
       " bundle's own hash-pinned rules make of its signed facts.</p>"
       "<div class=\"card\"><p><strong>You do not need this service.</strong>"
       " It decides nothing and keeps nothing. Every answer it gives, you"
       " can reach with <code>./verify.sh</code> from inside the bundle and"
       " <code>tik rederive</code> — which is the point of the format, and"
       " the reason a service that had to be trusted would be a step"
       " backwards.</p></div>"
       "<h2>Endpoints</h2><pre>"
       "POST /rederive                     the bundle as the request body -&gt; EDN\n"
       "GET  /derivation?bundle=&lt;url&gt;      fetch it, re-derive, render the page\n"
       "GET  /badge.svg?bundle=&lt;url&gt;       the same, as a badge</pre>"
       "<h2>What a badge says</h2>"
       "<p>The stages the pinned definition grants, and which definition"
       " judged them — never the word <em>compliant</em>, which means"
       " nothing until it names a policy. And never more assurance than"
       " there is: a guard checks that a trusted attester said something,"
       " it does not read the SBOM.</p>"
       "</main></body></html>"))

(def ^:private page-csp
  "The Content-Security-Policy of every answer: nothing loads, nothing
  frames the page, and the one inline style sheet the pages carry,
  badge/page-css, applies by its hash, so no other inline style or script
  can."
  (let [digest (.digest (MessageDigest/getInstance "SHA-256")
                        (.getBytes ^String badge/page-css StandardCharsets/UTF_8))]
    (str "default-src 'none'; style-src 'sha256-" (.encodeToString (Base64/getEncoder) digest) "'; "
         "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")))

(defn- html [status body]
  {:status status :headers {"Content-Type" "text/html; charset=utf-8"}
   :body body})

(defn make-handler
  "The ring handler of the service. One request, one derivation. A server
  request must never reach a die/exit path — a hostile GET would take
  the service down for everyone — so refusals answer with words and a
  status. Every answer carries X-Content-Type-Options nosniff,
  Referrer-Policy no-referrer and `page-csp`
  (briko.http.server/wrap-security-headers). `fetch-opts` go to
  `fetch!`: the briko.http :transport and the briko.net :resolver, for
  tests."
  [fetch-opts]
  (server/wrap-security-headers
   (fn [{:keys [uri request-method body query-string]}]
     (try
       (let [t (now)
             params (server/parse-query query-string)
             from-url (fn [render content-type]
                        (if-let [u (peek (get params "bundle"))]
                          (let [f (fetch! u fetch-opts)]
                         (try {:status 200
                               :headers {"Content-Type" content-type
                                         ;; a minute, matching the cache: a
                                         ;; badge nobody re-derives is a
                                         ;; badge that has stopped being one
                                         "Cache-Control" "public, max-age=60"}
                               :body (render (derivation-for f t) {:source u})}
                              (finally (.delete ^File f))))
                       (html 400 "<p>pass ?bundle=&lt;https url&gt;</p>")))]
      (case [request-method uri]
        [:get "/"] (html 200 index-html)

        [:get "/derivation"]
        (from-url (fn [r opts] (badge/page r opts)) "text/html; charset=utf-8")

        [:get "/badge.svg"]
        (from-url (fn [r _] (badge/svg r)) "image/svg+xml; charset=utf-8")

        [:post "/rederive"]
        (if-not body
          {:status 400 :body "tik: POST the bundle as the request body\n"}
          (let [f (File/createTempFile "tik-posted" ".tgz")]
            (try (io/copy body f)
                 {:status 200
                  :headers {"Content-Type" "application/edn"}
                  :body (pr-str (derivation-for f t))}
                 (finally (.delete f)))))

        {:status 404 :headers {"Content-Type" "text/plain; charset=utf-8"}
         :body "tik: not found — GET / lists what this serves\n"}))
    (catch Throwable e
      {:status 400 :headers {"Content-Type" "text/plain; charset=utf-8"}
       :body (str "tik: " (or (ex-message e) (.getName (class e))) "\n")})))
   {:csp page-csp}))

(def handler
  "The ring handler `rederive --serve` runs: `make-handler` with the real
  network and resolver."
  (make-handler nil))

(def ^:private default-host
  "The address `rederive --serve` binds unless --host names another: the
  loopback, so a service started to try it out answers only this
  machine. A service meant for others names its address, such as
  0.0.0.0 in a container."
  "127.0.0.1")

(defn- serve! [opts]
  (let [run-server (requiring-resolve 'org.httpkit.server/run-server)
        port (if-let [p (:port opts)]
               (or (parse-long (str p))
                   (die (str "serve --port must be a number, got " p)))
               7788)
        host (let [h (:host opts)]
               (cond (nil? h) default-host
                     (and (string? h) (not (str/blank? h))) h
                     :else (die "serve --host needs an address, such as 0.0.0.0")))]
    (run-server handler {:ip host :port port :max-body (* 64 1024 1024)})
    (println (str "tik rederive live at http://" (if (str/includes? host ":") (str "[" host "]") host) ":" port
                  "  (stateless; ctrl-c stops)"))
    (println "  POST /rederive          a bundle as the body -> EDN")
    (println "  GET  /derivation?bundle=<url>")
    (println "  GET  /badge.svg?bundle=<url>")
    @(promise)))

(defn- read-policy
  "The reader's binding policy from `path`, and their issuer keys from
  the `jwks/` directory beside it: the layout a store root already has,
  so a reader who runs tik points at their own `oidc.edn`."
  [path]
  (let [f (io/file (str path))]
    (when-not (.isFile f)
      (die (str "--expect-bindings: no such file: " path)))
    {:policy (identity-trust/parse-binding-policy (slurp f))
     :root (or (.getParentFile (.getAbsoluteFile f)) (io/file "."))}))

(defn- with-issuer-keys
  "The reader's pinned key set for each issuer a signer was bound by."
  [{:keys [policy root]} result]
  {:policy policy
   :issuer-keys (into {}
                      (for [{:keys [earned-by]} (:signers result)
                            :let [iss (:issuer earned-by)]
                            :when iss
                            :let [jwks (try (identity-trust/pinned-jwks root iss)
                                            (catch Exception _ nil))]
                            :when jwks]
                        [iss jwks]))})

(defn cmd-rederive
  "rederive <bundle.tgz|dir|https url> [--edn]: check an evidence bundle
  and recompute what its facts imply. With --serve, the same over HTTP.

  This is the half of a bundle that `verify.sh` cannot do. The script
  proves the bytes are genuine with coreutils alone; deciding what they
  ADD UP TO means running the pinned definition, which is what tik is.
  Exit 1 when the bundle does not verify — a derivation over bytes that
  are not what they claim to be is worth nothing.

  `--expect-stage` and `--expect-definition` turn it into a gate a
  consumer's own CI can stand on: fail unless this bundle reaches these
  stages under the definition I pinned. The two belong together — a
  supplier chooses the rules that judge their own ticket, so a stage
  assertion is a claim about a process only once the reader names WHICH
  process.

  `--expect-bindings <oidc.edn>` adds the reader's own binding policy:
  every key the bundle earned through an identity binding must have
  been bound by an issuer and subject that file permits, with a token a
  key in the `jwks/` beside it signed."
  [{:keys [pos opts]}]
  (if (:serve opts)
    (serve! opts)
    (let [src (or (first pos)
                  (die "usage: tik rederive <bundle.tgz|dir|https url>"))
          expected {:definition (:expect-definition opts)
                    :register-root (:expect-register-root opts)
                    :stages (when-let [s (:expect-stage opts)]
                              (remove str/blank? (str/split (str s) #",")))}
          policy (some-> (:expect-bindings opts) read-policy)
          fetched (when (str/starts-with? src "https://")
                    (try (fetch! src)
                         (catch clojure.lang.ExceptionInfo e
                           (die (ex-message e)))))
          result (try (bundle/read-bundle (or fetched src) (now))
                      (catch clojure.lang.ExceptionInfo e
                        (die (str "not a readable evidence bundle: "
                                  (ex-message e))))
                      (finally (some-> ^File fetched .delete)))
          expected (cond-> expected
                     policy (assoc :bindings (with-issuer-keys policy result)))
          asserted (try (bundle/expectations result expected)
                        (catch clojure.lang.ExceptionInfo e
                          (die (ex-message e))))]
      (if (:edn opts)
        (prn (cond-> result (seq asserted) (assoc :expectations asserted)))
        (do (print (badge/text result))
            (when (seq asserted)
              (println)
              (println "what you asked for")
              (doseq [{:keys [ok? msg]} asserted]
                (println (str "  " (if ok? "ok   " "FAIL ") msg))))))
      (flush)
      (when-not (and (:verified? result) (every? :ok? asserted))
        (exit! 1)))))
