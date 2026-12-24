;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.rederive-service
  "`tik-server rederive`: `tik rederive` over HTTP, for as many bundles
  as ask.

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
  dropped at any moment with nothing lost but time.

  A derivation runs under a deadline, because a stranger chooses both the
  definition and the facts: the kernel bounds one schema check, and a
  bundle may ask for many. Past the deadline the request is refused, and
  nothing is cached."
  (:require [briko.http.server :as server]
            [briko.lru :as lru]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.badge :as badge]
            [tik.bundle :as bundle]
            [tik.cli-core :refer [die now]]
            [tik.http-front :as front]
            [tik.rederive :as rederive])
  (:import (java.io File)
           (java.nio.charset StandardCharsets)
           (java.security MessageDigest)
           (java.util Base64)
           (java.util.concurrent ExecutionException)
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

;; ---------------------------------------------------------- the HTTP face

(def ^:private derivation-deadline-ms
  "How long one derivation may take before the service refuses it."
  30000)

(defn- within-deadline
  "`(f)`, run on a thread of its own and given `ms` milliseconds. Past
  them the thread is interrupted, which stops a regex match at its next
  read, and the refusal is thrown. A throw of `f` arrives as itself."
  [ms f]
  (let [running (future (f))
        r (try (deref running ms ::late)
               (catch ExecutionException e (throw (or (ex-cause e) e)))
               (finally (future-cancel running)))]
    (if (= ::late r)
      (throw (ex-info (str "deriving this bundle ran past the service's bound of "
                           ms " ms; `tik rederive` derives it locally without one")
                      {:reason :rederive/deadline :deadline-ms ms}))
      r)))

(defn- derivation-for
  "The derivation of one submitted bundle, cached on content and minute.
  The deadline lies inside the cached function, so every request waiting
  on one derivation gets its refusal and none is stored."
  [^File f t deadline-ms]
  (let [d (bundle/digest f)]
    (cached d t (fn [] (within-deadline deadline-ms #(bundle/read-bundle f t))))))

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
  (briko.http.server/wrap-security-headers). `opts` are for tests: the
  briko.http :transport and the briko.net :resolver go to `fetch!`, and
  :deadline-ms replaces `derivation-deadline-ms`."
  [{:keys [deadline-ms] :or {deadline-ms derivation-deadline-ms} :as opts}]
  (server/wrap-security-headers
   (fn [{:keys [uri request-method body query-string]}]
     (try
       (let [t (now)
             params (server/parse-query query-string)
             from-url (fn [render content-type]
                        (if-let [u (peek (get params "bundle"))]
                          (let [f (rederive/fetch! u (dissoc opts :deadline-ms))]
                         (try {:status 200
                               :headers {"Content-Type" content-type
                                         ;; a minute, matching the cache: a
                                         ;; badge nobody re-derives is a
                                         ;; badge that has stopped being one
                                         "Cache-Control" "public, max-age=60"}
                               :body (render (derivation-for f t deadline-ms) {:source u})}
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
                  :body (pr-str (derivation-for f t deadline-ms))}
                 (finally (.delete f)))))

        {:status 404 :headers {"Content-Type" "text/plain; charset=utf-8"}
         :body "tik: not found — GET / lists what this serves\n"}))
    (catch Throwable e
      {:status 400 :headers {"Content-Type" "text/plain; charset=utf-8"}
       :body (str "tik: " (or (ex-message e) (.getName (class e))) "\n")})))
   {:csp page-csp}))

(def handler
  "The ring handler `tik-server rederive` runs: `make-handler` with the real
  network and resolver."
  (make-handler nil))

(def ^:private default-host
  "The address `tik-server rederive` binds unless --host names another: the
  loopback, so a service started to try it out answers only this
  machine. A service meant for others names its address, such as
  0.0.0.0 in a container."
  "127.0.0.1")

(defn cmd-rederive-service
  "rederive [--port N] [--host H]: serve `tik rederive` over HTTP until
  killed, on --host (the loopback unless given) and --port (7788)."
  [{:keys [opts]}]
  (let [port (if-let [p (:port opts)]
               (or (parse-long (str p))
                   (die (str "rederive --port must be a number, got " p)))
               7788)
        host (let [h (:host opts)]
               (cond (nil? h) default-host
                     (and (string? h) (not (str/blank? h))) h
                     :else (die "rederive --host needs an address, such as 0.0.0.0")))]
    ;; the service derives bundles for anybody, so every request may send
    ;; the largest bundle it reads
    (front/run-server handler {:host host :port port :body-limit front/max-body-bytes})
    (println (str "tik rederive live at http://" (if (str/includes? host ":") (str "[" host "]") host) ":" port
                  "  (stateless; ctrl-c stops)"))
    (println "  POST /rederive          a bundle as the body -> EDN")
    (println "  GET  /derivation?bundle=<url>")
    (println "  GET  /badge.svg?bundle=<url>")
    @(promise)))

