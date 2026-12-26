;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.board-http
  "The board's HTTP routes (ADR 0047): the per-role inbox at /, its data
  at /inbox.edn and /inbox.json, the full board at /board, one ticket's
  explanation at /explain/<id>, and passkey sign-in.

  The server holds no key and writes nothing. A session only selects the
  view of the actor its passkey is bound to; every other view is open to
  whoever can reach the board, as the board always was. Sessions,
  challenges and signature counters live in memory, so a restart signs
  everybody out.

  Every response carries a policy that allows no inline script, no
  external load and no framing, and every POST must come from the
  board's own localhost origin with the double-submitted CSRF token."
  (:require [clojure.string :as str]
            [briko.json :as json]
            [briko.loopback :as loopback]
            [tik.board :as board]
            [tik.cli-core :as core :refer [now resolve-id-soft the-store]]
            [tik.cose :as cose]
            [tik.derivation-cache :as dc]
            [tik.inspect :as inspect]
            [tik.next :as next-lens]
            [tik.passkey :as passkey]
            [tik.query :as query]
            [tik.render :refer [json-encode sid]]
            [tik.webauthn :as webauthn])
  (:import (java.io InputStream)
           (java.security MessageDigest SecureRandom)))

(set! *warn-on-reflection* true)

(def session-ttl-ms
  "How long a sign-in lasts: one working day."
  (* 8 60 60 1000))

(def challenge-ttl-ms
  "How long an issued WebAuthn challenge may be answered."
  (* 2 60 1000))

(def max-challenges
  "How many challenges may be outstanding; the oldest goes first."
  256)

(def max-sessions
  "How many sessions may be live; the oldest goes first."
  64)

(def max-body
  "The largest POST body read, in bytes. A WebAuthn answer is a few
  kilobytes."
  16384)

(def ^:private rng
  "The source of every challenge, session id and CSRF token."
  (delay (SecureRandom.)))

(defn- random-token
  "`n` random bytes as base64url."
  [n]
  (let [bs (byte-array n)]
    (.nextBytes ^SecureRandom @rng bs)
    (cose/b64url bs)))

(defn state
  "A fresh in-memory state for one store's board: sessions, outstanding
  challenges and the last signature counter seen per credential."
  []
  {:sessions (atom {})
   :challenges (atom {})
   :counters (atom {})})

;; ------------------------------------------------------------ headers

(def csp
  "The policy of every board page: scripts and styles only from the
  board itself, nothing from elsewhere, no frames."
  (str "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
       "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"))

(def full-board-csp
  "The policy of /board, the self-contained board `tik board` writes: its
  one style sheet is inline so the file stands alone, and it runs no
  script at all."
  "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

(defn- hardened
  "Response `r` with the headers every board response carries."
  ([r] (hardened r csp))
  ([r policy]
   (update r :headers merge
           {"Content-Security-Policy" policy
            "X-Content-Type-Options" "nosniff"
            "Referrer-Policy" "no-referrer"
            "Cross-Origin-Opener-Policy" "same-origin"
            "Cross-Origin-Resource-Policy" "same-origin"
            "Cache-Control" "no-store"})))

(defn- respond
  "A hardened response with `status`, `content-type` and `body`."
  [status content-type body]
  (hardened {:status status :headers {"Content-Type" content-type} :body body}))

(defn- json-response
  "A hardened JSON response."
  [status data]
  (respond status "application/json" (json-encode data)))

;; ------------------------------------------------------------ cookies

(defn cookies
  "The cookies of `request` as a map of strings; a name given twice keeps
  its first value."
  [request]
  (reduce (fn [m part]
            (let [[k v] (str/split (str/trim part) #"=" 2)]
              (if (and (seq k) v (not (contains? m k))) (assoc m k v) m)))
          {}
          (str/split (str (get-in request [:headers "cookie"])) #";")))

(defn- cookie
  "A Set-Cookie value: host-only, HttpOnly, SameSite=Strict, scoped to
  the store's `base` path. `max-age` 0 removes it."
  [name value base max-age]
  (str name "=" value "; Path=" base "; HttpOnly; SameSite=Strict"
       (when max-age (str "; Max-Age=" max-age))))

(defn- with-cookies
  "Response `r` setting the cookies `cs`."
  [r cs]
  (if (seq cs) (assoc-in r [:headers "Set-Cookie"] (vec cs)) r))

(defn- same-token?
  "Whether two tokens are equal, compared in constant time."
  [a b]
  (boolean (and (string? a) (string? b)
                (MessageDigest/isEqual (.getBytes ^String a "UTF-8") (.getBytes ^String b "UTF-8")))))

;; ------------------------------------------------------------ sessions

(defn- prune
  "`m` without its expired entries (`:expires` before `t-ms`), and with
  at most `cap` of the rest, keeping the newest."
  [m t-ms cap]
  (let [live (into {} (filter #(> (:expires (val %)) t-ms)) m)]
    (if (<= (count live) cap)
      live
      (into {} (take-last cap (sort-by (comp :expires val) live))))))

(defn session-actor
  "The actor of `request`'s live session in `st`, or nil."
  [st request t-ms]
  (when-let [sid* (get (cookies request) "tik_session")]
    (when-let [{:keys [actor expires]} (get @(:sessions st) sid*)]
      (when (> expires t-ms) actor))))

(defn- issue-challenge!
  "A fresh challenge for ceremony `kind`, remembered in `st` until it is
  answered or expires; its base64url text."
  [st kind t-ms]
  (let [c (random-token 32)]
    (swap! (:challenges st) #(assoc (prune % t-ms max-challenges)
                                    c {:kind kind :expires (+ t-ms challenge-ttl-ms)}))
    c))

(defn- take-challenge!
  "The bytes of challenge `c` when `st` issued it for `kind` and it has
  not expired, else nil. A challenge is taken whatever the outcome, so
  no answer is checked twice against it."
  [st c kind t-ms]
  (when (string? c)
    (let [[old _] (swap-vals! (:challenges st) dissoc c)
          issued (get old c)]
      (when (and issued (= kind (:kind issued)) (> (:expires issued) t-ms))
        (cose/unb64url c)))))

;; ------------------------------------------------------------ requests

(defn- read-body
  "The body of `request` as a string of at most `max-body` bytes, or nil
  when it is longer."
  [request]
  (let [b (:body request)]
    (cond
      (nil? b) ""
      (string? b) (when (<= (count (.getBytes ^String b "UTF-8")) max-body) b)
      (instance? InputStream b)
      (let [bs (.readNBytes ^InputStream b (inc max-body))]
        (when (<= (count bs) max-body) (String. ^bytes bs "UTF-8")))
      :else nil)))

(defn origin-of
  "The origin a browser shows for a board on `port` of localhost."
  [port]
  (webauthn/host-origin port))

(defn post-refusal
  "Why a POST must not run, or nil: it must name the board's localhost
  origin, say it came from the same origin, and carry the CSRF cookie's
  value in the X-Tik-CSRF header or the `csrf` form field `form-csrf`."
  [request port form-csrf]
  (let [h (:headers request)
        jar (get (cookies request) "tik_csrf")]
    (cond
      (not= (origin-of port) (get h "origin"))
      "the request does not come from the board's localhost origin"

      (not= "same-origin" (get h "sec-fetch-site"))
      "the request does not come from the board's own pages"

      (not (or (same-token? jar (get h "x-tik-csrf")) (same-token? jar form-csrf)))
      "the request carries no valid CSRF token; reload the page")))

(defn passkeys-offered?
  "Whether a server bound to `host` offers passkey sign-in: only on
  loopback, where localhost is the relying party."
  [host]
  (loopback/loopback-literal? (str host)))

(defn- reachable?
  "Whether `request` reached the board as localhost on `port`, the one
  address WebAuthn accepts for it."
  [request port]
  (= (str "localhost:" port) (some-> (get-in request [:headers "host"]) str/lower-case)))

;; ------------------------------------------------------------ the view

(defn board-input
  "What the view needs from the store at instant `t`: the per-ticket
  contributions `tik next` reads (tik.inspect/inbox-tickets) and the
  count of settled tickets. The one place the board reads the store, so
  a cached derivation plugs in here."
  [t]
  (let [{:keys [per-ticket settled]} (inspect/inbox-tickets (the-store) t false)]
    {:per-ticket per-ticket :settled settled}))

(defn- the-view
  "The view `request` selects, for the session's `actor` or nil."
  [request actor]
  (let [t (now)
        params (board/query-params (:query-string request))
        input (board-input t)
        mine? (and actor (not= "all" (get params "roles")))
        index (next-lens/role-index (:per-ticket input))]
    (board/view (assoc input :actor actor :mine? mine? :at (str t) :index index)
                (board/selection params index actor))))

(defn- registry-hint
  "The identity-registry ticket a binding goes on, as the bind command
  names it: its short id when the store has exactly one."
  []
  (let [ids (core/registry-ticket-ids (the-store))]
    (if (= 1 (count ids)) (sid (first ids)) "<registry-ticket>")))

(defn- page-ctx
  "What every page's top bar needs."
  [{:keys [host]} actor csrf store-name]
  {:store store-name :actor actor :csrf csrf :login? (passkeys-offered? host)})

;; ------------------------------------------------------------ handlers

(defn- ceremony
  "Run `f` over the parsed JSON body of `request`, answering a refusal as
  400 with its words; `f` returns a response."
  [request f]
  (let [raw (read-body request)
        body (when raw (try (json/parse-string raw {:max-bytes max-body}) (catch Exception _ nil)))]
    (if-not (map? body)
      (json-response 400 {:error "The request body is not a JSON object of at most 16 KiB."})
      (try (f body)
           (catch clojure.lang.ExceptionInfo e
             (if (cose/refusal e)
               (json-response 400 {:error (str "Refused: " (ex-message e) ".")})
               (throw e)))))))

(defn- login!
  "Verify a sign-in answer and open a session for the actor its passkey
  is bound to."
  [st {:keys [port base]} body t-ms]
  (let [challenge (take-challenge! st (webauthn/claimed-challenge body) :login t-ms)
        binding (get (passkey/trusted (the-store) (core/root)) (get body "id"))]
    (cond
      (nil? challenge)
      (json-response 400 {:error "The sign-in took too long or was already used. Try again."})

      (nil? binding)
      (json-response 403 {:error (str "This passkey is not bound to an actor in this store. "
                                      "Create the binding with tik passkey bind, signed by your actor's key.")})

      :else
      (let [{:keys [sign-count]} (webauthn/assertion body (:public-key binding)
                                                     {:challenge challenge :origin (origin-of port)
                                                      :rp-id passkey/rp-id})
            cred (get body "id")
            [old _] (swap-vals! (:counters st)
                                (fn [m] (if (pos? sign-count) (assoc m cred sign-count) m)))
            last-seen (get old cred 0)]
        (if (and (pos? sign-count) (<= sign-count last-seen))
          (json-response 403 {:error "The key's signature counter went backwards, which a cloned key would do. Sign-in refused."})
          (let [session (random-token 32)
                csrf (random-token 32)]
            (swap! (:sessions st) #(assoc (prune % t-ms (dec max-sessions))
                                          session {:actor (:actor binding)
                                                   :credential cred
                                                   :expires (+ t-ms session-ttl-ms)}))
            (with-cookies (json-response 200 {:actor (:actor binding)})
              [(cookie "tik_session" session base (quot session-ttl-ms 1000))
               (cookie "tik_csrf" csrf base nil)])))))))

(defn- register!
  "Check a passkey registration answer and hand back the command that
  binds it. Nothing is stored: the binding is the actor's signed event."
  [st {:keys [port]} body t-ms]
  (let [challenge (take-challenge! st (webauthn/claimed-challenge body) :register t-ms)]
    (if (nil? challenge)
      (json-response 400 {:error "The registration took too long or was already used. Try again."})
      (let [{:keys [credential-id public-key alg]}
            (webauthn/registration body {:challenge challenge :origin (origin-of port)
                                         :rp-id passkey/rp-id})]
        (json-response 200 {:credentialId credential-id
                            :publicKey public-key
                            :alg (name alg)
                            :command (str "tik passkey bind " (registry-hint) " "
                                          credential-id " " public-key)})))))

(defn- html
  "An HTML response whose page carries CSRF token `csrf`, setting the
  cookie when the request had none."
  [status body csrf fresh? base]
  (cond-> (respond status "text/html; charset=utf-8" body)
    fresh? (with-cookies [(cookie "tik_csrf" csrf base nil)])))

(defn- explain-html
  "One ticket's explanation as a page: its title and `tik explain`'s
  text, below /explain/. The title is read off the record the
  explanation was answered from, so a warm ticket is not read at all."
  [id store-name]
  (let [text (str/replace (with-out-str (inspect/cmd-explain {:pos [(str id)] :opts {}}))
                          #"\u001b\[[0-9;]*m" "")
        title (:title (dc/record-of (the-store) (now) id))]
    (board/page (str (or store-name "tik") ": " title)
                (str "<a class=\"skip\" href=\"#work\">Skip to the explanation</a>"
                     (board/bar {:store store-name})
                     "<div class=\"layout single\"><main id=\"work\" tabindex=\"-1\">"
                     "<p><a href=\"../\">Back to the board</a></p>"
                     "<h1>" (query/html-escape title) "</h1>"
                     "<p class=\"lede\"><span class=\"id\">" (query/html-escape (str id)) "</span></p>"
                     "<pre class=\"explain\">" (query/html-escape text) "</pre>"
                     "<p><a href=\"" (query/html-escape (str id)) ".edn\">This explanation as EDN</a></p>"
                     "</main></div>")
                false nil "../")))

(defn handler
  "The ring handler of the board's routes for one store, or a function
  answering nil for a request it does not serve. `opts` holds the
  server's :host and :port; `st` its `state`. The request may carry
  :tik/base (the store's path prefix, \"/\" by default) and :tik/store
  (the store's name)."
  [{:keys [host port] :as opts} st]
  (let [offered? (passkeys-offered? host)]
    (fn [{:keys [uri request-method] :as request}]
      (let [t-ms (System/currentTimeMillis)
            base (or (:tik/base request) "/")
            store-name (:tik/store request)
            actor (session-actor st request t-ms)
            jar (get (cookies request) "tik_csrf")
            fresh? (not (and (string? jar) (re-matches #"[A-Za-z0-9_-]{43}" jar)))
            csrf (if fresh? (random-token 32) jar)
            ctx (page-ctx opts actor csrf store-name)
            local-url (str (origin-of port) base)
            get? (= :get request-method)
            post? (= :post request-method)]
        (cond
          (and get? (= uri "/"))
          (let [v (the-view request actor)]
            (html (board/status v) (board/inbox-html v ctx) csrf fresh? base))

          (and get? (#{"/inbox.edn" "/inbox.json"} uri))
          (let [v (the-view request actor)]
            (if (str/ends-with? uri ".edn")
              (respond (board/status v) "application/edn" (pr-str v))
              (respond (board/status v) "application/json" (json-encode v))))

          (and get? (= uri "/board"))
          (hardened {:status 200
                     :headers {"Content-Type" "text/html; charset=utf-8"}
                     :body (with-out-str (query/cmd-board {:pos []}))}
                    full-board-csp)

          (and get? (= uri "/board.css"))
          (respond 200 "text/css; charset=utf-8" board/css)

          (and get? (= uri "/board.js") offered?)
          (respond 200 "text/javascript; charset=utf-8" board/js)

          (and get? (re-matches #"/explain/[0-9a-f-]+" uri))
          (let [prefix (subs uri (count "/explain/"))]
            (if-let [id (resolve-id-soft (the-store) prefix)]
              (respond 200 "text/html; charset=utf-8" (explain-html id store-name))
              (respond 404 "text/plain; charset=utf-8"
                       (str "tik: no unique ticket matching '" prefix "'\n"))))

          (and get? offered? (= uri "/login"))
          (html 200 (board/login-html ctx (reachable? request port) (str local-url "login")) csrf fresh? base)

          (and get? offered? (= uri "/passkey"))
          (html 200 (board/passkey-html ctx (reachable? request port) (str local-url "passkey")) csrf fresh? base)

          (and post? offered? (#{"/login/options" "/login" "/logout" "/passkey/options" "/passkey/register"} uri))
          (let [form? (= uri "/logout")
                raw (when form? (read-body request))
                form-csrf (when raw (get (board/query-params raw) "csrf"))]
            (if-let [why (post-refusal request port form-csrf)]
              (json-response 403 {:error (str "Refused: " why ".")})
              (case uri
                "/login/options"
                (json-response 200 {:challenge (issue-challenge! st :login t-ms)
                                    :rpId passkey/rp-id
                                    :timeout challenge-ttl-ms})

                "/login"
                (ceremony request #(login! st {:port port :base base} % t-ms))

                "/logout"
                (do (when-let [s (get (cookies request) "tik_session")]
                      (swap! (:sessions st) dissoc s))
                    (with-cookies (hardened {:status 303 :headers {"Location" base} :body ""})
                      [(cookie "tik_session" "" base 0)]))

                "/passkey/options"
                (json-response 200 {:challenge (issue-challenge! st :register t-ms)
                                    :rpId passkey/rp-id
                                    :userId (random-token 16)
                                    :timeout challenge-ttl-ms})

                "/passkey/register"
                (ceremony request #(register! st {:port port} % t-ms)))))

          :else nil)))))
