;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.forge
  "Forge-neutral CI failure tracking (ADR 0019 inbound): failed runs
  become ci-failure tickets, one per failure STREAK, the consecutive
  failed runs of one workflow on one branch, from the first failure after
  a green run up to the next green run. tik.github and tik.gitlab turn
  their forge's runs into the run shape below; everything else is shared.

  Every event is a pure function of the forge's run history and the
  bridge's actor (ADR 0021). The ticket id hashes (host, repository id,
  workflow, branch, first failed run id); each event's :at is a
  timestamp the forge never rewrites; every event after the create names
  the create as its only parent. Two replicas whose bridges sign as the
  same actor therefore mint byte-identical events, and the union keeps
  one.

  The actor is part of every event's bytes, so two bridges signing as
  different actors mint different creates for one streak, and a ticket
  has one root (ADR 0004). A bridge therefore looks up the ticket by the
  id the history determines before it mints a create: when the store
  holds a :ticket/create of that id, by whichever actor, the bridge
  mints no create of its own and parents its facts on the one it found
  (`streak-events` with :create-id). Bridges with different actors that
  poll before either has seen the other's create still mint two roots;
  the admission gate then keeps whichever arrives second out of every
  store, and its bridge joins the other on its next poll.

  The streak's first run is a property of the history, never of what
  this replica has already stored, so a streak whose start lies beyond
  the fetched history is skipped rather than guessed.

  A run is
    {:id :number :attempt :conclusion :workflow-id :workflow :branch
     :head-sha :url :created-at :started-at :repo-id :repo :event :actor
     :title}
  with :created-at shared by every attempt of the run and :started-at
  fixed per attempt (ISO-8601 strings).

  Also here: the JSON-over-HTTP getter every forge adapter injects, and
  the SSH port forward for an API that only listens on its own host."
  (:require [briko.http :as http]
            [briko.http.json :as hjson]
            [briko.net :as net]
            [briko.ssh-tunnel :as ssh-tunnel]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.event :as event]
            [tik.store.protocol :as store])
  (:import (java.net URI URLEncoder)
           (java.time Instant)))

;; ---------------------------------------------------------------- streaks

(defn classify
  "A completed run is :fail, :green, or nil. Cancelled, skipped and neutral
  runs say nothing about the workflow's health, so they neither extend nor
  end a streak. `cfg` holds the :failing and :green conclusion sets."
  [{:keys [failing green]} {:keys [conclusion]}]
  (condp contains? conclusion
    failing :fail
    green :green
    nil))

(defn run-order
  "The order of a run among its workflow's runs: by run number, then by id."
  [r] [(long (or (:number r) 0)) (long (or (:id r) 0))])

(defn streaks
  "Partition one workflow's completed runs on one branch into streaks.
  `complete?` says the runs reach back to the workflow's first run on
  that branch, so a failure with nothing before it starts a streak.

  Returns maps of
    {:failed [runs…] :green run-or-nil :known-start? bool}   a streak
    {:rerun run}                                              a green retry

  A retry that turned green replaces the failed run in the forge's
  listing, so a streak may have been opened on that run id; the caller
  closes such a ticket if it exists. A retry shows as :attempt > 1, or,
  with :retry-in-place in `cfg` (a forge that keeps neither an attempt
  count nor the failed attempt), any green run may be one."
  [cfg runs complete?]
  (let [ordered (sort-by run-order runs)
        step (fn [{:keys [failed known] :as acc} r]
               (case (classify cfg r)
                 :fail (update acc :failed conj r)
                 :green (cond-> (assoc acc :failed [] :known true)
                          (seq failed)
                          (update :out conj {:failed failed :green r :known-start? known})
                          (or (:retry-in-place cfg) (> (long (or (:attempt r) 1)) 1))
                          (update :out conj {:rerun r}))
                 acc))
        {:keys [out failed known]} (reduce step {:out [] :failed [] :known complete?}
                                           ordered)]
    (cond-> out
      (seq failed) (conj {:failed failed :green nil :known-start? known}))))

(defn name-uuid
  "A UUIDv8 from SHA-256 over `s`, the shape mail tickets use (ADR 0006's
  one-algorithm policy)."
  [s]
  (let [hex (canonical/sha256-hex s)
        msb (Long/parseUnsignedLong (subs hex 0 16) 16)
        lsb (Long/parseUnsignedLong (subs hex 16 32) 16)]
    (java.util.UUID. (bit-or (bit-and msb (bit-not 0xF000)) 0x8000)
                     (bit-or (bit-and lsb 0x3FFFFFFFFFFFFFFF) Long/MIN_VALUE))))

(defn ticket-id
  "The streak's ticket id: a pure function of where it happened and the
  run that started it. The repository enters by the forge's numeric id,
  so a rename does not fork a streak, and the `tik/ci` prefix keeps the
  id space apart from issue tickets."
  [host repo-id workflow-id branch start-run-id]
  (name-uuid (str "tik/ci " host " " repo-id " " workflow-id " " branch " " start-run-id)))

(defn created-at
  "The instant the forge created `run`."
  ^Instant [run] (Instant/parse (:created-at run)))

(defn run-at
  "When this attempt of the run started."
  ^Instant [run]
  (Instant/parse (or (:started-at run) (:created-at run))))

(defn run-blob
  "The artifact text recorded for one failed run. Only fields fixed once a
  run attempt has completed go in, so every replica writes the same bytes."
  [run]
  (str/join "\n"
            [(str "run " (:id run) " attempt " (or (:attempt run) 1) " #" (:number run))
             (str "url: " (:url run))
             (str "conclusion: " (:conclusion run))
             (str "event: " (:event run))
             (str "head: " (:head-sha run))
             (str "title: " (:title run))
             (str "actor: " (:actor run))
             (str "started: " (or (:started-at run) (:created-at run)))
             ""]))

(defn blob-hash
  "The content address of `text` as a blob, its UTF-8 bytes hashed as tik attach hashes them."
  [^String text]
  (canonical/address-of-bytes (.getBytes text "UTF-8")))

(defn run-artifact-path
  "The artifact path of one attempt of `run`, ci/run/<id>/<attempt>."
  [run]
  (str "ci/run/" (:id run) "/" (or (:attempt run) 1)))

(defn green-event
  "The bridge's word that the workflow passed again after the streak."
  [{:keys [actor clamp]} ticket create-id run]
  (event/assert-fact {:ticket ticket :actor actor :at (clamp (run-at run))
                      :parents #{create-id}
                      :path [:forge :green-run] :value (:url run)}))

(defn streak-ticket-id
  "The id of the ticket that tracks the failure streak `run` belongs to on its host, repository, workflow and branch."
  [{:keys [host branch workflow-id]} run]
  (ticket-id host (:repo-id run) workflow-id branch (:id run)))

(defn streak-events
  "The events and blobs one streak contributes. `ctx` carries the forge
  host, the repository coordinates (with :repo-key, the store-wide [:repo]
  value shared with tickets made inside a checkout), the bridge actor, the
  pinned process, and a `clamp` function applied to every :at
  (cli-core/claimed-at in production). With :create-id, the id of the
  ticket's :ticket/create the store already holds, no create is minted
  and every fact names that one as its parent."
  [{:keys [host repo repo-key branch actor process version process-hash clamp create-id]
    :as ctx}
   {:keys [failed green]}]
  (let [start (first failed)
        id (streak-ticket-id ctx start)
        at0 (clamp (created-at start))
        create (when-not create-id
                 (event/create-ticket
                  {:ticket id :actor actor :at at0
                   :title (str repo ": " (:workflow start) " failing on " branch)
                   :process process :version version :process-hash process-hash}))
        cid (or create-id (:event/id create))
        fact (fn [path value]
               (event/assert-fact {:ticket id :actor actor :at at0 :parents #{cid}
                                   :path path :value value}))
        blobs (into {} (map (fn [r] (let [t (run-blob r)] [(blob-hash t) t]))) failed)
        attach (fn [r]
                 (event/attach-artifact
                  {:ticket id :actor actor :at (clamp (run-at r)) :parents #{cid}
                   :path (run-artifact-path r) :hash (blob-hash (run-blob r))}))]
    {:id id
     :create-id cid
     :blobs blobs
     :events (cond-> (into (if create [create] [])
                           [(fact [:forge :host] host)
                            (fact [:forge :repo] repo)
                            (fact [:forge :owner] (str/join "/" (butlast (str/split repo #"/"))))
                            (fact [:forge :workflow] (:workflow start))
                            (fact [:forge :branch] branch)
                            (fact [:forge :first-run] (:url start))
                            (fact [:forge :head-sha] (:head-sha start))])
               repo-key (conj (fact [:repo] repo-key))
               true (into (map attach) failed)
               green (conj (green-event ctx id cid green)))}))

(defn in-lookback?
  "Is any run of this streak newer than `since`? Older streaks are history
  the bridge does not open tickets for."
  [^Instant since {:keys [failed green rerun]}]
  (boolean (some #(not (.isBefore (run-at %) since))
                 (remove nil? (concat failed [green rerun])))))

;; ---------------------------------------------------------------- http

(def ^:private limits
  "Bounds of every forge request and of the JSON it answers. A page of 100
  workflow runs from the GitHub API measured 1.34 to 1.56 MB on
  2026-11-28 (about 15 KB a run), the organisation's repository list
  343 KB; 16 MiB holds ten such pages. The connect timeout and the
  60-second deadline are the ones the bridges always used, the deadline
  now covering the body as well."
  {:connect-timeout-ms 20000
   :timeout-ms 60000
   :max-bytes (* 16 1024 1024)})

(defn require-tls!
  "The URI of `url`, refusing plain HTTP anywhere but loopback (where the
  hop is local, or the inside of an SSH forward)."
  [url]
  (let [u (URI/create (str url))
        host (some-> (.getHost u) str/lower-case)]
    (when-not (or (= "https" (some-> (.getScheme u) str/lower-case))
                  (net/loopback-host? host))
      (throw (ex-info (str "refusing a non-HTTPS API URL: " url)
                      {:reason :forge/insecure-url :url (str url)})))
    u))

(defn- query-string
  "The URL query string of the parameters in `q`, those whose value is nil left out."
  [q]
  (str/join "&" (for [[k v] q :when (some? v)]
                  (str (name k) "=" (URLEncoder/encode (str v) "UTF-8")))))

(def ^:private retry-pauses-ms
  "Milliseconds to wait before each repeat of a request the server failed
  transiently (5xx, or a rate limit within briko.http.json's wait bound);
  its length is how many repeats a request gets."
  [2000 10000])

(defn- address
  "The scheme, host and port of `u`, the part of an API URL that is safe to print."
  [^URI u]
  (str (.getScheme u) "://" (.getHost u) (when (pos? (.getPort u)) (str ":" (.getPort u)))))

(def ^:private unreachable-types
  "The refusals of briko.http that mean the server could not be reached:
  refused, timed out, failing the TLS handshake, or answering past the
  deadline."
  #{::http/connect-failed ::http/connect-timeout ::http/tls-failed ::http/timeout
    ::http/idle-timeout ::http/failed ::http/interrupted})

(defn- refused!
  "Throws the ex-info of this namespace for `e`, a refusal of
  briko.http.json or briko.http of the request for `what` (a path or an
  RPC method, under the key `what-key`) to the API `label` at `u`: an
  answer outside 2xx is :forge/http with its status and the start of the
  body, plus :rate-limited? true and the :wait-ms the server named when
  it was a rate limit, a body that is not one JSON value :forge/json, a body over the
  limit :forge/too-large, and a server that cannot be reached
  :forge/unreachable, naming the address and the cause. Anything else is
  rethrown."
  [label ^URI u what-key what ^clojure.lang.ExceptionInfo e]
  (let [{:keys [type status excerpt limit]} (ex-data e)
        cause (or (ex-cause e) e)]
    (cond
      (and status (hjson/refusal? e))
      (throw (ex-info (str label " " status " for " what (when excerpt (str ": " excerpt)))
                      (cond-> {:reason :forge/http :status status what-key what}
                        (= ::hjson/rate-limited type) (assoc :rate-limited? true)
                        (:wait-ms (ex-data e)) (assoc :wait-ms (:wait-ms (ex-data e))))
                      e))

      (= ::hjson/decode type)
      (throw (ex-info (str label " returned non-JSON for " what) {:reason :forge/json what-key what} e))

      (= ::http/too-large type)
      (throw (ex-info (str label " answered with more than " limit " bytes at " (address u))
                      {:reason :forge/too-large :url (str u) :limit limit} e))

      (unreachable-types type)
      (throw (ex-info (str label " unreachable at " (address u)
                           ": " (.getSimpleName (class cause))
                           (when-let [m (not-empty (ex-message cause))] (str ": " m)))
                      {:reason :forge/unreachable :url (str u)} cause))

      :else (throw e))))

(defn- observing
  "The `briko.http/Transport` `inner` (`briko.http/jdk-transport` when
  nil) that hands the status and headers of every response it receives
  to `observe` before `briko.http/request` reads the body."
  [inner observe]
  (let [inner (or inner http/jdk-transport)]
    (reify http/Transport
      (-open [_ opts]
        (let [c (http/-open inner opts)]
          (reify http/Connection
            (-send [_ hop]
              (let [r (http/-send c hop)]
                (observe (select-keys r [:status :headers]))
                r))
            (-close [_] (http/-close c))))))))

(defn- request-options
  "The briko.http.json options of a forge request: the forge limits, the
  JSON read with keyword keys within them, `headers` without blank
  values, and `http-opts`, any of :transport, :clock and :retry-pauses-ms.
  With :observe in `http-opts`, every response's {:status :headers} goes to
  that function as it arrives."
  [headers http-opts]
  (cond-> (merge limits
                 {:json {:keys :keyword}
                  :headers (into {} (filter (comp seq val)) headers)
                  :retry-pauses-ms retry-pauses-ms}
                 (select-keys http-opts [:transport :clock :retry-pauses-ms]))
    (:observe http-opts) (assoc :transport (observing (:transport http-opts) (:observe http-opts)))))

(defn- header
  "The first value of the lower-case header `n` in `headers`, as
  briko.http answers them, trimmed; nil when absent."
  [headers n]
  (some-> (first (get headers n)) str/trim))

(defn rate
  "The primary rate limit the response `headers` report, as {:remaining
  n :reset epoch-seconds}, each key present only when its
  X-RateLimit-* header holds a number."
  [headers]
  (let [n (fn [h] (let [v (header headers h)]
                    (when (and v (re-matches #"[0-9]{1,12}" v)) (parse-long v))))]
    (cond-> {}
      (n "x-ratelimit-remaining") (assoc :remaining (n "x-ratelimit-remaining"))
      (n "x-ratelimit-reset") (assoc :reset (n "x-ratelimit-reset")))))

(defn json-getter
  "A `get-json` ((path query-map) -> parsed JSON) over the API at `base`,
  sending `headers` with every request. `label` names the API in errors,
  which carry {:reason :forge/http :status n}, {:reason :forge/json},
  {:reason :forge/too-large} or {:reason :forge/unreachable}. A 5xx or
  rate-limited answer is repeated (briko.http.json/get-json) before it
  becomes one. `opts` may give the briko.http :transport, the
  briko.http.json :clock and :retry-pauses-ms, for tests, and :observe,
  a function given every response's {:status :headers}."
  ([label base headers] (json-getter label base headers nil))
  ([label base headers opts]
   (let [base (str/replace (str base) #"/+$" "")
         req-opts (request-options (assoc headers "User-Agent" "tik-bridge") opts)]
     (fn [path q]
       (let [url (str base path (when (seq q) (str "?" (query-string q))))
             u (require-tls! url)]
         (try (hjson/get-json (str u) req-opts)
              (catch clojure.lang.ExceptionInfo e
                (refused! label u :path path e))))))))

(defn conditional-getter
  "A `get-json?` ((path query-map etag) -> answer) over the API at `base`
  that sends `etag`, when not nil, as If-None-Match. The answer is
  {:modified? true :body parsed-json :etag e :rate r} for a 2xx, :etag
  the ETag it carried or nil, and {:modified? false :etag etag :rate r}
  for a 304 to a request that carried one; :rate is `rate` of the final
  response. A 304 GitHub answers this way does not count against the
  primary rate limit. Everything else, the refusals among them, as for
  `json-getter`, whose options it takes as `http-opts`."
  ([label base headers] (conditional-getter label base headers nil))
  ([label base headers http-opts]
   (fn [path q etag]
     (let [seen (atom nil)
           get-json (json-getter label base
                                 (cond-> headers etag (assoc "If-None-Match" etag))
                                 (assoc http-opts :observe (fn [r]
                                                        (reset! seen r)
                                                        (when-let [f (:observe http-opts)] (f r)))))]
       (try
         (let [body (get-json path q)
               hs (:headers @seen)]
           {:modified? true :body body :etag (header hs "etag") :rate (rate hs)})
         (catch clojure.lang.ExceptionInfo e
           (if (and etag (= 304 (:status (ex-data e))))
             {:modified? false :etag etag :rate (rate (:headers @seen))}
             (throw e))))))))

(defn json-poster
  "A `post-json` (body -> parsed JSON) that POSTs `body` as JSON to `url`
  and reads the answer within the forge limits, for a read-only query
  endpoint such as GitHub's GraphQL API. The call is declared idempotent,
  so a 5xx or rate-limited answer is repeated; nothing that changes state
  may go through it. Every answer outside 2xx is an error, a 304 among
  them: a POST carries no validator, so a 304 is a misbehaving hop and
  never means \"unchanged\". `label` names the API and `what` the query in
  errors, which carry {:reason :forge/http :status n}, {:reason
  :forge/json}, {:reason :forge/too-large} or {:reason :forge/unreachable}.
  `poster-opts` as the options of `json-getter`, plus :max-bytes to
  narrow the body limit."
  ([label url headers what] (json-poster label url headers what nil))
  ([label url headers what {:keys [max-bytes] :as poster-opts}]
   (let [u (require-tls! url)
         req-opts (cond-> (assoc (request-options (assoc headers "User-Agent" "tik-bridge") poster-opts)
                                 :idempotent? true)
                    max-bytes (assoc :max-bytes max-bytes))]
     (fn [body]
       (let [r (try (hjson/post-json (str u) body req-opts)
                    (catch clojure.lang.ExceptionInfo e
                      (refused! label u :query what e)))]
         (when-not (map? r)
           (throw (ex-info (str label " returned no JSON object for " what)
                           {:reason :forge/json :query what})))
         r)))))

;; HTTP 200 carries both results and errors in JSON-RPC, so `json-rpc-caller`
;; reads the error member itself.
(defn json-rpc-caller
  "A `call` ((service method & args) -> result) over the JSON-RPC 2.0
  endpoint at `url`, Odoo's `/jsonrpc` shape: params {:service :method
  :args}. `label` names the API in errors, which carry {:reason
  :forge/http :status n}, {:reason :forge/json}, {:reason :forge/rpc},
  {:reason :forge/too-large} or {:reason :forge/unreachable}.
  Only read-only methods may go through it: the call is declared
  idempotent (briko.http.json/post-json), so a 5xx or rate-limited
  answer is repeated. `opts` as for `json-getter`."
  ([label url] (json-rpc-caller label url nil))
  ([label url opts]
   (let [u (require-tls! url)
         req-opts (assoc (request-options {"User-Agent" "tik-bridge"} opts) :idempotent? true)]
     (fn [service method & args]
       (let [r (try (hjson/post-json (str u) {:jsonrpc "2.0" :method "call" :id 1
                                               :params {:service service :method method :args (vec args)}}
                                     req-opts)
                    (catch clojure.lang.ExceptionInfo e
                      (refused! label u :method method e)))]
         (when-not (map? r)
           (throw (ex-info (str label " returned non-JSON for " method)
                           {:reason :forge/json :method method})))
         (if-let [e (:error r)]
           (let [msg (str (or (get-in e [:data :message]) (:message e)))]
             (throw (ex-info (str label " refused " method ": " (subs msg 0 (min 300 (count msg))))
                             {:reason :forge/rpc :method method})))
           (:result r)))))))

(def per-page 100)

(defn paged
  "Every item across pages of a page/per_page list endpoint; `items`
  extracts the page's list from the parsed body."
  [get-json path q items max-pages]
  (loop [page 1 acc []]
    (let [xs (items (get-json path (assoc q :per_page per-page :page page)))
          acc (into acc xs)]
      (if (and (= per-page (count xs)) (< page max-pages))
        (recur (inc page) acc)
        acc))))

;; ---------------------------------------------------------------- tunnel

(defn tunneled-url
  "`url` with its scheme, host and port replaced by the local end of the
  forward. The forwarded target speaks plain HTTP; the hop that leaves
  this machine is the SSH connection."
  [url port]
  (let [u (URI/create (str url))]
    (str "http://127.0.0.1:" port (.getRawPath u))))

(defn with-tunnel
  "Call `f` with the API base to use: `url` itself without a tunnel, else
  the local end of a briko.ssh-tunnel forward of `tunnel` ({:ssh :target},
  optionally :ssh-port) held open for the call. ssh runs through the
  briko.process Runner `runner` (the local one when nil). An invalid
  tunnel, an ssh that exits early and a forward that never accepts are
  briko.ssh-tunnel refusals."
  ([tunnel url f] (with-tunnel tunnel url nil f))
  ([tunnel url runner f]
   (if tunnel
     (ssh-tunnel/with-tunnel tunnel (cond-> {} runner (assoc :runner runner))
       (fn [port] (f (tunneled-url url port))))
     (f url))))

;; ---------------------------------------------------------------- store side

(defn write-blob!
  "Store `text` as the blob `hash` of ticket `id` through the store `s`,
  which checks the hash and, in a replica, names the blob in the outbox
  so a push submits it."
  [s id hash ^String text]
  (store/put-blob! s id hash (.getBytes text "UTF-8")))
