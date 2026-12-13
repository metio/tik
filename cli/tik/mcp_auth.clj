;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.mcp-auth
  "The signed connection assertion of ADR 0038 point 4: how a client of
  /mcp proves which actor it is without the server holding its key.

  An assertion is the canonical bytes (tik.canonical) of the map

    {:mcp-auth/actor     \"alice\"
     :mcp-auth/origin    \"http://127.0.0.1:7777\"
     :mcp-auth/nonce     \"<at least 128 random bits, base64url>\"
     :mcp-auth/issued-at #inst \"…\"
     :mcp-auth/not-after #inst \"…\"}

  signed with the actor's composite key as an actor proof
  (tik.actor-proof, ADR 0055): under the context `tik-actor-proof`, which
  no event, definition or witness signature uses. It travels as

    Authorization: tik-mcp-auth <base64url(claims)>.<base64url(signature)>

  and is verified against the composite keys the store's `actors` grants
  the claimed actor with `tik-event`, in process.

  It is porcelain authentication. It is never stored, is not an event and
  credits nothing; it selects whose identity-dependent reads a request is
  answered for. Within its validity it is a bearer credential reused on
  every request of a connection, so the replay window equals its
  lifetime: at most 15 minutes, plus 60 seconds of clock skew on either
  side, bound to one server by its origin. The nonce makes each assertion
  distinct in logs and adds no replay protection of its own."
  (:require [briko.json :as json]
            [clojure.string :as str]
            [tik.actor-proof :as actor-proof]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.context :as context]
            [tik.identity :as identity]
            [tik.verify :as verify])
  (:import (java.security SecureRandom)
           (java.time Duration Instant)
           (java.util Base64)))

(def scheme
  "The HTTP authentication scheme an assertion travels under."
  "tik-mcp-auth")

(def ^Duration max-validity
  "The longest an assertion may be valid, from issued-at to not-after."
  (Duration/ofMinutes 15))

(def ^Duration clock-skew
  "How far the server's clock may disagree with the signer's, either way."
  (Duration/ofSeconds 60))

(def ^:private max-header-chars
  "The longest Authorization value read: a composite signature is at
  most 4731 bytes, so an assertion is about 6800 characters and anything
  near this bound is not one."
  12288)

(def ^:private claim-keys
  #{:mcp-auth/actor :mcp-auth/origin :mcp-auth/nonce :mcp-auth/issued-at :mcp-auth/not-after})

(def ^:private nonce-pattern
  "At least 132 bits in base64url (22 characters), at most 256 characters."
  #"[A-Za-z0-9_-]{22,256}")

(defn origin?
  "Whether `s` can be a server's configured origin: an http or https URL
  with a host and no query, fragment or whitespace. It is compared with an
  assertion's :mcp-auth/origin exactly, so an assertion made for one
  server, or one store of a backend, opens no other."
  [s]
  (boolean (and (string? s)
                (re-matches #"https?://[^\s/?#]+(/[^\s?#]*)?" s))))

;; ------------------------------------------------------------ encoding

(defn- b64url ^String [^bytes b]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) b))

(defn- unb64url
  "The bytes `s` encodes in base64url, nil when it encodes none."
  ^bytes [^String s]
  (try (.decode (Base64/getUrlDecoder) s)
       (catch IllegalArgumentException _ nil)))

(defn claims-bytes
  "The canonical bytes of the assertion `claims` (a map of claim-keys)."
  ^bytes [claims]
  (.getBytes ^String (canonical/emit claims) "UTF-8"))

(defn header-value
  "The Authorization value carrying `claims` and their composite actor
  proof `sig`."
  [claims ^bytes sig]
  (str scheme " " (b64url (claims-bytes claims)) "." (b64url sig)))

(defn assertion?
  "Whether the Authorization value `v` names the tik-mcp-auth scheme;
  says nothing about whether it verifies."
  [v]
  (boolean (and (string? v)
                (let [i (str/index-of v " ")]
                  (and i (= scheme (str/lower-case (subs v 0 i))))))))

;; ------------------------------------------------------------ minting

(defn nonce
  "A fresh nonce of 128 random bits, base64url."
  []
  (let [b (byte-array 16)]
    (.nextBytes (SecureRandom.) b)
    (b64url b)))

(defn claims
  "The claims of an assertion for `actor` on the server `origin`, issued
  at `now` and valid for `ttl` (a java.time.Duration of at most
  max-validity)."
  [{:keys [actor origin ^Instant now ^Duration ttl nonce]}]
  (let [at (canonical/normalize-inst now)]
    {:mcp-auth/actor actor
     :mcp-auth/origin origin
     :mcp-auth/nonce nonce
     :mcp-auth/issued-at at
     :mcp-auth/not-after (.plus ^Instant at ttl)}))

(defn mint
  "The Authorization value of a fresh assertion for `actor` on `origin`,
  signed with the composite key file `key`, issued at `now`, valid for
  `ttl`."
  [{:keys [key actor origin now ttl]}]
  (let [c (claims {:actor actor :origin origin :now now :ttl ttl :nonce (nonce)})]
    (header-value c (actor-proof/sign key (claims-bytes c)))))

;; ------------------------------------------------------------ verifying

(defn- refuse [reason] {:refused reason})

(defn- parse-claims
  "The claims `bs` encodes canonically, or a refusal."
  [^bytes bs]
  (let [text (String. bs "UTF-8")
        parsed (try (canonical/parse text) (catch clojure.lang.ExceptionInfo _ ::unreadable))]
    (cond
      (= ::unreadable parsed) (refuse :mcp-auth/malformed)
      (not (and (map? parsed) (= claim-keys (set (keys parsed))))) (refuse :mcp-auth/bad-claims)
      ;; one reading only: the bytes signed are the bytes the claims print to
      (not= text (try (canonical/emit parsed) (catch clojure.lang.ExceptionInfo _ nil)))
      (refuse :mcp-auth/not-canonical)
      :else parsed)))

(defn- claims-problem
  "Why `c` does not hold for a server at `origin` at `now`, or nil."
  [c origin ^Instant now]
  (let [{:mcp-auth/keys [actor nonce issued-at not-after] claimed-origin :mcp-auth/origin} c]
    (cond
      (not (and (identity/principal? actor)
                (string? nonce) (re-matches nonce-pattern nonce)
                (instance? Instant issued-at) (instance? Instant not-after)))
      :mcp-auth/bad-claims
      (not= origin claimed-origin) :mcp-auth/wrong-origin
      (not (.isAfter ^Instant not-after issued-at)) :mcp-auth/bad-claims
      (pos? (compare (Duration/between issued-at not-after) max-validity)) :mcp-auth/too-long-lived
      (.isBefore now (.minus ^Instant issued-at clock-skew)) :mcp-auth/not-yet-valid
      (.isAfter now (.plus ^Instant not-after clock-skew)) :mcp-auth/expired)))

(defn check
  "The verdict on the Authorization value `v` for the server at `origin`
  at `now`: {:actor a} when it is an assertion for that origin, valid at
  `now` and signed by a composite key `registry` lets prove its actor
  (tik.actor-proof), else {:refused reason}. `registry` is
  tik.event-signature/registry of the store's `actors`, nil when it has
  none.

  The reasons, in the order they are judged: :mcp-auth/missing,
  :mcp-auth/malformed, :mcp-auth/not-canonical, :mcp-auth/bad-claims,
  :mcp-auth/wrong-origin, :mcp-auth/too-long-lived,
  :mcp-auth/not-yet-valid, :mcp-auth/expired, :mcp-auth/unverified. The
  signature is judged last, so the cheap checks bound the work an
  unauthenticated request can cause."
  [v {:keys [origin now registry]}]
  (if-not (and (assertion? v) (<= (count v) max-header-chars))
    (refuse (if (string? v) :mcp-auth/malformed :mcp-auth/missing))
    (let [token (str/trim (subs v (inc (str/index-of v " "))))
          [c s & more] (str/split token #"\." -1)
          ^bytes cb (when (and c s (empty? more)) (unb64url c))
          ^bytes sb (when cb (unb64url s))]
      (if-not (and cb sb (pos? (alength cb)) (pos? (alength sb)))
        (refuse :mcp-auth/malformed)
        (let [parsed (parse-claims cb)]
          (if (:refused parsed)
            parsed
            (if-let [problem (claims-problem parsed origin now)]
              (refuse problem)
              (let [actor (:mcp-auth/actor parsed)]
                (if (actor-proof/prover registry actor cb sb)
                  {:actor actor}
                  (refuse :mcp-auth/unverified))))))))))

(defn store-registry
  "The composite keys the `actors` of the store the current context names
  registers (tik.event-signature/registry), nil without the file."
  []
  (verify/composite-registry (core/root)))

(defn check-request
  "`check` of the Authorization header of the ring `request` against the
  store the current context names, at the current time."
  [request origin]
  (check (get-in request [:headers "authorization"])
         {:origin origin :now (Instant/now) :registry (store-registry)}))

;; ------------------------------------------------------------ the verb

(defn cmd-mcp-auth
  "mcp-auth --origin URL [--actor A] [--key F] [--ttl PT15M]: prints the
  headers of a fresh connection assertion as one JSON object, the output
  Claude Code's headersHelper reads. The actor is --actor or TIK_ACTOR,
  the composite key --key or TIK_KEY."
  [{:keys [opts]}]
  (let [origin (:origin opts)
        actor (or (:actor opts) (context/env "TIK_ACTOR"))
        key (core/signing-key opts)
        ttl (try (Duration/parse (str (or (:ttl opts) "PT15M")))
                 (catch java.time.format.DateTimeParseException _ nil))]
    (cond
      (not (origin? origin)) (core/die "mcp-auth needs --origin, the server's origin as it is configured (http[s]://host[:port][/path])")
      (not (identity/principal? actor)) (core/die "mcp-auth needs an actor: --actor or TIK_ACTOR")
      (nil? key) (core/die "mcp-auth needs a key to sign with: --key or TIK_KEY")
      (not (and ttl (pos? (.toMillis ^Duration ttl)) (not (pos? (compare ttl max-validity)))))
      (core/die "mcp-auth --ttl is an ISO-8601 duration above zero and at most PT15M"))
    (println (json/write-string {"Authorization" (mint {:key key :actor actor :origin origin
                                                        :now (Instant/now) :ttl ttl})}))))
