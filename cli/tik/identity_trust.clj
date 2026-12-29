;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.identity-trust
  "The porcelain half of rung 2: what makes a registry binding count, and
  the effective signer set that follows from the ones that do.

  `tik.identity` decides WHICH bindings a log claims and keeps the
  selection pure. Here lives the part that needs cryptography and files:
  checking a binding's id-token against the issuer's signing keys, and
  assembling an allowed-signers view that `tik.sign` can verify against.

  Four rules decide whether a binding counts, and each closes a way of
  claiming somebody else's name.

  **The signature must be the issuer's.** Checked against keys PINNED in
  the store (`<root>/jwks/<issuer>.json`), never fetched at verification
  time. That is what lets a binding be checked on a machine with no
  network, years later, after the IdP has been decommissioned — the
  promise the rest of the ladder makes. Fetching during verification
  would make an old conclusion depend on a live service, which is the
  thing tik refuses everywhere else.

  **The token must be about the subject the attestation names.** Without
  this, a valid token from any subject would endorse a body naming any
  other, and the binding would say something the IdP never asserted.

  **The token must have been live when the binding was written.** The
  attestation's own `:event/at` has to fall inside the token's validity
  window, so a binding means \"this actor presented a working token at
  that moment\" rather than \"this actor once held a token\". Without it a
  leaked, long-expired token would mint a fresh binding today. The window
  is judged on the CLAIMED clock (ADR 0012), so a backdated attestation
  is detectable rather than prevented — a witness countersignature over
  the head is what turns that into evidence.

  **The token must commit to the key it binds.** The id-token is stored
  verbatim in the registry, so anyone who can append to the store can
  read it. Without a commitment, such a writer could copy a genuine
  token into a second binding that names their own key, claim an
  instant inside the token's window, and speak as the actor for that
  window. A binding therefore counts only when the token names
  `key-commitment` of its public key: as the `nonce` of an OIDC login,
  or as the suffix `#<commitment>` of an `aud` entry, which is how a
  workload asks for it, since GitHub issues one audience per token.
  A store whose issuer can carry neither sets `:key-commitment
  :optional` in `oidc.edn`, and `verify` names every binding that rests
  on that.

  **The subject must be allowed to bind that actor.** The token says who
  the IdP thinks the subject is; it says nothing about which actor that
  subject may speak for, and the actor name is whatever the binding
  claims. A platform issuer serves every tenant at once — every GitHub
  repository can obtain a token with the audience a store expects — so
  without a policy any of them could bind `ci`. `:bindings` in `oidc.edn`
  names, per actor, the issuers and subjects that may bind it (ADR 0026).
  A store that declares none is told so by `verify`.

  **A bound key speaks only while its token was live.** The IdP vouched
  for a window, so the key counts for events whose claimed instant falls
  inside the token's validity window, never after: one leaked ephemeral
  key must not sign as the actor for years after the job that held it
  ended. A job that outlives its token binds again with a fresh one.

  **Rotation is additive.** An issuer that rotates signing keys publishes
  the new one alongside the old for a while; re-pinning appends rather
  than replaces, so a token signed by a retired key still verifies. A
  pinned set that loses a key stops verifying the bindings that key
  signed — a real consequence, and the reason re-pinning merges. Keys
  merge by kid and key material (ADR 0027), so new material under a kid
  already pinned joins the old key instead of replacing it."
  (:require [briko.digest :as digest]
            [briko.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.composite-key :as ck]
            [tik.identity :as identity]
            [tik.jwks :as jwks]
            [tik.sign :as sign])
  (:import (java.time Instant)
           (java.util Base64)))

(def default-leeway-seconds
  "Clock skew allowed when judging a token's window against the moment
  the binding was written. Sixty seconds is the usual OIDC allowance."
  60)

(defn- b64url ^bytes [^String s]
  (.decode (Base64/getUrlDecoder) s))

(defn- json-parse
  "A JOSE header or claims set, keys as keywords. A segment that repeats a
  member, or holds anything after its object, is refused rather than read
  one of two ways."
  [s]
  (json/parse-string s {:keys :keyword}))

(defn issuer-slug
  "A pinned-keys filename for an issuer URL. Every character that is not
  unreserved becomes '-', so a hostile issuer string cannot escape the
  jwks directory or collide with a path separator."
  [issuer]
  (-> (str issuer)
      (str/replace #"[^A-Za-z0-9._-]" "-")
      (str/replace #"-{2,}" "-")
      (str/replace #"^-+|-+$" "")))

(defn jwks-file
  "Where an issuer's pinned key set lives."
  ^java.io.File [root issuer]
  (io/file root "jwks" (str (issuer-slug issuer) ".json")))

(defn pinned-jwks
  "The parsed key set pinned for `issuer`, or nil when none is."
  [root issuer]
  (let [f (jwks-file root issuer)]
    (when (.exists f)
      (jwks/parse-jwks (slurp f)))))

(defn- key-identity
  "What makes two pinned keys the same key: the `kid` a token selects by,
  and the key material by its RFC 7638 thumbprint. A key type without a
  thumbprint falls back to its whole JSON form."
  [jwk]
  [(:kid jwk) (or (jwks/thumbprint jwk) (pr-str (into (sorted-map) jwk)))])

(defn merge-jwks
  "Union two key sets by kid and key material. Re-pinning a rotated
  issuer must not retire the key that signed yesterday's binding, so
  this only appends; an issuer that publishes new material under a `kid`
  it used before leaves both pinned, and the verifier tries both."
  [old new*]
  {:keys (first (reduce (fn [[acc seen] k]
                          (let [id (key-identity k)]
                            (if (seen id) [acc seen] [(conj acc k) (conj seen id)])))
                        [[] #{}]
                        (concat (:keys old) (:keys new*))))})

(defn reused-kids
  "The kids under which `new*` publishes key material `old` does not hold
  for that kid: an issuer reusing a name for another key."
  [old new*]
  (let [held (set (map key-identity (:keys old)))
        old-kids (set (keep :kid (:keys old)))]
    (into (sorted-set)
          (comp (filter #(contains? old-kids (:kid %)))
                (remove #(held (key-identity %)))
                (map (comp str :kid)))
          (:keys new*))))

(defn token-signed-by?
  "Does a key in the parsed key set `jwks` verify `id-token`'s signature?
  False for anything malformed rather than an exception."
  [jwks id-token]
  (let [[h p sig] (str/split (str id-token) #"\.")]
    (boolean
     (when (and (map? jwks) (not (str/blank? (str p))) (not (str/blank? (str sig))))
       (try ((jwks/verifier jwks) (str h "." p) (b64url sig)
                                  (json-parse (String. (b64url h) "UTF-8")))
            (catch Exception _ false))))))

(defn token-issuer
  "The issuer a token's `claims` speak for: `iss`, or for a SPIFFE JWT-SVID
  that omits it, the trust domain its `sub` names (`spiffe://example.org`
  for `spiffe://example.org/ns/ci`). The SPIFFE JWT-SVID format makes
  `iss` optional because the trust domain already identifies who signs."
  [claims]
  (let [iss (:iss claims)
        sub (:sub claims)]
    (cond
      (and (string? iss) (not (str/blank? iss))) iss
      (string? sub) (some->> (re-matches #"(spiffe://[^/?#]+)(/.*)?" sub) second)
      :else nil)))

(defn token-claims
  "A token's claims without checking anything — for reporting only.
  Never a basis for trust; `binding-status` is."
  [id-token]
  (try (let [p (second (str/split (str id-token) #"\."))]
         (when-not (str/blank? (str p))
           (json-parse (String. (b64url p) "UTF-8"))))
       (catch Exception _ nil)))

(defn token-header
  "A token's JOSE header without checking anything — where the `kid`
  that selects the issuer key lives."
  [id-token]
  (try (let [h (first (str/split (str id-token) #"\."))]
         (when-not (str/blank? (str h))
           (json-parse (String. (b64url h) "UTF-8"))))
       (catch Exception _ nil)))

(defn expected-audience
  "The audience this store expects a binding's token to carry, from
  `oidc.edn`, or nil when the store declares none.

  Audience is the anti-replay control that keeps a token issued for
  another service from becoming a binding here: same issuer, same
  subject, different intended recipient. A store that declares one gets
  the check; a store that does not is told so rather than silently
  going without."
  [root]
  (let [f (io/file root "oidc.edn")]
    (when (.exists f)
      (try (:audience (canonical/parse (slurp f)))
           (catch Exception _ nil)))))

(defn key-commitment
  "The value a token carries to commit to `public-key`: `tik-key-` and
  the hex SHA-256 of the key's type and base64 blob, so a comment or
  extra whitespace on the key line changes nothing."
  [public-key]
  (let [[kind blob] (str/split (str/trim (str public-key)) #"\s+")]
    (str "tik-key-" (digest/sha256-hex (str kind " " blob)))))

(defn key-commitment-required?
  "Whether this store refuses a binding whose token does not commit to its
  key. Required unless `oidc.edn` sets `:key-commitment :optional`, for an
  issuer that can carry neither a nonce nor a chosen audience."
  [root]
  (let [f (io/file root "oidc.edn")]
    (not (and (.exists f)
              (= :optional (try (:key-commitment (canonical/parse (slurp f)))
                                (catch Exception _ nil)))))))

(defn- audience-base
  "An `aud` entry without the key commitment `bridge workload` appends."
  [a]
  (if (string? a) (str/replace a #"#tik-key-[0-9a-f]{64}$" "") a))

(defn token-names-key?
  "Does a token with these `claims` commit to `public-key`, through its
  nonce or through an audience entry ending in `#<commitment>`?"
  [claims public-key]
  (let [c (key-commitment public-key)
        aud (:aud claims)
        auds (cond (string? aud) [aud] (sequential? aud) aud :else [])]
    (boolean (or (= c (:nonce claims))
                 (some #(and (string? %) (str/ends-with? % (str "#" c))) auds)))))

(defn- policy-rule? [r]
  (and (map? r)
       (string? (:issuer r)) (not (str/blank? (:issuer r)))
       (string? (:subject r)) (not (str/blank? (:subject r)))))

(defn- policy-shape? [p]
  (and (map? p)
       (every? (fn [[actor rules]]
                 (and (string? actor) (sequential? rules)
                      (every? policy-rule? rules)))
               p)))

(defn parse-binding-policy
  "The `:bindings` policy in the text of an `oidc.edn`, nil when it
  declares none, or `::malformed-policy` when it does not parse."
  [text]
  (let [cfg (try (canonical/parse (str text))
                 (catch Exception _ ::malformed-policy))]
    (cond
      (not (map? cfg)) ::malformed-policy
      (not (contains? cfg :bindings)) nil
      (policy-shape? (:bindings cfg)) (:bindings cfg)
      :else ::malformed-policy)))

(defn binding-policy
  "Which issuers and subjects may bind which actor, from `:bindings` in
  `oidc.edn`, or nil when the store declares none:

      {:bindings {\"ci\" [{:issuer \"https://token.actions.githubusercontent.com\"
                         :subject \"repo:metio/tik:ref:refs/heads/main\"}]}}

  A file or a policy that does not parse answers `::malformed-policy`,
  which permits nothing: a typo must not quietly reopen what the policy
  exists to close."
  [root]
  (let [f (io/file root "oidc.edn")]
    (when (.exists f)
      (parse-binding-policy (slurp f)))))

(defn subject-matches?
  "Does `pattern` admit `subject`? Exactly, unless the pattern ends in
  `*`, which admits every subject starting with what precedes it.

  Only a trailing wildcard, and nothing inferred about separators: a
  subject's structure differs per issuer (`:` for GitHub, `/` for a
  SPIFFE ID), so the pattern spells out the prefix it means —
  `repo:metio/tik:*`, not `repo:metio/tik*`, which would also admit
  `repo:metio/tik-fork`."
  [pattern subject]
  (and (string? pattern) (string? subject)
       (if (str/ends-with? pattern "*")
         (str/starts-with? subject (subs pattern 0 (dec (count pattern))))
         (= pattern subject))))

(defn permitted?
  "Does `policy` let this binding's subject, from its issuer, bind the
  actor it names?"
  [policy {:keys [actor issuer subject]}]
  (boolean
   (when (map? policy)
     (some (fn [r] (and (= (:issuer r) (str issuer))
                        (subject-matches? (:subject r) (str subject))))
           (get policy (str actor))))))

(defn- audience-holds?
  "Does the token's `aud` name the expected audience? The claim is a
  string or an array of them (RFC 7519), so both shapes count."
  [aud expected]
  (or (nil? expected)
      (cond
        (string? aud) (= (audience-base aud) expected)
        (sequential? aud) (boolean (some #(= (audience-base %) expected) aud))
        :else false)))

(defn- epoch-seconds
  "The binding event's claimed instant as epoch seconds, or nil when the
  value is not a time at all (hostile or corrupt data)."
  [at]
  (when (instance? Instant at) (.getEpochSecond ^Instant at)))

(defn- window-holds?
  "Did the token's validity window contain `when-secs`?

  A token without `exp` is refused rather than accepted. With neither
  `exp` nor `iat` nothing ties it to a moment, so it could be replayed
  into a binding at any time; with `iat` alone its window has no end,
  and a key bound through it would speak as the actor for ever, which
  is exactly what a short-lived token is there to prevent."
  [{:keys [exp nbf iat]} when-secs leeway]
  (let [n (fn [v] (when (number? v) (long v)))
        exp (n exp) nbf (n nbf) iat (n iat)]
    (cond
      (or (nil? when-secs) (nil? exp)) false
      :else (and (<= when-secs (+ exp leeway))
                 (or (nil? nbf) (>= when-secs (- nbf leeway)))
                 (or (nil? iat) (>= when-secs (- iat leeway)))))))

(defn token-live-at?
  "Was a token with these `claims` live at the instant `at`? Rule 3 of
  ADR 0023, on its own, for a reader holding claims rather than a store."
  ([claims at] (token-live-at? claims at default-leeway-seconds))
  ([claims at leeway] (window-holds? claims (epoch-seconds at) leeway)))

(defn binding-status
  "Why a binding does or does not count: `:trusted`, or a map carrying a
  reason and what it was about.

  A reason rather than a boolean because `verify` has to SAY why a
  binding was refused — 'signature does not verify' would be a lie when
  the truth is that nobody ever pinned the issuer's keys."
  ([root binding] (binding-status root binding nil))
  ([root binding opts]
   (binding-status root binding (or (:leeway opts) default-leeway-seconds)
                   (if (contains? opts :audience)
                     (:audience opts)
                     (expected-audience root))
                   (if (contains? opts :policy)
                     (:policy opts)
                     (binding-policy root))
                   (if (contains? opts :key-commitment)
                     (:key-commitment opts)
                     (key-commitment-required? root))))
  ([root {:keys [actor issuer subject id-token at public-key] :as binding} leeway
    audience policy commitment?]
   (let [jwks (try (pinned-jwks root issuer)
                   (catch Exception _ ::unreadable))]
     (cond
       (= ::unreadable jwks)
       {:reason :identity/unreadable-jwks :issuer issuer :binding binding}

       (nil? jwks)
       {:reason :identity/no-pinned-jwks :issuer issuer :binding binding}

       :else
       (let [[h p sig] (str/split (str id-token) #"\.")]
         (if (or (str/blank? (str sig)) (str/blank? (str p)))
           {:reason :identity/malformed-token :issuer issuer :binding binding}
           (let [parsed (try {:header (json-parse (String. (b64url h) "UTF-8"))
                              :claims (json-parse (String. (b64url p) "UTF-8"))
                              :sig (b64url sig)}
                             (catch Exception _ nil))]
             (cond
               (nil? parsed)
               {:reason :identity/malformed-token :issuer issuer :binding binding}

               (not (try (boolean ((jwks/verifier jwks)
                                   (str h "." p) (:sig parsed) (:header parsed)))
                         (catch Exception _ false)))
               {:reason :identity/bad-signature :issuer issuer :binding binding}

               (not= (str subject) (str (:sub (:claims parsed))))
               {:reason :identity/subject-mismatch :issuer issuer :binding binding
                :claimed subject :token-subject (:sub (:claims parsed))}

               (not= (str issuer) (str (token-issuer (:claims parsed))))
               {:reason :identity/issuer-mismatch :issuer issuer :binding binding
                :token-issuer (token-issuer (:claims parsed))}

               (not (window-holds? (:claims parsed) (epoch-seconds at) leeway))
               {:reason :identity/token-not-live :issuer issuer :binding binding
                :at at}

               ;; a token minted for another service is a valid token being
               ;; replayed here, which is misuse rather than an unknown
               (not (audience-holds? (:aud (:claims parsed)) audience))
               {:reason :identity/audience-mismatch :issuer issuer
                :binding binding :expected audience
                :token-audience (:aud (:claims parsed))}

               ;; a genuine token copied out of the log into a binding for
               ;; another key; judged after the audience so a token for
               ;; another service is still reported as that
               (and commitment? (not (token-names-key? (:claims parsed) public-key)))
               {:reason :identity/key-not-committed :issuer issuer
                :binding binding :commitment (key-commitment public-key)}

               ;; judged last, so a forged token is reported as forged
               ;; rather than as merely unauthorized
               (= ::malformed-policy policy)
               {:reason :identity/malformed-policy :issuer issuer
                :binding binding}

               (and policy (not (permitted? policy binding)))
               {:reason :identity/actor-not-permitted :issuer issuer
                :binding binding :actor actor :subject subject}

               :else :trusted))))))))

(defn binding-verifier
  "The `trusted?` predicate tik.identity injects, backed by pinned keys."
  ([root] (binding-verifier root nil))
  ([root opts]
   (fn [binding] (= :trusted (binding-status root binding opts)))))

(defn unchecked-audiences
  "Bindings carrying an `aud` the store never declared an expectation
  for. Not a refusal — the binding may be perfectly good — but worth
  saying, because the anti-replay control is switched off until
  `oidc.edn` names an :audience."
  [root registry-events]
  (when-not (expected-audience root)
    (seq (into [] (keep (fn [b]
                          (let [claims (token-claims (:id-token b))]
                            (when (:aud claims)
                              (assoc b :token-audience (:aud claims))))))
                (identity/bindings registry-events)))))

(defn verified-bindings
  "The bindings on `registry-events` whose tokens check out."
  [root registry-events]
  (identity/verified (identity/bindings registry-events)
                     (binding-verifier root)))

(defn uncommitted-bindings
  "Verified bindings whose token does not commit to their key, in a store
  that set `:key-commitment :optional`. Not a refusal there, but worth
  saying: a writer who copied the token could have made the same binding
  for another key."
  [root registry-events]
  (when-not (key-commitment-required? root)
    (seq (into [] (remove #(token-names-key? (token-claims (:id-token %)) (:public-key %)))
               (verified-bindings root registry-events)))))

(defn refusals
  "Every binding that does NOT count, with the reason — what `verify`
  reports so a store never fails for an unexplained reason."
  [root registry-events]
  (into []
        (keep (fn [b] (let [st (binding-status root b)]
                        (when-not (= :trusted st) st))))
        (identity/bindings registry-events)))

(defn unconstrained-bindings
  "Verified bindings in a store that declares no `:bindings` policy. Not
  a refusal, but worth saying: until the store names which subjects may
  bind which actor, any subject the issuer vouches for can claim any
  actor name."
  [root registry-events]
  (when (nil? (binding-policy root))
    (seq (verified-bindings root registry-events))))

(defn- granted-at
  "actor -> #{public-key} from the verified bindings whose token was
  live at epoch second `secs`."
  [verified secs leeway]
  (identity/signing-keys
   (filterv #(window-holds? (:claims %) secs leeway) verified)))

(defn signer-view
  "A function from an event's claimed instant to the allowed-signers text
  that judges it: rung 1 (`actors`) plus every key a verified binding
  grants at that instant. Nil when the store has neither, so a caller
  can say there is nothing to verify against.

  The instant is the CLAIMED one (ADR 0012), so a backdated event is
  detectable rather than prevented, exactly as for rule 3.

  Bindings are verified once per view and the text is built once per
  distinct set of granted keys, because the ladder asks for every event
  of every ticket. The answer is text, never a file: `actors` is read
  once and never rewritten, so rung 2 widens who may verify for one check
  without editing the registry a human curates, and nothing is written to
  disk. tik.sign/verify-text reads the text in process and copies it to a
  temporary file only for a key type it cannot read itself."
  ([root registry-events]
   (signer-view root registry-events default-leeway-seconds))
  ([root registry-events leeway]
   (let [actors (io/file root "actors")
         base (when (.exists actors) (slurp actors))
         verified (into []
                        (keep #(when-let [c (token-claims (:id-token %))]
                                 (assoc % :claims c)))
                        (verified-bindings root registry-events))
         texts (atom {})]
     (when (or base (seq verified))
       (fn [at]
         (let [granted (granted-at verified (epoch-seconds at) leeway)
               lines (vec (for [[actor keys*] (sort-by key granted)
                                k (sort keys*)
                                ;; a composite key is judged by
                                ;; `composite-view`, never by SSHSIG
                                :when (identity/public-key-line? k)]
                            (sign/allowed-signers-line actor k)))]
           (cond
             (seq lines)
             (or (get @texts lines)
                 (let [text (str base (when (seq base) "\n")
                                 (str/join "\n" lines) "\n")]
                   (swap! texts assoc lines text)
                   text))

             base base

             :else nil)))))))

(defn composite-view
  "A function from an event's claimed instant to the composite keys a
  verified binding grants at that instant (ADR 0055 point 2), by
  fingerprint, each as a registration of tik.event-signature/registry:
  {:type :actor :namespaces #{\"tik-event\"} :public-key :fingerprint}. A
  key bound to more than one actor at that instant grants nothing, as a
  key named on two `actors` lines does. The instant is the claimed one,
  as for `signer-view`."
  ([root registry-events]
   (composite-view root registry-events default-leeway-seconds))
  ([root registry-events leeway]
   (let [verified (into []
                        (keep #(when-let [c (token-claims (:id-token %))]
                                 (when (identity/composite-key-line? (:public-key %))
                                   (assoc % :claims c))))
                        (verified-bindings root registry-events))]
     (fn [at]
       (if (empty? verified)
         {}
         (let [regs (for [[actor keys*] (granted-at verified (epoch-seconds at) leeway)
                          k keys*
                          :let [pk (ck/parse-public-key-line k)]
                          :when pk]
                      {:type ck/key-type :actor actor :namespaces #{"tik-event"} :public-key pk
                       :fingerprint (ck/fingerprint pk)})
               by-fpr (group-by :fingerprint regs)]
           (into {} (for [[fpr rs] by-fpr
                          :when (= 1 (count (distinct (map :actor rs))))]
                      [fpr (first rs)]))))))))
