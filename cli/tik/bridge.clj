;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bridge
  "Inbound identity/message bridges (ADR 0019): email (a sender maps to an
  actor, a [tik <id>] subject or threaded Message-ID routes to a ticket,
  tik> lines become facts), OIDC device/password login (a key-binding
  attestation on the registry ticket), and OID4VCI verifiable-credential
  ingest. Each turns an external fact into a bridge-SIGNED attestation;
  verification thereafter never calls the IdP/issuer. Porcelain over
  tik.cli-core plus the pure parsers in tik.mail / tik.oidc / tik.oid4vci."
  (:require [briko.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.context :as context]
            [tik.args :refer [actor parse-key parse-value read-edn-file
                              slurp-existing typed-value]]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [append!* archive-process! cache-flush!
                                  die exit! future-skew-tolerance load-process now
                                  registry-ticket-ids
                                  resolve-id root the-store ticket-ctx]]
            [tik.composite-key :as ck]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.bridge-sync :as sync]
            [tik.identity-trust :as identity-trust]
            [tik.imap :as imap]
            [tik.jwks :as jwks]
            [tik.link :as link]
            [tik.mailbox :as mailbox]
            [tik.mail :refer [auto-generated? default-max-date-age floor-date
                              message-date own-message? parse-date parse-rfc822
                              require-dkim! ticket-ref-of]]
            [tik.oid4vci :as oid4vci]
            [tik.oidc :as oidc]
            [tik.pop3 :as pop3]
            [tik.process :as process]
            [tik.render :refer [shash sid]]
            [tik.reporter :as reporter]
            [briko.secret :as secret]
            [tik.stage :as stage]
            [tik.store.protocol :as store]
            [tik.text :refer [safe-name]])
  (:import (java.time Duration Instant)))

(defn resolve-oidc-password
  "The resource-owner password, from the most secure source available,
  through the unified secret resolver (briko.secret): --password-command (a
  shell command line run through a password manager — pass/passage/gopass/
  `op read` — whose first stdout line is the secret), then --password-file,
  then the TIK_OIDC_PASSWORD environment variable, and last a literal
  --password (visible to other users in the process list, so it earns a
  warning). Returns nil when none is given — the caller then falls back to
  the device flow. Only the RETRIEVAL command rides in argv, never the
  secret itself. The command runs through the briko.process Runner
  `runner` (the local one when nil)."
  ([opts] (resolve-oidc-password opts nil))
  ([opts runner]
  (cond
    (:password-command opts) (secret/resolve1 "password" {:command (:password-command opts)} {:runner runner})
    (:password-file opts)    (secret/resolve1 "password" {:file (:password-file opts)})
    (System/getenv "TIK_OIDC_PASSWORD") (System/getenv "TIK_OIDC_PASSWORD")
    (:password opts) (do (binding [*out* *err*]
                           (println (str "warning: --password is visible to other"
                                         " users via the process list; prefer"
                                         " --password-command, --password-file,"
                                         " or TIK_OIDC_PASSWORD")))
                         (:password opts))
    :else nil)))

(defn- bound-key-line
  "The public key line a binding binds: read from the file `given` (a
  public key line, or a composite private key file whose public key is
  taken), else from TIK_KEY, whose public key is taken when it holds a
  composite key (ADR 0055) and read from TIK_KEY.pub otherwise. Dies
  naming `hint` when there is neither."
  [given hint]
  (let [from-file (fn [f]
                    (if (ck/composite-key-file? f)
                      (try (ck/public-key-line (ck/public-key-of f))
                           (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
                      (str/trim (slurp-existing "key" f))))
        env (context/env "TIK_KEY")]
    (cond
      given (from-file given)
      (not (str/blank? env)) (if (ck/composite-key-file? env)
                               (from-file env)
                               (from-file (str env ".pub")))
      :else (die hint))))

(defn cmd-bridge-oidc
  "bridge oidc: identity rung 2 (PLAN §9). Login against the config's
  issuer — device flow by default, or the resource-owner password grant
  when --user and a password are given (headless onboarding; supply the
  password via --password-command <pass show …>, --password-file, or
  TIK_OIDC_PASSWORD rather than a literal --password) — and append the
  signed key-binding attestation to the registry ticket. Verification of
  the binding never calls the IdP. A --password-command runs through
  the briko.process Runner `runner` (the local one when nil)."
  ([opts] (cmd-bridge-oidc opts nil))
  ([opts runner]
  (let [cfg-file (or (:config opts) (str (io/file (root) "oidc.edn")))
        cfg (if (.exists (io/file cfg-file))
              (read-edn-file (io/file cfg-file)) {})
        issuer (or (:issuer opts) (:issuer cfg)
                   (die "no OIDC issuer — pass --issuer or put :issuer in oidc.edn"))
        client-id (or (:client-id opts) (:client-id cfg) "tik")
        registry-ref (or (:registry opts) (:registry cfg)
                         (die (str "no registry ticket — mint one with\n"
                                   "  tik new identity-registry --title 'identity registry'\n"
                                   "then pass --registry <its id>")))
        who (actor opts)
        public-key (bound-key-line (:key opts)
                                   "which key binds to this login? --key <pubkey.pub> or set TIK_KEY")
        s (the-store)
        registry-id (resolve-id s registry-ref)
        endpoints (oidc/discover oidc/http-get issuer)
        password (resolve-oidc-password opts runner)
        response (if (and (:user opts) password)
                   (oidc/password-flow oidc/http-post endpoints client-id
                                       (:user opts) password
                                       (identity-trust/key-commitment public-key))
                   (let [{:keys [prompt poll]} (oidc/device-flow
                                                oidc/http-post endpoints
                                                client-id #(Thread/sleep (long %))
                                                (identity-trust/key-commitment public-key))]
                     (println prompt)
                     (loop [] (or (poll) (recur)))))
        claim (try (oidc/token->binding response {:actor who
                                                  :public-key public-key
                                                  :issuer issuer})
                   (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        heads (dag/heads (store/events s registry-id))
        e (event/add-attestation {:ticket registry-id :actor who :at (now)
                                  :parents heads :claim claim})]
    ;; as in `workload`: --key is the key being bound, not the signer
    (append!* s e (dissoc opts :key))
    (when-not (identity-trust/token-names-key?
               (identity-trust/token-claims (:identity/id-token claim)) public-key)
      (binding [*out* *err*]
        (println (str "warning: " issuer " did not put the nonce into the id-token, so"
                      " this binding counts only in a store that sets"
                      " :key-commitment :optional in oidc.edn"))))
    (println (str "bound " (:identity/issuer claim) " subject "
                  (:identity/subject claim) " (" (:identity/username claim)
                  ") to actor '" who "' — attestation " (shash (:event/id e))
                  "… on " registry-id))
    (exit! 0))))

(defn- stage-reached-at
  "The instant the upstream ticket first reached `stage`, from its own
  timeline. Deterministic and semantically right: two replicas observing
  the same upstream mint byte-identical events (ADR 0021), and the fact
  lands in the downstream (at, id) order where the upstream event
  actually happened, which the commutative reducer absorbs."
  [process events roles stage now*]
  (some (fn [{:keys [at reached]}] (when (contains? reached stage) at))
        (stage/stage-timeline process events roles now*)))

(def intoto-claims
  "predicateType -> the claim a guard already knows. An in-toto
  statement says what KIND of thing it attests in a URI; mapping the
  common ones onto tik's existing claims means `[:attested-within :sbom
  \"P1D\"]` reads a real CycloneDX or SPDX attestation without a new
  guard operator or a vocabulary bump."
  {"https://slsa.dev/provenance"        :provenance
   "https://slsa.dev/verification_summary" :provenance
   "https://spdx.dev/Document"          :sbom
   "https://cyclonedx.org/bom"          :sbom
   "https://in-toto.io/attestation/vulns" :vulnerability-scan
   "https://in-toto.io/attestation/test-result" :test-result})

(defn intoto-claim
  "The claim for a predicateType, matching on prefix so a version suffix
  (…/provenance/v1) does not need its own entry. Unrecognized types are
  :attestation rather than a refusal: an unknown predicate is still
  evidence, and ADR 0009 says the kernel does not interpret a claim's
  semantics anyway."
  [predicate-type]
  (or (some (fn [[k v]] (when (str/starts-with? (str predicate-type) k) v))
            intoto-claims)
      :attestation))

(defn cmd-bridge-intoto
  "bridge intoto <id> <statement.json>: read an in-toto statement (a SLSA
  provenance, an SPDX or CycloneDX SBOM, a vuln report) as a signed
  attestation on a ticket.

  The ecosystem already produces these, and a supply chain that asks
  everyone to convert to our shape is asking for work nobody will do. An
  in-toto Statement is an attestation with an external producer, exactly
  as a verifiable credential is (ADR 0019) — so it arrives as one, with
  the raw document carried along for re-audit and its predicateType
  mapped onto the claim a guard already reads.

  What this does NOT do is read the predicate. tik checks that a trusted
  attester said so; it does not parse an SBOM and form its own opinion,
  because a guard that queries stops being offline and reproducible. The
  derivation is exactly as good as whoever signed the statement."
  [{:keys [pos opts]}]
  (let [[ticket file] pos
        _ (when-not file (die "usage: tik bridge intoto <id> <statement.json>"))
        raw (slurp-existing "statement" file)
        ;; the raw statement rides in the event, and an event over 1 MiB
        ;; is one tik.api refuses to read, so briko's 1 MiB default fits
        doc (try (json/parse-string raw {:keys :keyword})
                 (catch Exception e (die (str file " is not valid JSON: " (ex-message e)))))
        _ (when-not (map? doc) (die "an in-toto statement must be a JSON object"))
        ptype (or (:predicateType doc)
                  (die (str file " has no predicateType — not an in-toto statement")))
        subjects (:subject doc)
        _ (when-not (sequential? subjects)
            (die "an in-toto statement must carry a subject array"))
        claim (intoto-claim ptype)
        s (the-store)
        id (resolve-id s ticket)
        e (event/add-attestation
           {:ticket id :actor (actor opts) :at (now)
            :parents (dag/heads (store/events s id))
            :claim {:claim claim
                    :intoto/predicate-type ptype
                    ;; name + digest per subject: what the statement is
                    ;; ABOUT, which is how a reader ties it to an artifact
                    :intoto/subject (mapv #(select-keys % [:name :digest]) subjects)
                    :intoto/statement raw}})]
    (append!* s e opts)
    (println (str "attested " claim " from " ptype))
    (doseq [sub subjects]
      (println (str "  subject " (:name sub) " "
                    (str/join " " (map (fn [[a d]] (str (name a) ":" d))
                                       (:digest sub))))))
    (exit! 0)))

(defn cmd-bridge-gate
  "bridge gate --from <ticket> --stage <:stage> --to <ticket> [--as name]:
  a stage reached over there becomes a fact over here.

  The downstream ticket never reads the upstream one. This bridge is an
  actor like every other, it looks once, and it mints into the
  downstream's OWN log — so the guard evaluates locally, offline, and
  still correct after the upstream store is gone.

  It writes TWO things, each for what it is good at. A FACT under
  `[:link …]` is what a guard reads: facts persist until retracted and
  carry fact-status for free — dispute, supersession, :conflicted when
  two bridges disagree. An ATTESTATION carries the signature and the
  pinned head as the audit trail, and one head commits to the whole
  ancestry (ADR 0004). The guard deliberately does NOT read the
  attestation: :attested-within's window is mandatory, so a gate built on
  one would open when the upstream landed and CLOSE again when the window
  lapsed — right for a condition, wrong for a milestone.

  The upstream stage must be sticky. Stage is derived, so a non-sticky
  one un-reaches when its evidence is retracted, and a gate on it is a
  gate on something that can evaporate with no signal here.

  The reverse link is recorded upstream in the same breath: which tickets
  a release gated is exactly the artifact-to-work provenance an auditor
  asks for, and it costs nothing to write while we know it."
  [opts]
  (let [s (the-store)
        from-ref (or (:from opts) (die "which ticket gates? --from <id>"))
        to-ref (or (:to opts) (die "which ticket waits? --to <id>"))
        stage (or (some-> (:stage opts) parse-value)
                  (die "which stage must be reached? --stage :published"))
        stage (if (keyword? stage) stage (keyword (str stage)))
        from-id (resolve-id s from-ref)
        to-id (resolve-id s to-ref)
        _ (when (= from-id to-id) (die "a ticket cannot gate on itself"))
        {:keys [events process roles]} (ticket-ctx s from-id)
        sticky (stage/sticky-ids process)
        _ (when-not (contains? sticky stage)
            (die (str "stage " stage " is not sticky in "
                      (:process/id process) ", so it can un-reach with no"
                      " signal here — gate on a milestone, or accept a"
                      " freshness window and use an attestation")))
        t (now)
        reached (stage/effective-reached process events t roles)
        _ (when-not (contains? reached stage)
            (die (str (sid from-id) " has not reached " stage
                      " — nothing to propagate yet")))
        at (or (stage-reached-at process events roles stage t) t)
        head (first (sort (dag/heads events)))
        as (or (some-> (:as opts) parse-value) stage)
        ref {:ticket from-id :head head}
        ref (if-let [st (:store opts)] (assoc ref :store st) ref)
        who (actor opts)
        mint (fn [ticket path value at*]
               (let [e (event/assert-fact
                        {:ticket ticket :actor who :at at*
                         :parents (dag/heads (store/events s ticket))
                         :path path :value value})]
                 (append!* s e opts)
                 e))]
    (mint to-id [:link as] (link/render ref) at)
    (append!* s (event/add-attestation
                 {:ticket to-id :actor who :at at
                  :parents (dag/heads (store/events s to-id))
                  :claim {:claim :gate
                          :gate/ticket from-id
                          :gate/stage stage
                          :gate/head head}})
              opts)
    ;; the other direction, while we know it: what this release gated
    (mint from-id [:link :gates] (link/render {:ticket to-id}) at)
    (cache-flush!)
    (println (str (sid from-id) " " stage " -> " (sid to-id)
                  " [:link " as "]"))
    (println (str "  pinned at " (shash head) "…"))
    (exit! 0)))

(defn cmd-bridge-jwks
  "bridge jwks --issuer <url>: pin an issuer's signing keys.

  Rung 2's trust anchor. Verification never calls the IdP (ADR 0023), so
  the keys have to be in the store before a binding can count — fetched
  once by an operator, committed like the actors registry, and read
  offline forever after.

  Re-pinning MERGES by kid and key material rather than replacing: an
  issuer that rotates publishes the new key beside the old, and dropping
  the old one would stop verifying every binding it signed. New material
  under a kid already pinned is kept beside the old and warned about."
  [opts]
  (let [cfg-file (or (:config opts) (str (io/file (root) "oidc.edn")))
        cfg (if (.exists (io/file cfg-file))
              (read-edn-file (io/file cfg-file)) {})
        issuer (or (:issuer opts) (:issuer cfg)
                   (die "no OIDC issuer — pass --issuer or put :issuer in oidc.edn"))
        json (cond
               (:jwks opts) (slurp-existing "jwks" (:jwks opts))
               (:jwks-url opts) (oidc/http-get (:jwks-url opts))
               :else (let [uri (:jwks (oidc/discover oidc/http-get issuer))]
                       (when-not uri
                         (die (str "the issuer's discovery document names no"
                                   " jwks_uri; pass --jwks-url or --jwks")))
                       (oidc/http-get uri)))
        parsed (try (jwks/parse-jwks json)
                    (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        ;; a SPIFFE bundle also lists its x509-svid CA keys; pinning one as a
        ;; token key would let a certificate authority's key sign bindings
        fetched {:keys (filterv jwks/jws-key? (:keys parsed))}
        skipped (- (count (:keys parsed)) (count (:keys fetched)))
        f (identity-trust/jwks-file (root) issuer)
        existing (identity-trust/pinned-jwks (root) issuer)
        merged (if existing (identity-trust/merge-jwks existing fetched) fetched)
        reused (when existing (identity-trust/reused-kids existing fetched))]
    (when (pos? skipped)
      (binding [*out* *err*]
        (println (str "skipped " skipped " key(s) published for another use"
                      " than signing tokens (such as x509-svid)"))))
    (doseq [kid reused]
      (binding [*out* *err*]
        (println (str "warning: " issuer " now publishes different key material"
                      " under kid " kid " than the key pinned for it; both stay"
                      " pinned and both verify. Confirm the new key with the"
                      " issuer before committing."))))
    (io/make-parents f)
    (spit f (json/write-string merged))
    (println (str "pinned " (count (:keys merged)) " key(s) for " issuer
                  (when existing
                    (str " (" (count (:keys existing)) " already held)"))
                  " -> " (.getPath f)))
    (println "commit this file: it is what makes a binding checkable offline")
    (exit! 0)))

(defn- workload-token
  "The pre-issued OIDC token a workload presents. No interactive flow:
  a pipeline already holds a token, and the point of rung 2 for CI is
  that no long-lived secret exists to steal. `commitment` is appended to
  the audience a GitHub job asks for, so the token names the key it will
  bind; a token from a file or the environment must have been requested
  that way already."
  [opts commitment]
  (str/trim
   (cond
     (:token-file opts) (slurp-existing "token" (:token-file opts))

     (:token-env opts)
     (or (System/getenv (:token-env opts))
         (die (str "no token in $" (:token-env opts))))

     (:github opts)
     ;; GitHub Actions mints one on request, per workflow run, for the
     ;; audience the job asks for; the request token is itself short-lived
     ;; and never leaves the runner
     (let [url (or (System/getenv "ACTIONS_ID_TOKEN_REQUEST_URL")
                   (die (str "not in a GitHub Actions job with id-token"
                             " permission — ACTIONS_ID_TOKEN_REQUEST_URL is"
                             " unset (add `permissions: id-token: write`)")))
           rt (or (System/getenv "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
                  (die "ACTIONS_ID_TOKEN_REQUEST_TOKEN is unset"))
           aud (str (or (:audience opts) "tik") "#" commitment)
           body (oidc/http-get-with-auth
                 (str url "&audience="
                      (java.net.URLEncoder/encode (str aud) "UTF-8"))
                 (str "Bearer " rt))]
       (or (:value (try (json/parse-string body {:keys :keyword})
                        (catch Exception e
                          (die (str "the Actions token endpoint returned no JSON: " (ex-message e))))))
           (die "the Actions token endpoint returned no value")))

     :else (die (str "how should the token arrive? --github, --token-file <f>,"
                     " or --token-env <VAR>")))))

(defn cmd-bridge-workload
  "bridge workload: bind a key to a WORKLOAD identity (identity rung 2
  for machines, PLAN §9).

  A pipeline generates a keypair per run, presents the OIDC token its
  platform already issues it, and binds the two — so nothing long-lived
  is stored anywhere and a leaked key stops mattering when the job ends.
  The binding is what makes the run's signatures verifiable afterwards.

  The token is verified BEFORE the binding is written, against keys
  already pinned in the store: minting a binding that `verify` would
  refuse helps nobody, and it would put an unremovable record in a log
  that never deletes."
  [opts]
  (let [cfg-file (or (:config opts) (str (io/file (root) "oidc.edn")))
        cfg (if (.exists (io/file cfg-file))
              (read-edn-file (io/file cfg-file)) {})
        s0 (the-store)
        ;; the registry is DERIVED where it can be: a store with exactly one
        ;; identity-registry ticket needs no --registry, so a pipeline holds
        ;; one less piece of configuration that can drift
        discovered (registry-ticket-ids s0)
        registry-ref (or (:registry opts) (:registry cfg)
                         (when (= 1 (count discovered)) (first discovered))
                         (die (if (seq discovered)
                                (str "this store has " (count discovered)
                                     " identity-registry tickets — name one"
                                     " with --registry")
                                (str "no registry ticket — mint one with\n"
                                     "  tik new identity-registry --title 'identity registry'\n"
                                     "then pass --registry <its id>"))))
        who (actor opts)
        public-key (bound-key-line (or (:public-key opts) (:key opts))
                                   (str "which key binds to this workload?"
                                        " --public-key <key.pub> or set TIK_KEY"))
        token (workload-token opts (identity-trust/key-commitment public-key))
        claims (try (oidc/decode-jwt-payload token)
                    (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        issuer (or (identity-trust/token-issuer claims)
                   (die "the token carries no issuer (iss), and its subject is not a SPIFFE ID"))
        s s0
        registry-id (resolve-id s registry-ref)
        at (now)
        claim (oidc/binding-claim {:claims claims :actor who
                                   :public-key public-key
                                   :id-token token :issuer issuer})
        ;; judged exactly as `verify` will judge it later, with this
        ;; event's own instant, so a refusal surfaces here and not in
        ;; somebody's audit months from now
        ;; the audience we ASKED for is the audience we require: a token
        ;; minted for another service must not become a binding here
        audience (or (:audience opts) (:audience cfg) "tik")
        status (identity-trust/binding-status
                (root) {:actor who :issuer issuer :subject (:sub claims)
                        :id-token token :at at :public-key public-key}
                {:audience audience})]
    (when-not (= :trusted status)
      (die (str "refusing to write a binding `verify` would refuse ("
                (name (:reason status)) ")"
                (when (= :identity/no-pinned-jwks (:reason status))
                  (str " — pin the issuer's keys first:\n"
                       "  tik bridge jwks --issuer " issuer))
                (when (= :identity/audience-mismatch (:reason status))
                  (str " — the token names " (pr-str (:token-audience status))
                       ", not " (pr-str audience)))
                (when (= :identity/actor-not-permitted (:reason status))
                  (str " — subject " (pr-str (:sub claims))
                       " may not bind actor '" who "'; :bindings in"
                       " oidc.edn names who may"))
                (when (= :identity/key-not-committed (:reason status))
                  (str " — the token does not name this key; request it with"
                       " the audience " (pr-str (str audience "#" (:commitment status)))
                       " (or the nonce " (pr-str (:commitment status)) ")"))
                (when (= :identity/malformed-policy (:reason status))
                  " — :bindings in oidc.edn does not parse, so it permits nothing"))))
    (when (nil? (identity-trust/binding-policy (root)))
      (binding [*out* *err*]
        (println (str "note: this store declares no :bindings policy in"
                      " oidc.edn, so any subject of " issuer
                      " could bind actor '" who "' the same way"))))
    (let [heads (dag/heads (store/events s registry-id))
          e (event/add-attestation {:ticket registry-id :actor who :at at
                                    :parents heads :claim claim})]
      ;; --key/--public-key names the key being BOUND; the attestation is
      ;; signed by this actor's own signing key (TIK_KEY), so the bound
      ;; public key must not be mistaken for it
      (append!* s e (dissoc opts :key :public-key))
      (println (str "bound " issuer " subject " (:sub claims)
                    " to actor '" who "' — attestation " (shash (:event/id e))
                    "… on " registry-id))
      (exit! 0))))

(defn cmd-bridge-oid4vci
  "bridge oid4vci: ingest a Verifiable Credential (an OID4VCI issuance
  output — JWT-VC or SD-JWT-VC) as a bridge-signed ATTESTATION on the
  registry ticket. A VC is a signed attestation with an external issuer:
  the issuer signature is verified at INGEST against the
  issuer's JWKS (fetched over TLS from `<issuer>/.well-known/jwks.json`,
  or `--jwks-url`, or a local `--jwks <file>`), then the bridge signs its
  OWN attestation carrying the credential (raw included for re-audit).
  Verification thereafter never calls the issuer — offline-forever, the
  same trust model as the OIDC/email bridges (ADR 0019). No kernel
  change: the credential becomes one more signed attestation."
  [opts]
  (let [cfg-file (or (:config opts) (str (io/file (root) "oid4vci.edn")))
        cfg (if (.exists (io/file cfg-file)) (read-edn-file (io/file cfg-file)) {})
        registry-ref (or (:registry opts) (:registry cfg)
                         (die (str "no registry ticket — mint one with\n"
                                   "  tik new identity-registry --title 'identity registry'\n"
                                   "then pass --registry <its id>")))
        cred-str (str/trim (if-let [f (:credential opts)]
                             (slurp-existing "credential" f)
                             (slurp *in*)))
        who (actor opts)
        cred (oid4vci/parse-credential cred-str)
        issuer (or (:issuer opts) (:issuer cred)
                   (die "credential carries no issuer (iss); pass --issuer"))
        jwks-json (cond
                    (:jwks opts) (slurp-existing "jwks" (:jwks opts))
                    (:jwks-url opts) (oidc/http-get (:jwks-url opts))
                    :else (oidc/http-get (str (str/replace issuer #"/$" "")
                                              "/.well-known/jwks.json")))
        verifier (jwks/verifier (jwks/parse-jwks jwks-json))
        ;; enforce the credential's validity window/audience at ingest:
        ;; a signature-valid but EXPIRED (or wrong-audience) credential
        ;; must not become a fresh, current bridge-signed attestation
        verified (try (oid4vci/verify cred-str verifier
                                      {:now (.getEpochSecond ^java.time.Instant (now))
                                       :audience (or (:audience opts) (:audience cfg))})
                      (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        s (the-store)
        registry-id (resolve-id s registry-ref)
        claim (oid4vci/credential-claim verified who)
        heads (dag/heads (store/events s registry-id))
        e (event/add-attestation {:ticket registry-id :actor who :at (now)
                                  :parents heads :claim claim})]
    (append!* s e opts)
    (println (str "ingested credential from " (:credential/issuer claim)
                  " for subject " (:credential/subject claim)
                  " (" (:credential/type claim) ") as actor '" who
                  "' — attestation " (shash (:event/id e)) "… on " registry-id))
    (exit! 0)))

(defn- mail-ticket-id
  "A deterministic ticket id for a fresh inbound message, keyed by its
  Message-ID — so re-polling the same first message resolves to the same
  ticket (content-addressed idempotency, ADR 0021) rather than spawning a
  duplicate the way a random id would.

  SHA-256, like every other id in the store (ADR 0006's one-algorithm
  policy), shaped into a well-formed UUIDv8. The Message-ID is chosen by
  the sender, so the derivation must not be one where two chosen inputs
  can be driven to the same output — which is exactly what UUIDv3's MD5
  no longer resists."
  [msgid]
  (let [hex (canonical/sha256-hex (str "tik/mail " msgid))
        msb (Long/parseUnsignedLong (subs hex 0 16) 16)
        lsb (Long/parseUnsignedLong (subs hex 16 32) 16)]
    (java.util.UUID. (bit-or (bit-and msb (bit-not 0xF000)) 0x8000)   ; version 8
                     (bit-or (bit-and lsb 0x3FFFFFFFFFFFFFFF)         ; variant 10x
                             Long/MIN_VALUE))))

(defn- legacy-mail-ticket-id
  "The UUIDv3/MD5 id mail tickets were minted under before the switch to
  SHA-256. Consulted on LOOKUP only, never to mint: without it, re-polling
  a message ingested by an older build would derive a different id, find
  no events, and open a duplicate ticket for mail already on record."
  [msgid]
  (java.util.UUID/nameUUIDFromBytes (.getBytes (str "tik/mail " msgid) "UTF-8")))

(defn- resolve-or-nil
  "The ticket id `ref` names in store `s`, or nil when it names none or several."
  [s ref]
  (try (resolve-id s ref) (catch Exception _ nil)))

(defn- mail-artifact
  "The artifact this ticket already holds at mail/<message-id>, or nil."
  [s id msgid]
  (some-> (try (ticket-ctx s id) (catch Exception _ nil))
          :state :artifacts (get (str "mail/" msgid))))

(defn- already-have?
  "Has this message already been ingested onto this ticket? The artifact
  path mail/<message-id> is the dedup key; its presence in derived state
  means a prior poll recorded it — so re-polling is a no-op."
  [s id msgid]
  (boolean (mail-artifact s id msgid)))

(defn- refuse-msgid-collision!
  "A Message-ID is sender-chosen, so two senders can present the same one.
  When the stored artifact for this id holds DIFFERENT bytes, the message
  is not a re-poll — treating it as one would silently swallow it, which
  is how a crafted duplicate id suppresses somebody else's mail. Refuse
  loudly instead; the operator sees a message that needs a decision."
  [s id msgid text]
  (when-let [prior (mail-artifact s id msgid)]
    (let [hash (canonical/address-of-bytes (.getBytes ^String text "UTF-8"))]
      (when (not= hash (:hash prior))
        (throw (ex-info (str "Message-ID " msgid " is already on ticket " id
                             " with different content — refusing to treat"
                             " this as a re-poll (a sender-chosen id collided"
                             " or was reused)")
                        {:reason :mail/msgid-collision
                         :msgid msgid :ticket id}))))))

(defn- mail-blob!
  "Store TEXT as a content-addressed blob under the ticket and attach it
  as an artifact at PATH (mail/<message-id>) — that path is both the human
  comment and the dedup marker."
  [s id actor at path text opts]
  (let [bytes (.getBytes ^String text "UTF-8")
        hash (canonical/address-of-bytes bytes)]
    ;; through the store, so a replica names the blob in its outbox
    (store/put-blob! s id hash bytes)
    (append!* s (event/attach-artifact
                 {:ticket id :actor actor :at at
                  :parents (dag/heads (store/events s id))
                  :path path :hash hash})
              opts)))

(defn- tik-facts
  "The `tik> key=value` reply lines of a body as typed [path value] pairs
  — the info-request loop the email sink teaches. NEVER derived from an
  auto-generated message (that is how a loop starts)."
  [proc body]
  (for [line (str/split-lines (or body ""))
        :let [[_ k v] (re-matches #"\s*tik>\s*([^=\s]+)=(.*)" line)]
        :when k
        :let [path (parse-key k)]]
    [path (typed-value proc path (str/trim v))]))

(defn- max-date-age
  "The Duration a config's `:max-date-age` names, or the default when it
  has none. Throws ex-info on anything but a positive ISO-8601 duration
  string that our clock can subtract."
  ^Duration [cfg]
  (if-not (contains? cfg :max-date-age)
    default-max-date-age
    (let [v (:max-date-age cfg)
          age (when (string? v)
                (try (let [d (Duration/parse v)]
                       (floor-date Instant/EPOCH (now) d)
                       d)
                     (catch java.time.DateTimeException _ nil)
                     (catch ArithmeticException _ nil)))]
      (if (and age (pos? (compare age Duration/ZERO)))
        age
        (throw (ex-info (str "mailbox " (pr-str (or (:id cfg) "default")) ": :max-date-age "
                             (pr-str v) " must be a positive ISO-8601 duration string such as \"PT1H\"")
                        {:reason :mail/max-date-age :max-date-age v}))))))

(defn- mail-at
  "The `:at` of every event the message `msg` mints: the time it states
  (tik.mail/message-date), raised to the floor when it is older than the
  Duration `max-age` (tik.mail/floor-date). A nil `max-age` sets no floor.

  Never our own clock: a replica that signed its `now` would mint a second
  create under the id another replica derived from the same Message-ID
  (ADR 0021). So a message that states no time is refused (:mail/no-date),
  and one that states a time ahead of our clock waits until the clock
  reaches it (:mail/deferred). Throws ex-info for both; warns on stderr
  when it signs another time than the Date header's."
  ^Instant [msg msgid ^Duration max-age]
  (let [^Instant n (now)
        {:keys [^Instant at source]}
        (or (message-date msg future-skew-tolerance)
            (throw (ex-info (str "mail " msgid " carries no usable Date: or Received: header;"
                                 " refusing to sign a time it does not state")
                            {:reason :mail/no-date :msgid msgid})))
        floored (if max-age (floor-date at n max-age) at)]
    (when (.isAfter at (.plus n future-skew-tolerance))
      (throw (ex-info (str "mail " msgid " claims " at ", ahead of this clock: deferred, nothing written")
                      {:reason :mail/deferred :msgid msgid :claimed at})))
    (when-let [warning (cond
                         (not= at floored)
                         (str (if (= :date source) "Date " "Received ") at
                              " is older than :max-date-age — signing " floored " instead")
                         (= :received-clamp source)
                         (str "Date " (parse-date (:date msg)) " is more than " (.toMinutes ^Duration future-skew-tolerance)
                              " minutes after the oldest Received " at ": signing " at))]
      (binding [*out* *err*] (println (str "warning: " warning))))
    floored))

(defn prepare-reporter
  "A mailbox (or bridge.edn) config ready for `ingest-message!`: its
  `:max-date-age`, `:reporter` and `:block` checked, the reporter key resolved once and
  kept under ::reporter-key, and the receiving process checked to declare
  the reporter fact with a schema a pseudonym satisfies. `key-cache` is an atom
  of resolved keys by spec, so mailboxes sharing a key resolve it once.
  Throws ex-info on anything that would let the bridge start unsound. A
  {:command} key runs through the briko.process Runner `runner` (the
  local one when nil)."
  ([cfg store-root key-cache] (prepare-reporter cfg store-root key-cache nil))
  ([cfg store-root key-cache runner]
  (let [{:keys [reporter block]} cfg
        p (str "mailbox " (pr-str (or (:id cfg) "default")))]
    (max-date-age cfg)
    (when-let [problems (seq (reporter/config-problems p cfg))]
      (throw (ex-info (str/join "; " problems) {:reason :reporter/config})))
    (if-not (or (map? reporter) (seq (:pseudonyms block)))
      cfg
      (let [spec (:key reporter)
            k (or (get @key-cache spec)
                  (let [k (reporter/resolve-key spec runner)] (swap! key-cache assoc spec k) k))
            table (reporter/table-of reporter)
            fact (reporter/fact-of reporter)
            canon #(.getCanonicalPath (io/file %))
            root (canon store-root)
            t (canon table)]
        (when (or (= t root) (str/starts-with? t (str root java.io.File/separator)))
          (throw (ex-info (str p ": :reporter :table " table " lies inside the store " store-root
                               "; it must stay outside it, so no address is committed or pushed")
                          {:reason :reporter/table-in-store})))
        (let [proc (load-process (safe-name (:process cfg)))
              schema (get (:process/facts proc) fact)
              sample (reporter/pseudonym k "sample@example.org")]
          (cond
            (nil? schema)
            (throw (ex-info (str p ": process " (safe-name (:process cfg)) " does not declare the fact "
                                 fact " in :process/facts; declare it, for example "
                                 (pr-str [fact [:re (str "^" reporter/pseudonym-prefix "[0-9a-f]{64}$")]]))
                            {:reason :reporter/undeclared-fact}))
            (not (true? (process/schema-holds? schema sample)))
            (throw (ex-info (str p ": process " (safe-name (:process cfg)) " declares " fact " as "
                                 (pr-str schema) ", which a pseudonym (" reporter/pseudonym-prefix
                                 "<64 hex>) does not satisfy")
                            {:reason :reporter/fact-schema}))))
        (assoc cfg ::reporter-key k))))))

(defn- reporter-key
  "The resolved key of a config that needs one, or nil when it needs none.
  A config with `:reporter` that `prepare-reporter` never saw fails closed."
  [cfg]
  (when (or (contains? cfg :reporter) (seq (get-in cfg [:block :pseudonyms])))
    (or (::reporter-key cfg)
        (throw (ex-info "the :reporter key was not resolved; refusing to ingest"
                        {:reason :reporter/unprepared})))))

(defn- refuse-blocked!
  "Refuse a sender the config's `:block` names, before anything is
  written. The refusal names the rule, never the body or the address."
  [cfg k from]
  (when-let [hit (reporter/blocked (:block cfg) k from)]
    (throw (ex-info (str "refusing a blocked sender: " (reporter/describe-block hit))
                    {:reason :mail/blocked :rule (:rule hit)}))))

(defn- reporter-facts
  "The fact paths a `tik>` line in a mail may never set: the reporter's
  identity comes only from an authenticated From."
  [cfg]
  (cond-> #{reporter/default-fact}
    (map? (:reporter cfg)) (conj (reporter/fact-of (:reporter cfg)))))

(defn ingest-message!
  "Ingest ONE raw RFC822 message as signed events, with the loop guards
  that keep an email desk from melting down. Returns {:outcome … :id …
  :msgid … :facts …}; a DKIM refusal, an unknown sender, a message that
  states no time (:mail/no-date) or one ahead of our clock
  (:mail/deferred) throws ex-info — the caller decides whether that
  aborts (the stdin bridge) or just skips this one message (the IMAP
  poll). Outcomes, in guard order:

  - :own   — OUR OWN mail returned to us (matching the outbound Message-ID
             shape): dropped, nothing written. The hardest loop stop.
  - :dup   — already ingested (mail/<message-id> artifact present): a
             no-op, so re-polling and overlap are safe.
  - :auto  — an auto-reply / bulk / list / bounce (RFC 3834 et al.):
             recorded as a comment so a human sees it, but NO tik> facts
             are applied — so it drives no derivation and provokes no
             reply. This is the loop break.
  - :comment / :ticket — a genuine message: a comment on its ticket (plus
             any tik> facts) or a new ticket under :process.

  A sender `:block` names is refused after the DKIM gate and before any
  of these. With `:reporter`, a new ticket from a sender the DKIM gate
  authenticated carries the sender's pseudonym as a fact (ADR 0043).

  Every event of one ingest carries one time, which the message states
  (`mail-at`): its Date header, else its oldest Received header."
  [s cfg raw opts]
  (let [{:keys [from subject body message-id] :as msg} (parse-rfc822 raw)
        msgid (or (not-empty message-id)
                  (canonical/address-of-bytes (.getBytes ^String raw "UTF-8")))]
    (if (own-message? msg)
      {:outcome :own :msgid msgid}
      (do
        (require-dkim! cfg msg)
        (let [;; require-dkim! returned, so with :require true the From passed
              authenticated? (true? (get-in cfg [:dkim :require]))
              rkey (reporter-key cfg)
              _ (refuse-blocked! cfg rkey from)
              actor-name (or (get-in cfg [:from->actor from])
                             (:default-actor cfg)
                             (throw (ex-info (str "unknown sender " (or from "<none>")
                                                  " and no :default-actor")
                                             {:reason :mail/unknown-sender :from from})))
              opts (assoc opts :actor actor-name)
              auto? (auto-generated? msg)
              path (str "mail/" msgid)
              ref (ticket-ref-of msg)
              existing (when ref (resolve-or-nil s ref))]
          ;; The sender chose the headers the time comes from and we sign
          ;; it. A create is bounded in both directions, because
          ;; :elapsed-since measures from it; a reply keeps its time,
          ;; however old, because replies take effect in the order they
          ;; were written. Only a branch that writes reads the time, before
          ;; its first write, so mail already on record answers :dup
          ;; whatever its headers say.
          (cond
            (and existing (already-have? s existing msgid))
            (do (refuse-msgid-collision! s existing msgid
                                         (str subject "\n\n" body))
                {:outcome :dup :id existing :msgid msgid})

            existing
            (let [at (mail-at msg msgid nil)]
              (mail-blob! s existing actor-name at path (str subject "\n\n" body) opts)
              (let [facts (when-not auto?
                            (remove (comp (reporter-facts cfg) first)
                                    (tik-facts (:process (ticket-ctx s existing)) body)))]
                (doseq [[p v] facts]
                  (append!* s (event/assert-fact
                               {:ticket existing :actor actor-name :at at
                                :parents (dag/heads (store/events s existing))
                                :path p :value v})
                            opts))
                {:outcome (if auto? :auto :comment) :id existing :msgid msgid
                 :facts (count facts) :actor actor-name}))

            :else
            (let [id (mail-ticket-id msgid)
                  ;; the deterministic id IS the dedup key here: if this
                  ;; message already opened its ticket, re-polling finds
                  ;; the create event and stops — robust even for a blank
                  ;; body. The legacy MD5 id is consulted too, so mail
                  ;; ingested by an older build re-polls to its existing
                  ;; ticket instead of opening a second one.
                  prior (first (filter #(seq (store/events s %))
                                       [id (legacy-mail-ticket-id msgid)]))]
              (if prior
                (do (refuse-msgid-collision! s prior msgid
                                             (str subject "\n\n" body))
                    {:outcome :dup :id prior :msgid msgid})
                (let [proc-name (safe-name (or (:process cfg)
                                               (throw (ex-info "no :process in config for a new-ticket mail"
                                                               {:reason :mail/no-process}))))
                      proc (load-process proc-name)
                      reporter-id (when (and authenticated? rkey (map? (:reporter cfg)) from)
                                    (reporter/pseudonym rkey from))
                      at (mail-at msg msgid (max-date-age cfg))
                      ;; the row first: a ticket whose pseudonym nobody
                      ;; can resolve is worse than a row with no ticket
                      _ (when reporter-id
                          (reporter/remember! (reporter/table-of (:reporter cfg)) reporter-id from (now)))
                      e (event/create-ticket {:ticket id :actor actor-name :at at
                                              :title (or (not-empty subject) "(no subject)")
                                              :process (keyword proc-name)
                                              :version (:process/version proc)
                                              :process-hash (archive-process! proc)})]
                  (append!* s e opts)
                  (when reporter-id
                    (append!* s (event/assert-fact
                                 {:ticket id :actor actor-name :at at
                                  :parents (dag/heads (store/events s id))
                                  :path (reporter/fact-of (:reporter cfg)) :value reporter-id})
                              opts))
                  ;; always attach the mail artifact — the readable comment
                  ;; and the mail/<message-id> marker, present even when the
                  ;; body is empty
                  (mail-blob! s id actor-name at path (str subject "\n\n" body) opts)
                  (cond-> {:outcome (if auto? :auto :ticket) :id id :msgid msgid :actor actor-name}
                    reporter-id (assoc :reporter reporter-id)))))))))))

(defn ingest-isolated!
  "Ingest one FETCHED message in isolation through `ingest-message!`:
  record its outcome in `tally`, print a line, and return the outcome —
  one of `ingest-message!`'s, :skip for a refusal (an ex-info: DKIM,
  a blocked or unknown sender, a reused Message-ID, a message without a
  time or ahead of our clock) or :error for any
  other failure. NEVER throws — a refusal or crash is logged and
  swallowed so a batch poll continues past one bad message. This is the
  atom-bomb-proof heart shared by every mail bridge, and `uid` is only
  how its lines name the message."
  [s cfg opts uid raw tally]
  (let [bump #(swap! tally update % (fnil inc 0))
        pfx (some-> (::label cfg) (str ": "))]
    (try
      (let [{:keys [outcome id msgid facts reporter]} (ingest-message! s cfg raw opts)]
        (bump outcome)
        (println (str pfx (case outcome
                   :own (str "uid " uid ": dropped our own mail (loop guard)")
                   :dup (str "uid " uid ": already ingested " msgid)
                   :auto (str "uid " uid ": recorded auto-reply -> " (sid id) " (no cascade)")
                   :comment (str "uid " uid ": comment -> " (sid id)
                                 (when (pos? (long (or facts 0))) (str " (+" facts " fact(s))")))
                   :ticket (str "uid " uid ": new ticket " (sid id)
                                (when reporter (str " from " (subs reporter 0 (+ 8 (count reporter/pseudonym-prefix))) "…")))
                   (str "uid " uid ": " outcome))))
        outcome)
      (catch clojure.lang.ExceptionInfo e
        (bump :skip)
        (binding [*out* *err*] (println (str pfx "skip uid " uid ": " (ex-message e))))
        :skip)
      (catch Throwable e
        (bump :error)
        (binding [*out* *err*] (println (str pfx "error uid " uid ": " (ex-message e))))
        :error))))

(defn- ingest-one!
  "`ingest-isolated!`, answering TRUE when the message was handled (so a
  POP3 caller may delete it) and FALSE on a skip or an error (leave it on
  the server for retry or an admin's eyes)."
  [s cfg opts uid raw tally]
  (not (#{:skip :error} (ingest-isolated! s cfg opts uid raw tally))))

(defn- report!
  "Flush the derivation cache, print the ingest tally and exit 0."
  [tally]
  (cache-flush!)
  (println (str "ingest complete: " (into (sorted-map) @tally)))
  (exit! 0))

(defn- resolve-mailbox
  "A mailbox's IMAP settings with its secrets resolved, retried with
  backoff while the secret source fails (a locked password manager) when
  `retry?`, else thrown at once. A {:command} secret runs through the
  briko.process Runner `runner` (the local one when nil)."
  [mb retry? runner]
  (loop [backoff 1000]
    (let [r (try {:ok (secret/resolve-secrets nil (:imap mb) {:runner runner})}
                 (catch clojure.lang.ExceptionInfo e
                   (if retry? {:retry (ex-message e)} (throw e))))]
      (or (:ok r)
        (do (binding [*out* *err*]
              (println (str (:id mb) ": " (:retry r) "; retrying in " (quot backoff 1000) " s")))
            (Thread/sleep (long backoff))
            (recur (min (* 2 backoff) 60000)))))))

(defn- watch-mailboxes!
  "Watch every mailbox at once, one thread each, ingesting through
  `handle`. Returns the mailboxes whose watch ended with an error; with
  production settings a watch only ends that way. Secrets are resolved
  through the briko.process Runner `runner` (the local one when nil)."
  [mbs handle runner]
  (let [failed (atom [])
        threads (mapv (fn [mb]
                        ;; bound-fn: the thread sees this one's output streams
                        ;; (and, in tests, its bound watch-cycle cap)
                        (let [^Runnable f
                              (bound-fn []
                                (try
                                  (let [conn (resolve-mailbox mb true runner)]
                                    (println (str (:id mb) ": watching " (:user conn) " on " (:host conn)
                                                  " over IMAP IDLE"))
                                    (imap/watch conn #(handle mb %1 %2)))
                                  (catch Throwable e
                                    (swap! failed conj (:id mb))
                                    (binding [*out* *err*]
                                      (println (str (:id mb) ": the watch ended: " (ex-message e)))))))]
                          (doto (Thread. f (str "tik-imap-" (:id mb)))
                            (.setDaemon true)
                            (.start))))
                      mbs)]
    (doseq [^Thread t threads] (.join t))
    @failed))

(defn cmd-bridge-imap
  "bridge imap [--config imap.edn] [--mailbox <id>] [--watch]
  Poll IMAP mailboxes over TLS and ingest new mail — the inbound
  complement to the email sink. Config at the store root, one mailbox:

    {:imap {:host \"imap.example.com\" :user \"desk@example.com\"
            :password {:credential \"imap-pw\"}  ; or {:command …}/{:file …}
            :mailbox \"INBOX\" :search \"UNSEEN\"}
     :process :support :default-actor \"inbound\"
     :from->actor {\"vip@corp.com\" \"vip\"}
     :dkim {:require true :authserv-id \"mx.example.com\"}}

  or several under :mailboxes, each with an :id and its own :imap and
  :process, the other top-level keys serving as defaults (tik.mailbox).
  :imap reads one :mailbox (INBOX by default) or a vector of :folders,
  each a folder name or a prefix pattern such as \"suppliers/*\" that is
  resolved against the account's own folders on every poll and every
  IDLE wake; a pattern matching nothing is reported, never an error.
  :authserv-id is a string, an anchored {:pattern \"mx[0-9]+\\\\.example\\\\.org\"}
  or a list of both; only the topmost Authentication-Results header counts.
  A :mailboxes list must require DKIM against a pinned :authserv-id and
  take its password from a secret spec. Plaintext (:tls false) is refused
  for any host that is not a loopback address. --mailbox reads only the
  one it names.

  Every message is ingested in ISOLATION (see ingest-one!): loop-safe,
  idempotent (BODY.PEEK never marks \\Seen; content addressing dedups a
  re-fetch), so a cron/timer can run it as often as you like.

  With --watch it does NOT return: it holds one connection per mailbox
  open and uses IMAP IDLE (RFC 2177) to ingest mail the instant it
  arrives, reconnecting with backoff on any drop — the long-running mode
  for a backend pipeline or a service unit. IDLE watches the first of a
  mailbox's folders; the others are read on every wake, at least every
  :poll-ms (ADR 0053).

  Every {:command} secret runs through the briko.process Runner `runner`
  (the local one when nil)."
  [{:keys [opts runner]}]
  (let [cfg-file (or (:config opts) (str (io/file (root) "imap.edn")))
        _ (when-not (.exists (io/file cfg-file))
            (die (str "no imap config at " cfg-file
                      " (need {:imap {:host … :user … :password …} :process … :default-actor …}"
                      " or {:mailboxes [ … ]})")))
        cfg (read-edn-file (io/file cfg-file))
        _ (when-let [problems (seq (mailbox/problems cfg false))]
            (die (str "refusing " cfg-file ":\n  " (str/join "\n  " problems))))
        list? (contains? cfg :mailboxes)
        mbs (or (mailbox/select (mailbox/mailboxes cfg) (:mailbox opts))
                (die (str "no mailbox " (pr-str (:mailbox opts)) " in " cfg-file)))
        rkeys (atom {})
        mbs (mapv #(prepare-reporter % (root) rkeys runner) mbs)
        s (the-store)
        tally (atom {})
        lock (Object.)
        handle (fn [mb uid raw]
                 (locking lock
                   (let [r (ingest-one! s (cond-> mb list? (assoc ::label (:id mb))) opts uid raw tally)]
                     (cache-flush!)
                     r)))]
    (if (:watch opts)
      (let [failed (watch-mailboxes! mbs handle runner)]
        (cache-flush!)
        (println (str "ingest complete: " (into (sorted-map) @tally)))
        (exit! (if (seq failed) 1 0)))
      (let [failed (doall
                    (for [mb mbs
                          :let [ok? (try
                                      (doseq [{:keys [uid raw]} (imap/fetch-messages (resolve-mailbox mb false runner))]
                                        (handle mb uid raw))
                                      true
                                      (catch clojure.lang.ExceptionInfo e
                                        (if list?
                                          (do (binding [*out* *err*]
                                                (println (str (:id mb) ": " (ex-message e))))
                                              false)
                                          (throw e))))]
                          :when (not ok?)]
                      (:id mb)))]
        (cache-flush!)
        (println (str "ingest complete: " (into (sorted-map) @tally)))
        (exit! (if (seq failed) 1 0))))))

(defn cmd-bridge-pop3
  "bridge pop3 [--config pop3.edn]
  Poll a POP3 mailbox over TLS and ingest new mail — same routing, DKIM
  gate, MIME decoding, and loop guards as `bridge imap`, for mailboxes
  that only speak POP3. Config mirrors imap.edn under a :pop3 key:

    {:pop3 {:host \"pop.example.com\" :user \"desk@example.com\"
            :password {:credential \"pop-pw\"} :delete false}
     :process :support :default-actor \"inbound\" …}

  With :delete false (the default, safest) messages are LEFT on the
  server and re-fetched each poll — harmless because content addressing
  dedups them. Set :delete true for a busy mailbox: a message is removed
  only AFTER it was ingested cleanly, so nothing is lost to a mid-poll
  crash (the next poll re-fetches and dedups, then deletes).

  Every {:command} secret runs through the briko.process Runner `runner`
  (the local one when nil)."
  [{:keys [opts runner]}]
  (let [cfg-file (or (:config opts) (str (io/file (root) "pop3.edn")))
        _ (when-not (.exists (io/file cfg-file))
            (die (str "no pop3 config at " cfg-file
                      " (need {:pop3 {:host … :user … :password …} :process … :default-actor …})")))
        raw-cfg (read-edn-file (io/file cfg-file))
        _ (when-let [problems (seq (mailbox/pop3-problems raw-cfg))]
            (die (str "refusing " cfg-file ":\n  " (str/join "\n  " problems))))
        cfg (prepare-reporter raw-cfg (root) (atom {}) runner)
        s (the-store)
        tally (atom {})]
    (pop3/process-mailbox (secret/resolve-secrets nil (:pop3 cfg) {:runner runner})
                          (fn [uidl raw] (ingest-one! s cfg opts uidl raw tally)))
    (report! tally)))

(def ^:private ex-tempfail
  "EX_TEMPFAIL of sysexits.h: an MTA that pipes mail to us queues the
  message and delivers it again later."
  75)

(defn- ingest-stdin!
  "`ingest-message!` of the message on stdin. A deferred message ends the
  command with `ex-tempfail`; every other refusal is thrown."
  [s cfg opts]
  (try
    (ingest-message! s cfg (slurp *in*) opts)
    (catch clojure.lang.ExceptionInfo e
      (when-not (= :mail/deferred (:reason (ex-data e))) (throw e))
      (binding [*out* *err*] (println (str "tik: " (ex-message e))))
      (exit! ex-tempfail))))

(defn cmd-bridge
  "bridge email [--config bridge.edn] < message
  One RFC822 message on stdin — MTA-agnostic: procmail, fetchmail,
  maildrop, or a paste all work. The bridge is an ACTOR (ADR 0019
  inbound): the sender maps to an actor via the config's :from->actor
  (unknown senders use :default-actor or are rejected), a subject
  containing [tik <id-prefix>] comments that ticket, anything else
  opens a new ticket under :process with the body as first comment.
  Loop-safe and idempotent — our own mail and auto-replies never cascade,
  and re-feeding a message is a no-op (see ingest-message!). A message
  dated ahead of our clock exits 75, so the MTA tries it again later. Set
  TIK_KEY so the bridge's claims are signed like anyone else's.

  Every program a subcommand starts for a {:command} secret runs through
  the briko.process Runner `runner` (the local one when nil)."
  [{:keys [pos opts runner]}]
  (when (= "oidc" (first pos)) (cmd-bridge-oidc opts runner))
  (when (= "jwks" (first pos)) (cmd-bridge-jwks opts))
  (when (= "gate" (first pos)) (cmd-bridge-gate opts))
  (when (= "intoto" (first pos)) (cmd-bridge-intoto {:pos (rest pos) :opts opts}))
  (when (= "workload" (first pos)) (cmd-bridge-workload opts))
  (when (= "oid4vci" (first pos)) (cmd-bridge-oid4vci opts))
  (when (= "imap" (first pos)) (cmd-bridge-imap {:opts opts :runner runner}))
  (when (= "pop3" (first pos)) (cmd-bridge-pop3 {:opts opts :runner runner}))
  (when (= "pimdir" (first pos))
    ;; tik.bridge-pimdir reads SQLite through java.sql and hashes with
    ;; commons-codec, neither of which babashka has, so it loads only
    ;; when asked for and says why it cannot under bb
    (let [cmd (try (requiring-resolve 'tik.bridge-pimdir/cmd-bridge-pimdir)
                   (catch Throwable e
                     (die (str "bridge pimdir needs the tik binary or the JVM, with a SQLite"
                               " driver: " (ex-message e)))))]
      (cmd {:opts opts :runner runner})))
  (when (= "github" (first pos)) (sync/cmd-bridge-github opts runner))
  (when (= "gitlab" (first pos)) (sync/cmd-bridge-gitlab opts runner))
  (when (= "redmine" (first pos)) (sync/cmd-bridge-redmine opts runner))
  (when (= "odoo" (first pos))
    (if (= "describe" (second pos))
      (sync/cmd-bridge-odoo-describe opts runner)
      (sync/cmd-bridge-odoo opts runner)))
  (when-not (= "email" (first pos))
    (die (str "usage: tik bridge email [--config bridge.edn] < message\n"
              "       tik bridge imap [--config imap.edn]\n"
              "       tik bridge pop3 [--config pop3.edn]\n"
              "       tik bridge pimdir [--config pimdir.edn] [--watch]\n"
              "       tik bridge github [--config github.edn] [--delivery FILE]\n"
              "       tik bridge gitlab [--config gitlab.edn]\n"
              "       tik bridge redmine [--config redmine.edn]\n"
              "       tik bridge odoo [--config odoo.edn]\n"
              "       tik bridge odoo describe --model M [--config odoo.edn] [--edn | --format json]\n"
              "       tik bridge jwks --issuer <url>\n"
              "       tik bridge workload --github|--token-file F|--token-env VAR\n"
              "       tik bridge oidc [--config oidc.edn] [--registry ID] [--actor A]\n"
              "       tik bridge oid4vci --credential vc.jwt --registry ID"
              " [--jwks-url URL | --jwks FILE]")))
  (let [cfg-file (or (:config opts) (str (io/file (root) "bridge.edn")))
        cfg (prepare-reporter (if (.exists (io/file cfg-file))
                                (read-edn-file (io/file cfg-file))
                                {})
                              (root) (atom {}) runner)
        {:keys [outcome id msgid facts actor]} (ingest-stdin! (the-store) cfg opts)]
    (cache-flush!)
    (println (case outcome
               :own "dropped: our own message (loop guard)"
               :dup (str "already ingested " msgid)
               :auto (str "recorded auto-reply -> " (sid id) " (no cascade)")
               :comment (str "comment -> " (sid id) " as " actor
                             (when (pos? (long (or facts 0))) (str " (+ " facts " fact(s))")))
               :ticket (str id)))))

;; ---------------------------------------------------------------- effects
;; ADR 0019: effects observe derivation. Delivery lives entirely outside
;; the log; the sent-ledger is a DISPOSABLE cache (ADR 0013) — deleting
;; it can only cause a resend, never wrong truth.
