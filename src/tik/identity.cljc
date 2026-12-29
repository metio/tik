;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.identity
  "The identity lens: key bindings as evidence (PLAN §9 rung 2, ADR 0010).

  A registry ticket accumulates `:identity` attestations, each claiming
  that an IdP subject presented a token and that this actor's public key
  belongs to them. This namespace reads that log and answers one
  question: WHICH KEYS MAY SIGN AS WHICH ACTOR?

  Two properties make the answer safe to build a trust base on.

  **A binding is a claim, not an authority.** Anyone may append an
  attestation saying their key is actor `seb`; nothing about writing it
  makes it true. What makes a binding count is that its id-token
  verifies against the issuer's signing keys — so trust flows from the
  IdP's signature, not from having reached the log. The check is
  injected (`trusted?`) exactly as tik.oid4vci injects its verifier:
  parsing and selection stay pure and testable here, and the porcelain
  supplies the cryptography and the pinned key material.

  **Verification never calls the IdP.** The id-token rides inside the
  attestation and the issuer's keys are pinned in the store, so a
  binding is checkable offline, years later, on a machine that has
  never heard of the issuer — the same promise the rest of the ladder
  makes. An IdP that disappears does not invalidate history.

  Bindings accumulate rather than replace: a rotated key is a new
  binding, and the old one keeps saying what was true when it was
  written. Nothing here decides whether a key is CURRENT, because
  nothing here knows when the signature it is judging was made — that
  question belongs to the caller holding the event's own timestamp."
  (:require [clojure.string :as str]
            [tik.reduce :as red]
            [tik.shape :as shape]))

(def claim-type
  "The attestation body's :claim value that marks a key binding."
  :identity)

(defn bindings
  "Every key binding claimed on a registry ticket's log, in fold order.

  Reads `:attestation/add` events only — attestations are lens material
  and `ticket-state` ignores them on purpose, so this walks the ordered
  event set itself. Each entry carries the event that made the claim, so
  a caller can say WHICH signed event a trust decision rests on."
  [events]
  (into []
        (comp (filter #(= :attestation/add (:event/type %)))
              (filter #(= claim-type (get-in % [:event/body :claim])))
              (map (fn [e]
                     (let [b (:event/body e)]
                       {:actor (:identity/actor b)
                        :public-key (:identity/public-key b)
                        :issuer (:identity/issuer b)
                        :subject (:identity/subject b)
                        :username (:identity/username b)
                        :id-token (:identity/id-token b)
                        :event (:event/id e)
                        :at (:event/at e)}))))
        (red/ordered events)))

(def ^:private key-types
  "The OpenSSH public key types a binding may name."
  #{"ssh-ed25519" "sk-ssh-ed25519@openssh.com" "ecdsa-sha2-nistp256"
    "ecdsa-sha2-nistp384" "ecdsa-sha2-nistp521" "sk-ecdsa-sha2-nistp256@openssh.com"
    "ssh-rsa"})

(defn public-key-line?
  "Whether `s` is one OpenSSH public key and nothing else: a known type,
  a base64 blob and an optional comment, on one line without control
  characters. The value lands verbatim in an allowed-signers file, where a
  line break starts a new grant and a leading option such as
  cert-authority changes what the key may sign, so anything else is
  refused rather than escaped."
  [s]
  (boolean
   (and (string? s)
        (not (re-find #"[\x00-\x1f\x7f]" s))
        (when-let [[_ type blob] (re-matches #"(\S+) ([A-Za-z0-9+/]+={0,2})(?: [^\x00-\x1f\x7f]*)?" s)]
          (and (contains? key-types type) (seq blob))))))

(defn composite-key-line?
  "Whether `s` has the shape of one composite public key line,
  `mldsa87-p384 <base64>` (ADR 0055), on one line without control
  characters. Whether the base64 holds a key is for the verifier, which
  decodes it."
  [s]
  (boolean (and (string? s) (re-matches #"mldsa87-p384 [A-Za-z0-9+/]+={0,2}" s))))

(defn binding-key-line?
  "Whether `s` is a key a binding may bind: one OpenSSH public key, or one
  composite public key (ADR 0055 point 2)."
  [s]
  (or (public-key-line? s) (composite-key-line? s)))

(def ^:private max-principal-bytes
  "The longest principal, in bytes. Every accepted character is ASCII, so
  the character count of an accepted name is its byte count."
  1022)

(def ^:private plain-name
  "A name that is not a URI."
  #"[A-Za-z0-9._@+-]+")

(def ^:private spiffe-id
  "A SPIFFE ID in canonical form with at least one path segment. Group 1 is
  the path, whose dot segments the pattern does not refuse."
  #"spiffe://[a-z0-9._-]{1,255}((?:/[A-Za-z0-9._-]+)+)")

(defn principal?
  "Whether `s` may stand as the principal of an allowed-signers line: at
  most 1022 bytes, and either a plain name of letters, digits and `._@+-`
  or a canonical SPIFFE ID `spiffe://<trust domain>/<path>`.

  The field is a comma-separated list of patterns there, so `*`, `?`, `,`
  and `!` would grant other principals, and whitespace or quotes would
  start the options field. No character of a SPIFFE ID does either: OpenSSH
  reads `:` and `/` literally.

  The SPIFFE form is the canonical form of the SPIFFE ID standard, narrowed
  twice. It needs at least one path segment, because the bare ID of a trust
  domain names no party that signs anything. It is capped at 1022 bytes
  instead of 2048, as plain names are, because OpenSSH refuses a longer
  pattern and with it every principal on that line.

  A form that is not canonical (an uppercase trust domain, an empty or dot
  segment, a trailing slash, percent-encoding) is refused rather than
  normalised, so one actor is one byte string wherever actors are compared.
  verify.sh states the same grammar in its principal_ok."
  [s]
  (boolean
   (and (string? s)
        (<= (count s) max-principal-bytes)
        (or (re-matches plain-name s)
            (when-let [[_ path] (re-matches spiffe-id s)]
              (not-any? #{"." ".."} (str/split path #"/")))))))

(defn- usable?
  "A binding missing any of the three fields a trust decision needs, or
  whose actor or key could not stand in an `actors` line as one principal
  and one key, is not a weak claim, it is not a claim: there is nothing
  to check.

  The `map?` guard is load-bearing rather than defensive noise. These
  functions are public and take whatever a caller hands them, and map
  destructuring of a SEQ routes through kwargs support — which throws on
  an odd element count instead of returning nil. A trust base must not
  raise on garbage it is asked to judge; it must decline it."
  [b]
  (and (shape/plain-map? b)
       (let [{:keys [actor public-key id-token]} b]
         (and (principal? actor)
              (binding-key-line? public-key)
              (string? id-token) (seq id-token)))))

(defn verified
  "The bindings `trusted?` accepts — the ones whose id-token really came
  from the issuer they name.

  `trusted?` is one predicate over a binding map, injected so this stays
  a pure function of the log: the porcelain passes one that checks the
  JWT against pinned JWKS, and a test passes one that answers from a
  set. A predicate that throws is treated as a refusal, because a
  binding that cannot be checked has not been verified — failing open
  here would let a malformed token widen the trust base."
  [bindings trusted?]
  (into [] (filter (fn [b]
                     (and (usable? b)
                          (try (boolean (trusted? b))
                               (catch #?(:clj Throwable :cljs :default) _
                                 false)))))
        (when (seqable? bindings) bindings)))

(defn signing-keys
  "actor -> #{public-key} over verified bindings: who may sign as whom.

  The shape a verifier wants — an actor with no verified binding is
  absent rather than present-and-empty, so a caller cannot mistake
  \"nobody vouched for this actor\" for \"this actor has no keys\"."
  [verified-bindings]
  (reduce (fn [acc b]
            ;; same reason as `usable?`: anything that is not a map is
            ;; declined rather than destructured
            (if-let [{:keys [actor public-key]} (when (shape/plain-map? b) b)]
              (update acc actor (fnil conj #{}) public-key)
              acc))
          {}
          (when (seqable? verified-bindings) verified-bindings)))
