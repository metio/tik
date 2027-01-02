;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.delegation-trust
  "Which delegations the audit trusts, and which signatures or events
  they credit (ADR 0037, ADR 0068). tik.delegation judges a
  delegation's shape and scope from the events alone; this namespace adds
  the signatures.

  A delegation is trusted when its attestation carries a signature that
  verifies as the delegator through `actors` alone: a composite `.csig.`
  sidecar through the composite keys `actors` grants `tik-event`
  (ADR 0055), or an SSHSIG `.sig.` sidecar through its OpenSSH lines. A key that rung 2 or
  another delegation grants cannot delegate, so there are no chains. With
  `{:delegation {:require-touch true}}` in `oidc.edn` the delegation also
  needs a touch: an SSHSIG by a security key `actors` registers for the
  delegator over the same attestation, whose touch briko.sshsig already
  requires. No security key the maintainer holds signs ML-DSA, so the
  touch rides beside the composite signature (ADR 0055 point 10), and
  `tik review --batch --touch-key` makes it.
  An `oidc.edn` that does not parse trusts no delegation, because a typo
  must not reopen what the setting closes."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.composite-key :as ck]
            [tik.delegation :as delegation]
            [tik.event-signature :as event-signature]
            [tik.identity :as identity]
            [tik.key-source :as key-source]
            [tik.sign :as sign]
            [briko.sshsig :as sshsig]
            [tik.store.protocol :as store]))

(defn policy-of
  "`{:require-touch bool}` from a parsed `oidc.edn` map, or `::malformed`
  when it is not a map or its `:delegation` setting is anything but
  `{:require-touch true}` or `{:require-touch false}`. A misspelt or
  missing key reads as malformed, because reading it as absent would turn
  the touch requirement off."
  [conf]
  (let [d (when (map? conf) (:delegation conf))]
    (cond
      (not (map? conf)) ::malformed
      (nil? d) {:require-touch false}
      (and (map? d) (= #{:require-touch} (set (keys d))) (boolean? (:require-touch d)))
      {:require-touch (:require-touch d)}
      :else ::malformed)))

(defn policy
  "The store's delegation policy from `oidc.edn` (see policy-of); no file
  means no touch requirement."
  [root]
  (let [f (io/file root "oidc.edn")]
    (if-not (.exists f)
      {:require-touch false}
      (policy-of (try (canonical/parse (slurp f)) (catch Exception _ ::malformed))))))

(defn- sig-names [s ticket target]
  (filterv #(str/starts-with? % (str target ".sig.")) (store/sidecar-names s ticket)))

(defn- composite-sigs
  "The composite signature sidecars of event `target` as [{:name :signature}]."
  [s ticket target]
  (mapv (fn [n] {:name n :signature (store/read-sidecar s ticket n)})
        (event-signature/sidecar-names (store/sidecar-names s ticket) target)))

(defn- security-key? [sig]
  (some-> (sshsig/signer-key-type sig) (str/starts-with? "sk-")))

(defn judge
  "Whether the delegation `d` is trusted, given the bytes of its event, its
  detached SSHSIG signatures `sigs`, its composite signatures
  `composite-sigs` ([{:name :signature}]), the rung-1 allowed-signers
  `signers` text, the composite keys `composite` that `actors` registers
  (tik.event-signature/registry) and the policy: {:trusted? bool :why
  reason-or-nil :fingerprints #{…}}, the last the composite keys whose
  signature verifies, empty for a delegation an SSHSIG alone trusts. Rung 1 alone counts, so a caller passes only the lines
  a human curated, never a key a binding or another delegation grants.
  The touch the policy may require comes from a security key's SSHSIG
  over the same attestation, beside the signature that trusts it."
  [d {:keys [bytes sigs composite-sigs signers composite policy]}]
  (let [rung-1 (filterv #(and % bytes (string? signers)
                              (true? (sign/verify-text signers bytes % (:actor d) sign/namespace-event)))
                        sigs)
        fingerprints (into #{}
                           (comp (filter #(and bytes (:signature %)
                                               (= :verified
                                                  (:verdict (event-signature/judge
                                                             (or composite {})
                                                             {:actor (:actor d) :event-id (:event d)
                                                              :event-bytes bytes :name (:name %)
                                                              :signature (:signature %)})))))
                                 (keep #(event-signature/sidecar-fingerprint (:event d) (:name %))))
                           composite-sigs)
        why (cond
              (seq (:problems d)) (str "malformed: " (str/join ", " (map name (:problems d))))
              (= ::malformed policy) "the delegation policy does not parse, so no delegation is trusted"
              (and (empty? rung-1) (empty? fingerprints))
              (str "not signed by a key actors grants " (:actor d))
              (and (:require-touch policy) (not-any? security-key? rung-1))
              "the store requires a security key, and a plain key signed it")]
    {:trusted? (nil? why) :why why :fingerprints fingerprints}))

(defn assess
  "Every delegation on `registry-events`, each with `:trusted?` and, when
  it is not, a `:why` a reader can act on."
  [root s registry-events]
  (let [pol (policy root)
        actors (io/file root "actors")
        signers (when (.isFile actors) (slurp actors))
        composite (key-source/composite-keys root nil)]
    (mapv
     (fn [d]
       (let [bytes (when (:ticket d) (store/event-bytes s (:ticket d) (:event d)))
             sigs (when bytes (mapv #(store/read-sidecar s (:ticket d) %)
                                    (sig-names s (:ticket d) (:event d))))
             csigs (when bytes (composite-sigs s (:ticket d) (:event d)))]
         (merge d (judge d {:bytes bytes :sigs sigs :composite-sigs csigs
                            :signers signers :composite composite :policy pol}))))
     (delegation/delegations registry-events))))

(defn credit
  "The trusted delegation that covers `event` and whose OpenSSH key
  verifies the SSHSIG `sig` over `event-bytes`, or nil."
  [assessed event ^bytes event-bytes sig]
  (some (fn [d]
          (when (and (:trusted? d)
                     (delegation/covers? d event)
                     (identity/public-key-line? (:public-key d))
                     (true? (sign/verify-text (sign/allowed-signers-line (:actor d) (:public-key d))
                                              event-bytes sig (:actor d) sign/namespace-event)))
            d))
        assessed))

(defn credit-composite
  "The trusted delegation that covers `event` and whose composite key
  verifies the composite signature `sig` over `event-bytes` under the
  event context, or nil."
  [assessed event ^bytes event-bytes sig]
  (some (fn [d]
          (when (and (:trusted? d)
                     (delegation/covers? d event))
            (when-let [pk (ck/parse-public-key-line (:public-key d))]
              (when (event-signature/verify-with-key pk event-bytes sig)
                d))))
        assessed))

(defn manifest-index
  "The trusted manifest delegations of `assessed`, by the digest of each
  event they name: {digest [delegation …]}."
  [assessed]
  (reduce (fn [index d]
            (if (and (:trusted? d) (= :manifest (:form d)))
              (reduce #(update %1 %2 (fnil conj []) d) index (:events d))
              index))
          {}
          assessed))

(defn naming
  "Every trusted manifest delegation in `index` (`manifest-index`) that
  names `event`, whose stored bytes are `event-bytes`. Only a fact
  assertion can be named."
  [index event ^bytes event-bytes]
  (when (and (seq index) event-bytes (= :fact/assert (:event/type event)))
    (let [digest (delegation/digest event-bytes)]
      (filterv #(delegation/names? % event digest) (get index digest)))))

(defn credit-digest
  "The trusted manifest delegation in `index` (`manifest-index`) that names
  `event`, whose stored bytes have the digest `event-digest`
  (tik.delegation/digest), or nil."
  [index event event-digest]
  (some #(when (delegation/names? % event event-digest) %)
        (get index event-digest)))

(defn credit-bytes
  "The trusted manifest delegation in `index` that names `event` by the
  SHA-512 of its stored bytes `event-bytes`, or nil. The digest is
  computed only for a fact assertion, the one type a manifest covers, and
  only when `index` names any event."
  [index event ^bytes event-bytes]
  (when (and (seq index) event-bytes (= :fact/assert (:event/type event)))
    (credit-digest index event (delegation/digest event-bytes))))
