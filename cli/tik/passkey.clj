;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.passkey
  "Passkey bindings: which WebAuthn credential logs a browser into the
  board as which actor (ADR 0047).

  A binding is an attestation on an identity-registry ticket whose body
  names the actor, the credential id, its COSE public key and the relying
  party. It counts only when its event is signed by the actor it names,
  verified against the store's signers (`actors` plus the keys rung 2
  grants), so a passkey speaks for an actor only after that actor's own
  key said so. A revocation is an attestation by the same actor naming the
  credential, and it wins over every binding of it. A credential that two
  actors bind belongs to nobody."
  (:require [clojure.string :as str]
            [tik.args :refer [actor]]
            [tik.cli-core :as core :refer [append!* die now resolve-id the-store]]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.identity :as identity]
            [tik.identity-trust :as identity-trust]
            [tik.reduce :as red]
            [tik.render :refer [shash]]
            [tik.sign :as sign]
            [tik.store.protocol :as store]
            [tik.verify :as verify]
            [tik.webauthn :as webauthn]))

(def bind-claim
  "The attestation :claim of a passkey binding."
  :passkey)

(def revoke-claim
  "The attestation :claim of a passkey revocation."
  :passkey/revoke)

(def rp-id
  "The relying party of every binding: the board runs on loopback, and
  WebAuthn accepts a host name but never an IP address."
  "localhost")

(defn claims
  "Every passkey binding and revocation claimed on the registry events
  `events`, in fold order: {:claim :actor :credential-id :public-key
  :rp-id :event :signer :at}. :signer is the event's actor, which a
  trusted claim must equal :actor."
  [events]
  (into []
        (comp (filter #(= :attestation/add (:event/type %)))
              (filter #(#{bind-claim revoke-claim} (get-in % [:event/body :claim])))
              (map (fn [e]
                     (let [b (:event/body e)]
                       {:claim (:claim b)
                        :actor (:passkey/actor b)
                        :credential-id (:passkey/credential-id b)
                        :public-key (:passkey/public-key b)
                        :rp-id (:passkey/rp-id b)
                        :event (:event/id e)
                        :ticket (:event/ticket e)
                        :signer (:event/actor e)
                        :at (:event/at e)}))))
        (red/ordered events)))

(defn- well-formed?
  "Whether claim `c` names a usable actor and credential, and for a
  binding a COSE key this server can verify with, scoped to `rp-id`."
  [c]
  (and (identity/principal? (:actor c))
       (= (:actor c) (:signer c))
       (webauthn/credential-id? (:credential-id c))
       (or (= revoke-claim (:claim c))
           (and (= rp-id (:rp-id c))
                (try (webauthn/cose-key (webauthn/unb64url (:public-key c)))
                     (catch Exception _ nil))))))

(defn- signed-by-its-actor?
  "Whether claim `c`'s event carries a signature its own actor's key made:
  a composite signature through the composite keys `actors` registers
  (`composite`, tik.event-signature/registry), or an SSHSIG signature
  judged by `signers-at` (tik.identity-trust/signer-view)."
  [s signers-at composite c]
  (let [ev-bytes (store/event-bytes s (:ticket c) (:event c))]
    (boolean
     (when ev-bytes
       (or (some (fn [n]
                   (when-let [sig (store/read-sidecar s (:ticket c) n)]
                     (= :verified
                        (:verdict (event-signature/judge composite
                                                         {:actor (:signer c) :event-id (:event c)
                                                          :event-bytes ev-bytes :name n
                                                          :signature sig})))))
                 (event-signature/sidecar-names (store/sidecar-names s (:ticket c)) (:event c)))
           (when-let [signers (signers-at (:at c))]
             (some (fn [n]
                     (when-let [sig (store/read-sidecar s (:ticket c) n)]
                       (true? (sign/verify-text signers ev-bytes sig (:signer c) sign/namespace-event))))
                   (verify/sidecar-names-for s (:ticket c) (:event c) "sig"))))))))

(defn trusted
  "The bindings of store `s` (root `root`) a browser may log in with:
  credential id -> {:actor :public-key :event}. A binding counts when it
  is well formed and signed by its own actor; a trusted revocation by
  that actor removes the credential, and a credential bound to two actors
  is left out."
  [s root]
  (let [events (verify/registry-events s)
        signers-at (or (identity-trust/signer-view root events) (constantly nil))
        composite (or (verify/composite-registry root) {})
        good (filter #(and (well-formed? %) (signed-by-its-actor? s signers-at composite %))
                     (claims events))
        revoked (set (for [c good :when (= revoke-claim (:claim c))]
                       [(:actor c) (:credential-id c)]))
        binds (for [c good
                    :when (= bind-claim (:claim c))
                    :when (not (revoked [(:actor c) (:credential-id c)]))]
                c)]
    (into {}
          (for [[cred cs] (group-by :credential-id binds)
                :when (= 1 (count (distinct (map :actor cs))))
                :let [c (first cs)]]
            [cred (select-keys c [:actor :public-key :event])]))))

(defn- registry-ticket
  "The identity-registry ticket `ref` names, or a refusal when it is not one."
  [s ref]
  (let [id (resolve-id s ref)]
    (when-not (some #(= id %) (core/registry-ticket-ids s))
      (die (str "passkey: " ref " is not an identity-registry ticket"
                " (tik new identity-registry --title …)")))
    id))

(defn cmd-passkey
  "passkey bind <registry-ticket> <credential-id> <public-key> |
  passkey revoke <registry-ticket> <credential-id> | passkey ls: bind a
  passkey the board's /passkey page registered to the acting actor, take
  a binding back, or list the bindings that count. The binding is an
  attestation signed with the actor's own key, so it says exactly who
  vouched for the passkey."
  [{:keys [pos opts]}]
  (let [[sub ticket cred cose] pos
        s (the-store)]
    (case sub
      "bind"
      (do (when-not (and ticket cred cose)
            (die "usage: tik passkey bind <registry-ticket> <credential-id> <public-key>"))
          (when-not (webauthn/credential-id? cred)
            (die "passkey bind: the credential id is not base64url of 16 to 1023 bytes"))
          (try (webauthn/cose-key (or (webauthn/unb64url cose) (byte-array 0)))
               (catch Exception e
                 (die (str "passkey bind: the public key is not a usable COSE key: " (ex-message e)))))
          (let [id (registry-ticket s ticket)
                who (actor opts)]
            (append!* s (event/add-attestation
                         {:ticket id :actor who :at (now)
                          :parents (dag/heads (store/events s id))
                          :claim {:claim bind-claim
                                  :passkey/actor who
                                  :passkey/credential-id cred
                                  :passkey/public-key cose
                                  :passkey/rp-id rp-id}})
                      opts)
            (println "bound passkey" cred "to" who)))

      "revoke"
      (do (when-not (and ticket cred)
            (die "usage: tik passkey revoke <registry-ticket> <credential-id>"))
          (let [id (registry-ticket s ticket)
                who (actor opts)]
            (append!* s (event/add-attestation
                         {:ticket id :actor who :at (now)
                          :parents (dag/heads (store/events s id))
                          :claim {:claim revoke-claim
                                  :passkey/actor who
                                  :passkey/credential-id cred}})
                      opts)
            (println "revoked passkey" cred "of" who)))

      "ls"
      (let [bound (trusted s (core/root))]
        (if (empty? bound)
          (println "no passkey binding counts in this store")
          (doseq [[cred {a :actor e :event}] (sort-by (comp :actor val) bound)]
            (println (str a "  " cred "  " (shash e))))))

      (die (str "usage: tik passkey bind|revoke|ls"
                (when sub (str " — not " (str/trim (str sub)))))))))
