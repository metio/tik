;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.submit
  "prepare and submit (ADR 0038 point 3): a write whose signature is made
  by the client, so a shared server never holds the key of the actor it
  stores events for.

  `tik prepare` composes the event of one gated intent, exactly as
  `tik agent set|attest` would append it: the frontier must admit the
  action for the actor, the actor is the one named, and the parents are
  the ticket's heads now. It prints the canonical stored bytes (ADR 0007)
  and their id, and writes nothing.

  The client signs those bytes with its composite key, `tik key sign`
  (ADR 0055), so the server never needs it.

  `tik submit` takes the bytes and the detached signature, recomputes the
  id from the bytes and judges them by the admission gate (tik.admit) for
  the actor the connection proved: canonical bytes, parents present, a
  composite signature that verifies as the event's actor, that actor
  equal to the connection's, and the store's write policy, which for a
  gated actor is the frontier at the moment of the submit. Only then are
  the event and its sidecars stored.

  Two clients that prepare against the same heads both submit and leave
  two heads, which union like any concurrent writes; contention between
  their facts resolves by derivation (:conflicted). Neither path takes a
  lock (ADR 0021), and a client holding its own replica may compose the
  bytes itself, since submit checks the same things whoever composed
  them."
  (:require [clojure.java.io :as io]
            [tik.admit :as admit]
            [tik.agent :as agent]
            [tik.audit :as audit]
            [tik.canonical :as canonical]
            [tik.cli-core :as core :refer [cache-flush! die exit! resolve-id root the-store]]
            [tik.event-signature :as event-signature]
            [tik.pqsig :as pqsig]
            [tik.render :refer [emit-data]]
            [tik.store.protocol :as store]
            [tik.verify :as verify])
  (:import (java.util Base64)))

(defn- b64 ^String [^bytes b]
  (.encodeToString (Base64/getEncoder) b))

(defn- unb64
  "The bytes the base64 text `s` encodes, line breaks allowed, so the
  output of `base64` on any platform reads back; nil when it encodes
  none."
  ^bytes [s]
  (when (string? s)
    (try (let [b (.decode (Base64/getMimeDecoder) ^String s)]
           (when (pos? (alength b)) b))
         (catch IllegalArgumentException _ nil))))

(defn event-bytes
  "The canonical stored bytes of `event`, the bytes its id hashes and its
  signature signs."
  ^bytes [event]
  (.getBytes ^String (canonical/emit (dissoc event :event/id)) "UTF-8"))

(def ^:private sign-hint
  "printf %s <event-base64> | base64 -d > event && tik key sign event --key <composite key>")

(defn prepared
  "What `tik prepare` answers for the gated `event` taking `action`."
  [event action]
  (let [bs (event-bytes event)]
    {:ticket (str (:event/ticket event))
     :actor (:event/actor event)
     :action action
     :id (:event/id event)
     :event (String. bs "UTF-8")
     :event-base64 (b64 bs)
     :context event-signature/context
     :sign sign-hint}))

(defn cmd-prepare
  "prepare set <id> k=v --actor A | prepare attest <id> <claim> --actor A:
  the canonical bytes of the event `tik agent` would append for A, for A
  to sign and `tik submit`. Refused (exit 3) unless the frontier admits
  the action for A; writes nothing."
  [{:keys [pos opts]}]
  (let [[sub ticket & args] pos
        usage "usage: tik prepare set <id> k=v | attest <id> <claim-edn> --actor A"
        who (or (:actor opts) (die "prepare needs --actor, the actor that will sign"))
        _ (when-not (and (#{"set" "attest"} sub) ticket) (die usage))
        s (the-store)
        {:keys [action event]} (agent/gated-event s (resolve-id s ticket) who sub args opts)
        out (prepared event action)]
    (when-not (emit-data opts out)
      (println "id" (:id out))
      (println "event-base64" (:event-base64 out))
      (println "sign:" sign-hint))))

(defn- pq-sidecar-name
  "The sidecar name of the ML-DSA-65 signature `sig` over `bs`: the
  fingerprint of the key pq-signers grants the event's actor that
  verifies it. Dies when there is none, since no name would be honest."
  [^bytes bs ^bytes sig id]
  (let [f (io/file (root) "pq-signers")
        actor (:event/actor (try (canonical/parse (String. bs "UTF-8"))
                                 (catch Exception _ nil)))
        registry (when (.isFile f)
                   (try (pqsig/parse-registry (slurp f))
                        (catch Exception e (die (str "pq-signers: " (ex-message e))))))
        entry (when actor (pqsig/signer-entry registry actor sig bs))]
    (if entry
      (str id ".pqsig." (:fpr entry))
      (die (str "the ML-DSA-65 signature verifies for no key pq-signers grants "
                (or actor "the event's actor") " - nothing was stored")))))

(defn- composite-fingerprint
  "The fingerprint of the composite key `registry` (tik.event-signature/
  registry) grants the event's actor with `tik-event` under which `sig`
  verifies over `bs`, or nil. A composite signature does not name its
  key, so the sidecar is named by the registered key that made it."
  [registry ^bytes bs ^bytes sig]
  (let [actor (:event/actor (try (canonical/parse (String. bs "UTF-8"))
                                 (catch Exception _ nil)))]
    (some (fn [[fpr reg]]
            (when (and actor (= actor (:actor reg))
                       (contains? (:namespaces reg) event-signature/context)
                       (event-signature/verify-with-key (:public-key reg) bs sig))
              fpr))
          registry)))

(defn batch
  "The admission batch of one submitted event: its bytes under the id
  they hash to, for ticket `tid`, and its sidecars named by the keys that
  made them. Dies when no composite key the store's `actors` grants the
  event's actor made the signature, since there is no key to name it by."
  [tid ^bytes bs ^bytes sig ^bytes pq]
  (let [id (canonical/address-of-bytes bs)
        fpr (or (composite-fingerprint (verify/composite-registry (root)) bs sig)
                (die (str "the signature is no composite signature by a key actors grants the"
                          " event's actor tik-event (tik key sign) - nothing was stored")))]
    {:events [{:ticket tid :id id :bytes bs}]
     :sidecars (cond-> [{:ticket tid :name (event-signature/sidecar-name id fpr) :bytes sig}]
                 pq (conj {:ticket tid :name (pq-sidecar-name bs pq id) :bytes pq}))}))

(defn cmd-submit
  "submit <id> <event-base64> <signature-base64> [<pq-signature-base64>]
  [--as A]: store a client-signed event once the admission gate admits
  it. --as names the actor the connection proved, which the event must
  be by; the composite signature must verify as that actor, so a submit
  never stores an unsigned event. Prints every verdict
  and exits 3 when anything was refused."
  [{:keys [pos opts]}]
  (let [[ticket ev sig pq & more] pos
        usage "usage: tik submit <id> <event-base64> <signature-base64> [<pq-signature-base64>] [--as A]"
        _ (when (or (nil? sig) (seq more)) (die usage))
        s (the-store)
        tid (resolve-id s ticket)
        bs (or (unb64 ev) (die "the event is not base64 - nothing was stored"))
        sig (or (unb64 sig) (die "the signature is not base64 - nothing was stored"))
        pq (when pq (or (unb64 pq) (die "the ML-DSA-65 signature is not base64 - nothing was stored")))
        b (batch tid bs sig pq)
        result (admit/admit (assoc (core/admission-ctx opts) :write? true) b)]
    (doseq [e (admit/admitted-events b result)]
      (store/append! s e))
    (doseq [{:keys [ticket name bytes]} (admit/admitted-sidecars b result)]
      (store/put-sidecar! s ticket name bytes))
    (cache-flush!)
    (when-not (emit-data opts result)
      (audit/print-admission result "stored"))
    (exit! (if (seq (admit/refused result)) 3 0))))
