;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.prepare
  "prepare for every write verb (ADR 0062 sections 3 and 8): the server
  composes the event of a client's intent with tik.compose, the same
  function the local verbs run, and the client checks the composed bytes
  against its intent before it signs them.

  The server side, `compose-intent`, answers the event the intent
  composes for the actor the connection proved, at the server's time,
  with the ticket's heads on the server as parents. It writes nothing:
  the signed event comes back through `submit` and its admission gate.

  The client side, `refusal`, is why the client will not sign: the bytes
  are not canonical, or they name another ticket, actor, event type,
  fact path, value, artifact or definition than the intent, or a time
  more than `max-skew` from the client's clock. The parents are not
  checked: they record what the author knew (ADR 0004), and a server
  that lies about them only misdates that knowledge. `sign` refuses,
  with nothing signed, whenever `refusal` names a reason."
  (:require [clojure.string :as str]
            [tik.agent :as agent]
            [tik.args :refer [parse-value]]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.compose :as compose]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.object-signature :as object-signature]
            [tik.process :as process]
            [tik.store.protocol :as store])
  (:import (java.time Duration Instant)))

(set! *warn-on-reflection* true)

(def max-skew
  "How far a prepared event's :event/at may lie from the client's clock:
  the 60 seconds of skew a connection assertion allows (ADR 0057)."
  (Duration/ofSeconds 60))

(def event-type
  "The event type each verb composes."
  {:set :fact/assert :retract :fact/retract :dispute :fact/dispute
   :attest :attestation/add :attach :artifact/attach :comment :artifact/attach
   :new :ticket/create})

;; ------------------------------------------------------------ the server

(defn- refused [status reason detail]
  {:status status :reason reason :detail detail})

(defn- gate-refusal
  "Why the frontier does not admit `intent` for `actor` when the intent
  asks to be gated (`tik agent set|attest`), or nil."
  [intent actor]
  (when (:gated intent)
    (let [attempted (case (:verb intent)
                      :set [:set (:path intent)]
                      :attest [:attest (:claim intent)]
                      nil)
          admissible (when attempted (agent/agent-admissible (:ticket intent) actor))]
      (cond
        (nil? attempted) (refused 400 :prepare/not-gateable "only set and attest are gated")
        (not-any? #(= attempted (:action %)) admissible)
        (refused 403 :prepare/not-admitted
                 (pr-str {:refused attempted :actor actor :admissible (mapv :action admissible)}))))))

(defn- definition-at
  "The archived definition `hash`, or nil unless its file holds exactly
  the definition that hashes to it."
  [hash]
  (let [f (core/by-hash-file hash)]
    (when (.isFile f)
      (let [p (try (canonical/parse (slurp f)) (catch Exception _ nil))]
        (when (and (map? p) (= hash (process/process-hash p))) p)))))

(defn compose-intent
  "The event `intent` composes for `actor` at `at` against store `s`,
  as {:event e}, or the refusal {:status :reason :detail}. Writes
  nothing."
  [s actor intent ^Instant at]
  (if-let [why (compose/intent-refusal intent)]
    (refused 400 why "the intent is not one a write composes")
    (let [{:keys [verb ticket]} intent
          held? (seq (store/events s ticket))]
      (if (= :new verb)
        (let [hash (:process-hash intent)
              proc (definition-at hash)
              pin (when proc (core/pin-refusal hash actor {}))]
          (cond
            held? (refused 409 :prepare/ticket-exists "the store already holds a ticket with that id")
            (nil? proc) (refused 404 :prepare/no-definition (str "no archived definition " hash))
            pin (refused 403 (:reason pin) (:message pin))
            :else {:event (compose/event-for s proc intent actor at)}))
        (let [blob (case verb
                     :attach (:hash intent)
                     :comment (canonical/address-of-bytes (compose/comment-bytes (:text intent)))
                     nil)]
          (cond
            (not held?) (refused 404 :prepare/no-ticket "the store holds no such ticket")
            (and blob (not-any? #{blob} (store/blob-hashes s ticket)))
            (refused 409 :prepare/no-blob (str "put blob " blob " of the ticket first"))
            :else
            (or (gate-refusal intent actor)
                {:event (compose/event-for s (:process (core/ticket-ctx s ticket)) intent actor at)})))))))

(defn admit-definition!
  "PUT definitions/<hash> (ADR 0054, ADR 0062 section 3): store the
  definition `bs` under `hash` with its publishing signatures `sigs`
  ([{:name :bytes}], composite sidecars <hash>.csig.<fingerprint>) in
  store `s`, once every signature verifies under `tik-process` for a key
  the store's actors register and the bytes are the canonical form of a
  definition hashing to `hash`. Answers {:stored [names]} or a refusal
  {:status :reason :detail}; a refused request writes nothing."
  [s hash bs sigs]
  (let [text (when (bytes? bs) (String. ^bytes bs "UTF-8"))
        proc (try (canonical/parse text) (catch Exception _ nil))
        actors (java.io.File. (str (core/root)) "actors")
        registry (when (.isFile actors) (event-signature/registry (slurp actors)))
        verdicts (for [{:keys [name bytes]} sigs]
                   {:name name
                    :verdict (:verdict (object-signature/judge
                                        (or registry {}) object-signature/process-context
                                        {:fingerprint (object-signature/sidecar-fingerprint
                                                       hash event-signature/kind name)
                                         :message bs :signature bytes}))})
        bad (first (remove #(= :verified (:verdict %)) verdicts))]
    (cond
      (not (store/address? hash)) (refused 400 :definition/malformed "definitions/<sha256-hex>")
      (not (and (map? proc) (= text (canonical/emit proc)) (= hash (process/process-hash proc))))
      (refused 400 :definition/mismatch "the bytes are not the canonical definition hashing to the name")
      (empty? sigs) (refused 403 :definition/unsigned "a definition is published with at least one signature")
      bad (refused 403 :definition/bad-signature (str (:name bad) ": " (name (:verdict bad))))
      :else (do (when-not (store/definition-bytes s hash)
                  (store/put-definition! s hash bs))
                {:stored (vec (for [{:keys [name bytes]} sigs]
                                (.getName (core/put-definition-signature!
                                           hash (object-signature/sidecar-fingerprint
                                                 hash event-signature/kind name)
                                           bytes))))}))))

(defn intent-of
  "The intent the EDN text `text` holds, or nil when it is not readable."
  [text]
  (when (string? text)
    (try (canonical/parse text) (catch Exception _ nil))))

(defn event-bytes
  "The canonical stored bytes of `event`, which its id hashes and its
  signature signs."
  ^bytes [event]
  (.getBytes (canonical/emit (dissoc event :event/id)) "UTF-8"))

;; ------------------------------------------------------------ the client

(def ^:private reason-order
  "The body keys a refusal names, most telling first, with the reason
  each gives."
  [[:fact/path :prepared/wrong-path]
   [:fact/value :prepared/wrong-value]
   [:ticket/process-hash :prepared/wrong-definition]
   [:ticket/process :prepared/wrong-definition]
   [:artifact/path :prepared/wrong-artifact]
   [:artifact/hash :prepared/wrong-artifact]])

(defn- body-refusal
  "The reason the body `body` of a prepared event is not the one
  `intent` composes at `at`, or nil. A set's value is typed by the
  definition the ticket pins, which the client does not hold, and typing
  yields either the EDN reading of the raw text or the trimmed text, so
  either is accepted. A create's version is a label, not the
  definition's identity, and is taken from the event."
  [intent body at]
  (let [verb (:verb intent)
        intent (cond-> intent
                 (= :new verb) (assoc :version (when (map? body) (:ticket/process-version body))))
        value (when (= :set verb)
                (let [raw (:raw intent)
                      v (when (map? body) (:fact/value body))]
                  (if (= v (str/trim raw)) v (parse-value raw))))
        expected (compose/body intent at value)
        differing (if (map? body)
                    (set (for [k (into (set (keys expected)) (keys body))
                               :when (not= (get expected k) (get body k))]
                           k))
                    #{::not-a-map})]
    (when (seq differing)
      (or (some (fn [[k reason]] (when (differing k) reason)) reason-order)
          :prepared/wrong-body))))

(defn refusal
  "Why a client that asked for `intent` as `actor` must not sign the
  prepared bytes `bs` at its time `now`: {:reason kw :detail text}, or
  nil when the bytes are the intent's event."
  [intent actor ^bytes bs ^Instant now]
  (let [text (when (bytes? bs) (String. bs "UTF-8"))
        ev (try (canonical/parse text) (catch Exception _ ::unreadable))
        minted (when (map? ev)
                 (try (event/mint ev) (catch clojure.lang.ExceptionInfo _ nil)))
        at (:event/at ev)
        no (fn [reason detail] {:reason reason :detail detail})]
    (cond
      (compose/intent-refusal intent)
      (no :prepared/no-intent "the intent is not one a write composes")

      (or (= ::unreadable ev) (not (map? ev)) (contains? ev :event/id)
          (not= text (try (canonical/emit ev) (catch Exception _ nil))))
      (no :prepared/not-canonical "the bytes are not the canonical stored form of an event")

      (nil? minted) (no :prepared/not-canonical "the bytes are no valid event")
      (not= (:ticket intent) (:event/ticket ev)) (no :prepared/wrong-ticket (str (:event/ticket ev)))
      (not= actor (:event/actor ev)) (no :prepared/wrong-actor (pr-str (:event/actor ev)))
      (not= (event-type (:verb intent)) (:event/type ev)) (no :prepared/wrong-type (pr-str (:event/type ev)))

      (not (and (instance? Instant at)
                (<= (Math/abs (.toMillis (Duration/between now ^Instant at)))
                    (.toMillis ^Duration max-skew))))
      (no :prepared/wrong-time (str at " is more than " (.getSeconds ^Duration max-skew)
                                    " s from the client's clock " now))

      :else (when-let [r (body-refusal intent (:event/body ev) at)]
              (no r (pr-str (:event/body ev)))))))

(defn sign
  "The submit batch of the prepared bytes `bs` for `intent`, signed as
  `actor` with the composite key file `key` once `refusal` finds nothing
  wrong: {:ticket :id :bytes :sidecar {:name :bytes}}. Throws ex-info
  {:reason :prepared/refused} and signs nothing otherwise."
  [intent actor ^bytes bs key ^Instant now]
  (if-let [{:keys [reason detail]} (refusal intent actor bs now)]
    (throw (ex-info (str "refusing to sign the prepared event (" reason "): " detail)
                    {:reason :prepared/refused :refusal reason}))
    (let [id (canonical/address-of-bytes bs)
          {:keys [name signature]} (event-signature/signed key id bs)]
      {:ticket (:ticket intent) :id id :bytes bs
       :sidecar {:name name :bytes signature}})))
