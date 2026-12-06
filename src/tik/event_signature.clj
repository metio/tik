;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.event-signature
  "Composite signatures over events (ADR 0055, points 2 and 6).

  An event is signed with one composite key (tik.composite-key) under the
  context string `tik-event`, over the event's stored bytes (ADR 0007).
  The signature is a detached sidecar named

    <event-id>.csig.<fingerprint>

  where the fingerprint is the hex SHA-256 of the raw composite public
  key. The name differs from an SSHSIG `.sig.` sidecar, so no reader ever
  parses one as the other.

  A sidecar verifies when `actors` registers the key its name names, for
  the event's own actor, granted `tik-event`, and the signature checks
  under that key and context. Each way it can fail has its own verdict,
  so a reader can say which rule a sidecar broke."
  (:require [briko.composite :as composite]
            [clojure.string :as str]
            [tik.composite-key :as ck])
  (:import (java.util Arrays)))

(set! *warn-on-reflection* true)

(def context
  "The context string every event signature is made under."
  "tik-event")

(def kind
  "The kind segment of an event signature's sidecar name."
  "csig")

(defn sidecar-name
  "The sidecar name of the signature of event `event-id` by the composite
  key with fingerprint `fingerprint`."
  ^String [event-id fingerprint]
  (str event-id "." kind "." fingerprint))

(defn sidecar?
  "Whether the sidecar name `name` names a composite event signature."
  [name]
  (str/includes? (str name) (str "." kind ".")))

(defn sidecar-fingerprint
  "The fingerprint the sidecar name `name` names for event `event-id`, or
  nil unless `name` is exactly `<event-id>.csig.<64 lowercase hex>`."
  [event-id name]
  (let [prefix (str event-id "." kind ".")
        n (str name)]
    (when (str/starts-with? n prefix)
      (let [fpr (subs n (count prefix))]
        (when (re-matches #"[0-9a-f]{64}" fpr) fpr)))))

(defn sidecar-names
  "The composite signature sidecar names for event `event-id` among the
  sidecar names `names`."
  [names event-id]
  (filterv #(sidecar-fingerprint event-id %) names))

(defn event-ids
  "The ids of the events that some sidecar name in `names` names as
  composite-signed."
  [names]
  (into #{} (keep (fn [n]
                    (let [n (str n)]
                      (when-let [i (str/index-of n (str "." kind "."))]
                        (subs n 0 i)))))
        names))

;; Signing

(defn sign-bytes
  "The composite signature of `event-bytes` by the composite private key
  `private-key` under the event context."
  ^bytes [private-key ^bytes event-bytes]
  (composite/sign ck/scheme private-key context event-bytes))

(defn verify-with-key
  "Whether `signature` is a composite signature by `public-key` over
  `event-bytes` under the event context. False for every malformed input."
  [public-key event-bytes signature]
  (composite/verify ck/scheme public-key context event-bytes signature))

(defn signed
  "The signature of the event `event-id` whose stored bytes are
  `event-bytes`, made with the composite key in the key file `key-path`:
  {:name :signature :fingerprint :public-key}. Refuses, as
  tik.composite-key does, every file that holds no composite key or that
  others may read, and refuses a signature that does not verify under the
  key's own public key, so a failing backend cannot leave a sidecar no
  reader would credit. Nothing is written."
  [key-path event-id ^bytes event-bytes]
  (let [sk (ck/load-private-key key-path)]
    (try
      (let [pk (ck/backend-refusal #(composite/public-key ck/scheme sk))
            sig (ck/backend-refusal #(sign-bytes sk event-bytes))
            fpr (ck/fingerprint pk)]
        (when-not (verify-with-key pk event-bytes sig)
          (throw (ex-info (str "the signature made with " key-path
                               " does not verify under its own public key")
                          {:reason :event-signature/self-check :file (str key-path)})))
        {:name (sidecar-name event-id fpr) :signature sig :fingerprint fpr :public-key pk})
      (finally (Arrays/fill ^bytes sk (byte 0))))))

;; Verifying

(defn registry
  "The composite keys the `actors` text `text` registers, by fingerprint.
  A line that breaks a rule, and a key named on more than one line, are
  absent (tik.composite-key/read-actors)."
  [text]
  (into {} (map (juxt :fingerprint identity)) (:keys (ck/read-actors text))))

(defn judge
  "The verdict on one composite signature sidecar:
  {:verdict v :fingerprint fpr}, where v is

    :verified       the key is registered for `actor` with `tik-event`,
                    and the signature checks under it
    :bad-name       `name` is not <event-id>.csig.<fingerprint>
    :unknown-key    no line of `registry` registers the named key
    :other-actor    the key is registered for another actor
    :not-granted    the key is registered for `actor` without `tik-event`
    :bad-signature  the signature does not check under the named key and
                    the event context

  `registry` is the result of `registry`. `event-bytes` are the event's
  stored bytes and `signature` the sidecar's bytes."
  [registry {:keys [actor event-id event-bytes name signature]}]
  (let [fpr (sidecar-fingerprint event-id name)
        reg (when fpr (get registry fpr))]
    {:fingerprint fpr
     :verdict (cond
                (nil? fpr) :bad-name
                (nil? reg) :unknown-key
                (not= actor (:actor reg)) :other-actor
                (not (contains? (:namespaces reg) context)) :not-granted
                (not (verify-with-key (:public-key reg) event-bytes signature)) :bad-signature
                :else :verified)}))

(def verdict-text
  "What each verdict of `judge` says, as a phrase after the sidecar."
  {:verified "verifies"
   :bad-name "is not named <event-id>.csig.<fingerprint>"
   :unknown-key "names a key actors does not register"
   :other-actor "names a key actors registers for another actor"
   :not-granted "names a key actors does not grant tik-event"
   :bad-signature "does not verify under the key it names"})
