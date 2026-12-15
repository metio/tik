;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.migration-anchor
  "The migration anchor of ADR 0055, points 8 and 9: one signed file that
  carries, for every event a store held before its composite migration,
  the verdict its classical signature earned when the migration ran.

  The anchor is the canonical EDN of

    {:anchor/actors \"<hex SHA-256 of the actors file it used>\"
     :anchor/at     #inst \"…\"
     :anchor/events {\"sha256-…\" {:verdict :verified :actor \"seb\" :key \"SHA256:…\"}
                     \"sha256-…\" {:verdict :unsigned}
                     \"sha256-…\" {:verdict :failed}}
     :anchor/format 1}

  stored as `anchors/<instant>.edn`, where the instant is `:anchor/at` as
  java.time.Instant prints it. Every event id names its own ticket, so one
  map keyed by event id lists the events of every ticket. The canonical
  bytes put the whole anchor on one line and sort each verdict's keys, so
  `verify.sh` finds an event's verdict with one `grep`.

  A witness key signs the anchor's stored bytes with the composite under
  the context string `tik-anchor`, as the detached sidecar
  `anchors/<instant>.csig.<fingerprint>`. Only a witness key may: one
  that `actors` grants `tik-anchor` and nothing outside `tik-anchor` and
  `tik-witness`, so no actor key can anchor. An event counts as covered by
  the anchor when the anchor lists it `:verified` for the actor the event
  itself names. Readers pin the anchor by the hex SHA-256 of its bytes."
  (:require [briko.composite :as composite]
            [tik.canonical :as canonical]
            [tik.composite-key :as ck]
            [tik.event-signature :as event-signature]
            [tik.identity :as identity])
  (:import (java.time Instant)
           (java.util Arrays)))

(set! *warn-on-reflection* true)

(def context
  "The context string an anchor signature is made under."
  "tik-anchor")

(def witness-contexts
  "The context strings a witness key may hold. A key granted anything
  else is an actor key, and an actor key cannot anchor."
  #{"tik-anchor" "tik-witness"})

(def format-version
  "The anchor body's own version, inside the signed bytes."
  1)

(def directory
  "The store directory, and the bundle directory, that holds anchors."
  "anchors")

(def verdicts
  "Every verdict an anchor may record for an event."
  #{:verified :unsigned :failed})

(defn file-stem
  "The file stem of the anchor made at `at`, a java.time.Instant."
  ^String [^Instant at]
  (str (canonical/normalize-inst at)))

(defn file-name
  "The file name of the anchor made at `at`."
  ^String [at]
  (str (file-stem at) ".edn"))

(defn sidecar-name
  "The sidecar name of the anchor signature by the composite key with
  fingerprint `fingerprint`, for the anchor whose file stem is `stem`."
  ^String [stem fingerprint]
  (str stem "." event-signature/kind "." fingerprint))

(defn sidecar-fingerprint
  "The fingerprint the sidecar name `name` names for the anchor whose file
  stem is `stem`, or nil unless `name` is exactly
  `<stem>.csig.<64 lowercase hex>`."
  [stem name]
  (event-signature/sidecar-fingerprint stem name))

(defn- verdict?
  "Whether `v` is one event's verdict in the shape `format-version`
  defines. The actor is one principal and the key an OpenSSH fingerprint
  (`SHA256:<base64>`) or another token of the same alphabet, so neither
  needs escaping and `verify.sh` reads both with one pattern."
  [v]
  (and (map? v)
       (case (:verdict v)
         :verified (and (= #{:verdict :actor :key} (set (keys v)))
                        (identity/principal? (:actor v))
                        (string? (:key v))
                        (boolean (re-matches #"[A-Za-z0-9+/=:._-]+" (:key v))))
         (:unsigned :failed) (= #{:verdict} (set (keys v)))
         false)))

(defn valid?
  "Whether `body` is an anchor body of `format-version`."
  [body]
  (and (map? body)
       (= #{:anchor/actors :anchor/at :anchor/events :anchor/format} (set (keys body)))
       (= format-version (:anchor/format body))
       (instance? Instant (:anchor/at body))
       (string? (:anchor/actors body))
       (boolean (re-matches #"[0-9a-f]{64}" (:anchor/actors body)))
       (map? (:anchor/events body))
       (every? (fn [[id v]]
                 (and (string? id)
                      (re-matches #"sha256-[0-9a-f]{64}" id)
                      (verdict? v)))
               (:anchor/events body))))

(defn body
  "The anchor body made at `at` from `events`, a map of event id to
  verdict, over the actors file whose hex SHA-256 is `actors-digest`.
  Refuses anything that would not be a valid body."
  [at actors-digest events]
  (let [b {:anchor/actors actors-digest
           :anchor/at (canonical/normalize-inst at)
           :anchor/events events
           :anchor/format format-version}]
    (when-not (valid? b)
      (throw (ex-info "not a migration anchor body" {:reason :anchor/malformed})))
    b))

(defn emit
  "The stored bytes of the anchor body `b`."
  ^bytes [b]
  (.getBytes (canonical/emit b) "UTF-8"))

(defn digest
  "The hex SHA-256 of the anchor bytes `anchor-bytes`, by which a reader
  pins an anchor."
  ^String [^bytes anchor-bytes]
  (canonical/sha256-hex-bytes anchor-bytes))

(defn read-anchor
  "The anchor body stored as `anchor-bytes` under the file stem `stem`, or
  {:error why}. The bytes must be exactly the canonical form of a valid
  body, and the stem the body's own instant, so one anchor has one name
  and one byte string."
  [stem ^bytes anchor-bytes]
  (let [text (String. anchor-bytes "UTF-8")
        b (try (canonical/parse text) (catch Exception _ ::unreadable))]
    (cond
      (= ::unreadable b) {:error "does not parse as EDN"}
      (not (valid? b)) {:error "is not a migration anchor of format 1"}
      (not= text (canonical/emit b)) {:error "is not exactly its canonical form"}
      (not= stem (file-stem (:anchor/at b)))
      {:error (str "is named " stem " but made at " (file-stem (:anchor/at b)))}
      :else {:body b})))

(defn witness-key?
  "Whether the registration `reg` (tik.event-signature/registry) is a
  witness key that may sign an anchor."
  [reg]
  (let [nss (:namespaces reg)]
    (and (contains? nss context)
         (every? witness-contexts nss))))

(defn judge
  "The verdict on one anchor signature sidecar: {:verdict v :fingerprint
  fpr :actor who}, where v is

    :verified       a witness key of `registry` signs it, and it checks
    :bad-name       `name` is not <stem>.csig.<fingerprint>
    :unknown-key    no line of `registry` registers the named key
    :not-granted    the key is not a witness key granted tik-anchor
    :bad-signature  the signature does not check under the named key

  `registry` is tik.event-signature/registry of `actors`."
  [registry {:keys [stem anchor-bytes name signature]}]
  (let [fpr (sidecar-fingerprint stem name)
        reg (when fpr (get registry fpr))]
    {:fingerprint fpr
     :actor (:actor reg)
     :verdict (cond
                (nil? fpr) :bad-name
                (nil? reg) :unknown-key
                (not (witness-key? reg)) :not-granted
                (not (composite/verify ck/scheme (:public-key reg) context
                                       anchor-bytes signature))
                :bad-signature
                :else :verified)}))

(def verdict-text
  "What each verdict of `judge` says, as a phrase after the sidecar."
  {:verified "verifies"
   :bad-name "is not named <instant>.csig.<fingerprint>"
   :unknown-key "names a key actors does not register"
   :not-granted "names a key actors does not grant tik-anchor as a witness key"
   :bad-signature "does not verify under the key it names"})

(defn sign-bytes
  "The composite signature of `anchor-bytes` by the composite private key
  `private-key` under the anchor context."
  ^bytes [private-key ^bytes anchor-bytes]
  (composite/sign ck/scheme private-key context anchor-bytes))

(defn signed
  "The signature of the anchor stored as `anchor-bytes` under the file
  stem `stem`, made with the composite key in the key file `key-path`:
  {:name :signature :fingerprint}. Refuses as tik.composite-key does, and
  refuses a signature that does not verify under the key's own public
  key. Nothing is written."
  [key-path stem ^bytes anchor-bytes]
  (let [sk (ck/load-private-key key-path)]
    (try
      (let [pk (ck/backend-refusal #(composite/public-key ck/scheme sk))
            sig (ck/backend-refusal #(sign-bytes sk anchor-bytes))
            fpr (ck/fingerprint pk)]
        (when-not (composite/verify ck/scheme pk context anchor-bytes sig)
          (throw (ex-info (str "the anchor signature made with " key-path
                               " does not verify under its own public key")
                          {:reason :anchor/self-check :file (str key-path)})))
        {:name (sidecar-name stem fpr) :signature sig :fingerprint fpr})
      (finally (Arrays/fill ^bytes sk (byte 0))))))

(defn credits?
  "Whether the anchor body `b` lists the event `event-id` as verified for
  `actor`, the actor the event itself names."
  [b event-id actor]
  (let [v (get-in b [:anchor/events event-id])]
    (and (= :verified (:verdict v))
         (string? actor)
         (= actor (:actor v)))))
