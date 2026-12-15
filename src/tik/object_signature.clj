;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.object-signature
  "Composite signatures over the signed objects that are not events
  (ADR 0055, point 2): process definition publications under
  `tik-process`, witness marks under `tik-witness` and skill manifests
  under `tik-skill-manifest`.

  Every object is signed the way an event is (tik.event-signature): one
  composite key, one context string per kind of object, so a signature
  made for one kind never verifies as another. What differs is who may
  sign. An event names its actor, so its signature must be by a key
  `actors` registers for that actor; a definition or a witness mark
  names nobody, so its signer is whichever actor `actors` registers the
  signing key for, granted the object's context.

  A witness key is dedicated (point 9): it counts only when `actors`
  grants it `tik-witness` and nothing beyond `tik-witness` and
  `tik-anchor`, so no key that signs events can also witness them."
  (:require [briko.composite :as composite]
            [clojure.set :as set]
            [clojure.string :as str]
            [tik.composite-key :as ck])
  (:import (java.util Arrays)))

(set! *warn-on-reflection* true)

(def process-context
  "The context string of a process definition publication."
  "tik-process")

(def witness-context
  "The context string of a witness mark over a head or a store root."
  "tik-witness")

(def skill-manifest-context
  "The context string of a skill manifest signature."
  "tik-skill-manifest")

(def witness-namespaces
  "The only grants a witness key may hold: a key that may also sign
  events or definitions cannot witness."
  #{"tik-witness" "tik-anchor"})

(defn sidecar-name
  "The sidecar name `<target>.<kind>.<fingerprint>`."
  ^String [target kind fingerprint]
  (str target "." kind "." fingerprint))

(defn sidecar-fingerprint
  "The fingerprint the sidecar name `name` names for `target` under
  `kind`, or nil unless `name` is exactly
  `<target>.<kind>.<64 lowercase hex>`."
  [target kind name]
  (let [prefix (str target "." kind ".")
        n (str name)]
    (when (str/starts-with? n prefix)
      (let [fpr (subs n (count prefix))]
        (when (re-matches #"[0-9a-f]{64}" fpr) fpr)))))

(defn sign
  "The composite signature of `message` by the composite key in the key
  file `key-path` under `context`: {:signature :fingerprint :public-key}.
  Refuses, as tik.composite-key does, every file that holds no composite
  key or that others may read, and a signature that does not verify
  under the key's own public key. The private key is wiped before this
  returns."
  [key-path context ^bytes message]
  (let [sk (ck/load-private-key key-path)]
    (try
      (let [pk (ck/backend-refusal #(composite/public-key ck/scheme sk))
            sig (ck/backend-refusal #(composite/sign ck/scheme sk context message))]
        (when-not (composite/verify ck/scheme pk context message sig)
          (throw (ex-info (str "the signature made with " key-path
                               " does not verify under its own public key")
                          {:reason :object-signature/self-check :file (str key-path)})))
        {:signature sig :fingerprint (ck/fingerprint pk) :public-key pk})
      (finally (Arrays/fill ^bytes sk (byte 0))))))

(defn verify-with-key
  "Whether `signature` is a composite signature by `public-key` over
  `message` under `context`. False for every malformed input."
  [public-key context message signature]
  (boolean (composite/verify ck/scheme public-key context message signature)))

(defn- may-sign?
  "Whether the registration `reg` may sign under `context`."
  [reg context]
  (and (contains? (:namespaces reg) context)
       (or (not= witness-context context)
           (set/subset? (:namespaces reg) witness-namespaces))))

(defn judge
  "The verdict on one composite signature over `message` under `context`
  by the key with fingerprint `fingerprint`, against `registry`
  (tik.event-signature/registry of `actors`): {:verdict v :actor a},
  where v is

    :verified       `actors` registers the key, grants it `context` (and,
                    for a witness mark, nothing but witness grants), and
                    the signature checks under it; :actor is its actor
    :bad-name       no fingerprint could be read from the sidecar name
    :unknown-key    no line of `actors` registers the key
    :not-granted    the key is registered without `context`
    :not-a-witness  the key is granted `tik-witness` beside a grant
                    outside `witness-namespaces`
    :bad-signature  the signature does not check under the key"
  [registry context {:keys [fingerprint message signature]}]
  (let [reg (when fingerprint (get registry fingerprint))]
    {:actor (:actor reg)
     :verdict (cond
                (nil? fingerprint) :bad-name
                (nil? reg) :unknown-key
                (not (contains? (:namespaces reg) context)) :not-granted
                (not (may-sign? reg context)) :not-a-witness
                (not (and message signature
                          (verify-with-key (:public-key reg) context message signature)))
                :bad-signature
                :else :verified)}))

(def verdict-text
  "What each verdict of `judge` says, as a phrase after the signature."
  {:verified "verifies"
   :bad-name "is not named <target>.<kind>.<fingerprint>"
   :unknown-key "names a key actors does not register"
   :not-granted "names a key actors does not grant this context"
   :not-a-witness "names a key actors grants more than tik-witness and tik-anchor"
   :bad-signature "does not verify under the key it names"})
