;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.registry-fixture
  "Identity bindings, delegations and aged event directories for tests of
  what a server reads from the identity registry. An RSA key made here
  stands in for the identity provider, and the composite keys are the
  harness's, by name."
  (:require [clojure.java.io :as io]
            [tik.canonical :as canonical]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.harness :as h]
            [tik.identity-trust :as identity-trust]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.security KeyPair KeyPairGenerator Signature)
           (java.security.interfaces RSAPublicKey)
           (java.time Instant)
           (java.time.temporal ChronoUnit)
           (java.util Base64)))

(def ^:private issuer "https://idp.example")

(defn- b64url ^String [^bytes bs]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bs))

(defn- magnitude
  "The big-endian bytes of `n` without a sign byte."
  ^bytes [^java.math.BigInteger n]
  (let [bs (.toByteArray n)]
    (if (and (< 1 (alength bs)) (zero? (aget bs 0))) (byte-array (rest bs)) bs)))

(defn idp-key
  "A fresh RSA key pair for an identity provider."
  ^KeyPair []
  (.generateKeyPair (doto (KeyPairGenerator/getInstance "RSA") (.initialize 2048))))

(def idp "The identity provider whose tokens the bindings carry." (delay (idp-key)))

(defn pin-idp!
  "Pin the public key of `kp` (the default provider's) as the issuer's in
  the jwks/ of the store at `root`."
  ([root] (pin-idp! root @idp))
  ([root ^KeyPair kp]
   (let [^RSAPublicKey pub (.getPublic kp)
         f (identity-trust/jwks-file root issuer)]
     (io/make-parents f)
     (spit f (str "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"kid\":\"k1\",\"n\":\""
                  (b64url (magnitude (.getModulus pub))) "\",\"e\":\""
                  (b64url (magnitude (.getPublicExponent pub))) "\"}]}")))))

(defn- token
  "An id token of the default provider for `subject`, live around `at`,
  that commits to the public key line `line`."
  [subject line ^Instant at]
  (let [secs (.getEpochSecond at)
        signed (str (b64url (.getBytes "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}" "UTF-8")) "."
                    (b64url (.getBytes (str "{\"iss\":\"" issuer "\",\"sub\":\"" subject "\",\"aud\":\"tik#"
                                            (identity-trust/key-commitment line) "\",\"iat\":" (- secs 60)
                                            ",\"exp\":" (+ secs 600) "}")
                                       "UTF-8")))
        sig (doto (Signature/getInstance "SHA256withRSA")
              (.initSign (.getPrivate ^KeyPair @idp))
              (.update (.getBytes signed "US-ASCII")))]
    (str signed "." (b64url (.sign sig)))))

(defn now
  "The current instant at millisecond precision, as events carry it."
  ^Instant [] (.truncatedTo (Instant/now) ChronoUnit/MILLIS))

(defn bytes-of
  "The canonical stored bytes of event `e`."
  ^bytes [e]
  (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8"))

(defn csig
  "The composite signature of `e` with the harness key named `key`, as
  {:name :signature}."
  [e key]
  (event-signature/signed (:file (h/composite-key! key)) (:event/id e) (bytes-of e)))

(defn put!
  "Append `e` to store `s`, signed with the harness key named `key`, or
  unsigned when `key` is nil; returns `e`."
  [s e key]
  (store/append! s e)
  (when key
    (let [{:keys [name signature]} (csig e key)]
      (store/put-sidecar! s (:event/ticket e) name signature)))
  e)

(defn- on-heads
  "The common fields of an event by `actor` after the heads of `ticket`."
  [s ticket actor]
  {:ticket ticket :actor actor :at (now) :parents (dag/heads (store/events s ticket))})

(defn fact
  "`actor`'s unstored assertion of `value` at `path` after the heads of
  `ticket` in store `s`."
  [s ticket actor path value]
  (event/assert-fact (assoc (on-heads s ticket actor) :path path :value value)))

(defn delegation
  "`actor`'s unstored delegation on the registry ticket `registry`: the
  harness key named `key` may assert `path` on `ticket` after any event the
  ticket holds now."
  [s registry actor key ticket path]
  (let [base (on-heads s registry actor)]
    (event/add-attestation
     (assoc base :claim {:claim :delegation
                         :delegation/public-key (:line (h/composite-key! key))
                         :delegation/not-after (.plusSeconds ^Instant (:at base) 280)
                         :delegation/scope (into #{} (map (fn [e] [ticket (:event/id e)])) (store/events s ticket))
                         :delegation/facts #{path}}))))

(defn binding-event
  "The unstored identity binding of the harness key named `key` to `actor`
  on the registry ticket `registry`."
  [s registry actor key]
  (let [{:keys [at] :as base} (on-heads s registry actor)
        line (:line (h/composite-key! key))
        subject (str "job:" actor)]
    (event/add-attestation
     (assoc base :claim {:claim :identity
                         :identity/issuer issuer
                         :identity/subject subject
                         :identity/username actor
                         :identity/actor actor
                         :identity/public-key line
                         :identity/id-token (token subject line at)}))))

(def ^:private aged (atom 0))

(defn age!
  "Set the time of every events directory of the store at `root` that
  changed within the last minute to one of its own about an hour ago, as
  if nothing had touched it since, so that a listing of it may be vouched
  for by its time (tik.derivation-cache/quiet-listing?)."
  [root]
  (let [recent (- (System/currentTimeMillis) 60000)]
    (doseq [^File t (.listFiles (io/file (str root) "tickets"))
            :let [d (io/file t "events")]
            :when (and (.isDirectory d) (< recent (.lastModified d)))]
      (.setLastModified d (- recent 3600000 (* 1000 (long (swap! aged inc))))))))
