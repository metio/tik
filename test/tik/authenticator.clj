;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.authenticator
  "A software WebAuthn authenticator for tests: it makes Ed25519 and
  P-256 credentials and answers registration and sign-in ceremonies the
  way a browser hands them to the board, as base64url JSON fields. Every
  part of an answer can be overridden, so a test can break one rule at a
  time."
  (:require [briko.json :as json]
            [tik.webauthn :as webauthn])
  (:import (java.io ByteArrayOutputStream)
           (java.security KeyPairGenerator Signature)
           (java.security.interfaces ECPublicKey)
           (java.security.spec ECGenParameterSpec)
           (java.util Arrays)))

(defn- head
  "The CBOR head of major type `major` with argument `n`."
  ^bytes [major n]
  (let [m (bit-shift-left major 5)]
    (byte-array
     (map unchecked-byte
          (cond
            (< n 24) [(+ m n)]
            (< n 256) [(+ m 24) n]
            (< n 65536) [(+ m 25) (bit-shift-right n 8) (bit-and n 0xff)]
            :else [(+ m 26) (bit-and (bit-shift-right n 24) 0xff) (bit-and (bit-shift-right n 16) 0xff)
                   (bit-and (bit-shift-right n 8) 0xff) (bit-and n 0xff)])))))

(defn concat-bytes
  "The byte arrays `parts` end to end."
  ^bytes [& parts]
  (let [out (ByteArrayOutputStream.)]
    (doseq [^bytes p parts] (.write out p 0 (count p)))
    (.toByteArray out)))

(defn cbor
  "`x` as CBOR: integers, byte arrays, strings, vectors and maps."
  ^bytes [x]
  (cond
    (integer? x) (if (neg? x) (head 1 (- -1 x)) (head 0 x))
    (bytes? x) (concat-bytes (head 2 (count x)) x)
    (string? x) (let [bs (.getBytes ^String x "UTF-8")] (concat-bytes (head 3 (count bs)) bs))
    (vector? x) (apply concat-bytes (head 4 (count x)) (map cbor x))
    (map? x) (apply concat-bytes (head 5 (count x)) (mapcat (fn [[k v]] [(cbor k) (cbor v)]) x))
    :else (throw (ex-info "cannot encode" {:x x}))))

(defn- unsigned-32
  "The 32-byte big-endian form of a non-negative BigInteger."
  ^bytes [^java.math.BigInteger n]
  (let [bs (.toByteArray n)
        bs (if (> (count bs) 32) (Arrays/copyOfRange bs (- (count bs) 32) (count bs)) bs)]
    (concat-bytes (byte-array (- 32 (count bs))) bs)))

(defn credential
  "A fresh credential of `alg` (:eddsa or :es256): {:alg :id <bytes>
  :key-pair :cose <bytes>}."
  ([] (credential :eddsa))
  ([alg]
   (let [kp (case alg
              :eddsa (.generateKeyPair (KeyPairGenerator/getInstance "Ed25519"))
              :es256 (.generateKeyPair (doto (KeyPairGenerator/getInstance "EC")
                                         (.initialize (ECGenParameterSpec. "secp256r1")))))
         pub (.getPublic kp)
         cose (case alg
                :eddsa (let [enc (.getEncoded pub)]
                         (cbor {1 1, 3 -8, -1 6, -2 (Arrays/copyOfRange enc (- (count enc) 32) (count enc))}))
                :es256 (let [w (.getW ^ECPublicKey pub)]
                         (cbor {1 2, 3 -7, -1 1, -2 (unsigned-32 (.getAffineX w)), -3 (unsigned-32 (.getAffineY w))})))]
     {:alg alg
      :id (byte-array (map unchecked-byte (repeatedly 32 #(rand-int 256))))
      :key-pair kp
      :cose cose})))

(def flags
  "The authenticator data flags: user present, user verified, attested
  credential data."
  {:up 0x01 :uv 0x04 :at 0x40})

(defn authenticator-data
  "Authenticator data for `rp-id` with flag bits `fs`, signature counter
  `n` and, when `cred` is given, its attested credential data."
  ^bytes [rp-id fs n & [cred]]
  (concat-bytes (webauthn/sha256 (.getBytes ^String rp-id "UTF-8"))
                (byte-array [(unchecked-byte (reduce + (map flags fs)))])
                (byte-array (map unchecked-byte [(bit-shift-right n 24) (bit-shift-right n 16) (bit-shift-right n 8) n]))
                (if cred
                  (concat-bytes (byte-array 16)
                                (byte-array [0 (count (:id cred))])
                                (:id cred)
                                (:cose cred))
                  (byte-array 0))))

(defn client-data
  "clientDataJSON bytes for ceremony `type`, `challenge` (base64url) and
  `origin`, merged with `extra`."
  ^bytes [type challenge origin & [extra]]
  (.getBytes ^String (json/write-string (merge {"type" type "challenge" challenge "origin" origin} extra)) "UTF-8"))

(defn registration
  "The browser's answer to a registration: base64url clientDataJSON and
  attestationObject. `opts` may override :rp-id, :origin, :type, :flags,
  :extra (more clientDataJSON fields)."
  [cred challenge {:keys [rp-id origin type flags extra]
                   :or {rp-id "localhost" type "webauthn.create" flags [:up :uv :at]}}]
  {"clientDataJSON" (webauthn/b64url (client-data type challenge origin extra))
   "attestationObject" (webauthn/b64url (cbor {"fmt" "none" "attStmt" {}
                                               "authData" (authenticator-data rp-id flags 0 cred)}))})

(defn sign
  "The signature of `data` by credential `cred`."
  ^bytes [cred ^bytes data]
  (let [s (Signature/getInstance (case (:alg cred) :eddsa "Ed25519" :es256 "SHA256withECDSA"))]
    (.initSign s (.getPrivate ^java.security.KeyPair (:key-pair cred)))
    (.update s data)
    (.sign s)))

(defn assertion
  "The browser's answer to a sign-in: base64url id, authenticatorData,
  clientDataJSON and signature. `opts` may override :rp-id, :origin,
  :type, :flags, :count (the signature counter) and :extra."
  [cred challenge {:keys [rp-id origin type flags count extra]
                   :or {rp-id "localhost" type "webauthn.get" flags [:up :uv] count 1}}]
  (let [ad (authenticator-data rp-id flags count)
        cd (client-data type challenge origin extra)]
    {"id" (webauthn/b64url (:id cred))
     "authenticatorData" (webauthn/b64url ad)
     "clientDataJSON" (webauthn/b64url cd)
     "signature" (webauthn/b64url (sign cred (concat-bytes ad (webauthn/sha256 cd))))}))
