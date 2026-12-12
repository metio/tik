;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.cose
  "The bytes of a passkey credential: base64url, the narrow CBOR subset a
  COSE key is written in, and the COSE_Key itself. Pure over bytes and
  shared by the tik CLI, whose `tik passkey bind` checks a credential
  before an actor signs a binding to it, and by tik-server, whose
  WebAuthn ceremony (tik.webauthn) verifies a login against it.

  Only ES256 (P-256) and EdDSA (Ed25519) keys are accepted, the two a
  YubiKey 5 offers."
  (:import (java.security MessageDigest)
           (java.util Arrays Base64)))

(set! *warn-on-reflection* true)

(defn b64url
  "`bs` as unpadded base64url, the encoding WebAuthn's JSON uses."
  ^String [^bytes bs]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bs))

(defn unb64url
  "The bytes of the base64url text `s`, padded or not, or nil when `s` is
  not such text."
  ^bytes [s]
  (when (and (string? s) (re-matches #"[A-Za-z0-9_-]*={0,2}" s))
    (try (.decode (Base64/getUrlDecoder) ^String s)
         (catch IllegalArgumentException _ nil))))

(defn sha256
  "The SHA-256 digest of `bs`."
  ^bytes [^bytes bs]
  (.digest (MessageDigest/getInstance "SHA-256") bs))

(defn refuse
  "A refusal: an ex-info whose data names the rule a ceremony broke."
  [rule message]
  (throw (ex-info message {:type ::refused :rule rule})))

(defn refusal
  "The rule keyword of a WebAuthn refusal, or nil for any other throwable."
  [e]
  (when (= ::refused (:type (ex-data e))) (:rule (ex-data e))))

;; ------------------------------------------------------------------ CBOR

(def ^:private max-depth
  "How deep CBOR may nest: a COSE key is two levels below the attestation
  object, so anything deeper is not an answer to our ceremony."
  8)

(defn- cbor-head
  "[major-type argument next-offset] of the CBOR item at `off`."
  [^bytes bs off]
  (when (>= off (count bs)) (refuse :cbor "CBOR ends early"))
  (let [b (bit-and 0xff (aget bs off))
        major (bit-shift-right b 5)
        info (bit-and b 0x1f)
        need (case info 24 1 25 2 26 4 27 8 0)]
    (when (> info 27) (refuse :cbor "indefinite or reserved CBOR lengths are not accepted"))
    (when (> (+ off 1 need) (count bs)) (refuse :cbor "CBOR ends early"))
    (if (< info 24)
      [major info (inc off)]
      (let [n (reduce (fn [acc i] (+ (* acc 256) (bit-and 0xff (aget bs (+ off 1 i)))))
                      0 (range need))]
        (when (and (= need 8) (neg? (aget bs (inc off))))
          (refuse :cbor "a CBOR argument beyond 2^63 is not accepted"))
        [major n (+ off 1 need)]))))

(defn- cbor-item
  "[value next-offset] of the CBOR item at `off`: integers, byte strings
  (as byte arrays), text, arrays, maps, booleans and null. Floats, tags
  and indefinite lengths are refused."
  [^bytes bs off depth]
  (when (> depth max-depth) (refuse :cbor "CBOR nests too deep"))
  (let [[major arg next] (cbor-head bs off)
        span (fn [n] (when (> (+ next n) (count bs)) (refuse :cbor "CBOR ends early"))
               (Arrays/copyOfRange bs (int next) (int (+ next n))))]
    (case (int major)
      0 [arg next]
      1 [(- -1 arg) next]
      2 [(span arg) (+ next arg)]
      3 [(String. ^bytes (span arg) "UTF-8") (+ next arg)]
      4 (loop [i 0 at next out []]
          (if (= i arg) [out at]
              (let [[v at'] (cbor-item bs at (inc depth))] (recur (inc i) at' (conj out v)))))
      5 (loop [i 0 at next out {}]
          (if (= i arg) [out at]
              (let [[k at'] (cbor-item bs at (inc depth))
                    [v at''] (cbor-item bs at' (inc depth))]
                (when (contains? out k) (refuse :cbor "a CBOR map names a key twice"))
                (recur (inc i) at'' (assoc out k v)))))
      6 (refuse :cbor "CBOR tags are not accepted")
      7 (case (int arg) 20 [false next] 21 [true next] 22 [nil next]
              (refuse :cbor "CBOR floats and simple values are not accepted")))))

(defn cbor
  "The value of the one CBOR item at `off` of `bs` and the offset after
  it, as [value next-offset]."
  ([bs] (cbor bs 0))
  ([^bytes bs off] (cbor-item bs off 0)))

;; ------------------------------------------------------------ COSE keys

(def ^:private spki-prefix
  "The DER SubjectPublicKeyInfo prefix of each accepted key type, before
  the raw key bytes."
  {:ed25519 (byte-array (map unchecked-byte [0x30 0x2a 0x30 0x05 0x06 0x03 0x2b 0x65 0x70 0x03 0x21 0x00]))
   :p256 (byte-array (map unchecked-byte [0x30 0x59 0x30 0x13 0x06 0x07 0x2a 0x86 0x48 0xce 0x3d 0x02 0x01
                                         0x06 0x08 0x2a 0x86 0x48 0xce 0x3d 0x03 0x01 0x07 0x03 0x42 0x00]))})

(defn concat-bytes
  "The byte arrays of `parts` end to end."
  ^bytes [& parts]
  (let [out (java.io.ByteArrayOutputStream.)]
    (doseq [^bytes p parts] (.write out p 0 (count p)))
    (.toByteArray out)))

(defn cose-key
  "The verifier of the COSE_Key whose CBOR bytes are `bs`:
  {:alg :es256|:eddsa :spki <DER bytes>}. Anything but an EC2 P-256 key
  for ES256 (-7) or an OKP Ed25519 key for EdDSA (-8) is refused."
  [^bytes bs]
  (let [[k end] (cbor bs)
        b32? #(and (bytes? %) (= 32 (count ^bytes %)))]
    (when-not (map? k) (refuse :cose "the credential public key is not a COSE key"))
    (when-not (= end (count bs)) (refuse :cose "bytes follow the COSE key"))
    (cond
      (and (= 2 (k 1)) (= -7 (k 3)) (= 1 (k -1)) (b32? (k -2)) (b32? (k -3)))
      {:alg :es256 :spki (concat-bytes (:p256 spki-prefix) (byte-array [4]) (k -2) (k -3))}

      (and (= 1 (k 1)) (= -8 (k 3)) (= 6 (k -1)) (b32? (k -2)))
      {:alg :eddsa :spki (concat-bytes (:ed25519 spki-prefix) (k -2))}

      :else (refuse :cose "only ES256 on P-256 and EdDSA on Ed25519 keys are accepted"))))


(defn credential-id?
  "Whether `s` reads as a base64url credential id of 16 to 1023 bytes."
  [s]
  (boolean (when-let [bs (unb64url s)] (<= 16 (count bs) 1023))))
