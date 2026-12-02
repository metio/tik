;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.webauthn
  "The relying-party half of WebAuthn Level 3 that the board's passkey
  login needs: read a registration's credential, and verify an
  assertion against a credential's public key. Pure over bytes, so every
  check is testable with a software authenticator.

  Deliberately narrow. Only ES256 (P-256) and EdDSA (Ed25519) keys are
  accepted, the two a YubiKey 5 offers. Attestation is not judged: a
  credential counts because its actor signed a binding to it (tik.passkey),
  never because of who made the authenticator. Both ceremonies demand
  user presence and user verification, so a login needs the touch and the
  PIN or biometric of the authenticator."
  (:require [briko.json :as json]
            [clojure.string :as str])
  (:import (java.security KeyFactory MessageDigest Signature)
           (java.security.spec X509EncodedKeySpec)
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

(defn- refuse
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

(defn- concat-bytes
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

(defn- signature-verifies?
  "Whether `sig` is the signature of `data` under the COSE key `cose-bytes`."
  [cose-bytes ^bytes data ^bytes sig]
  (let [{:keys [alg spki]} (cose-key cose-bytes)
        [kf algo] (case alg :es256 ["EC" "SHA256withECDSA"] :eddsa ["Ed25519" "Ed25519"])
        pk (.generatePublic (KeyFactory/getInstance ^String kf) (X509EncodedKeySpec. ^bytes spki))
        v (Signature/getInstance ^String algo)]
    (.initVerify v pk)
    (.update v data)
    (try (.verify v sig)
         (catch Exception _ false))))

;; ------------------------------------------------------ authenticator data

(def ^:private flag-up 0x01)
(def ^:private flag-uv 0x04)
(def ^:private flag-at 0x40)

(defn authenticator-data
  "The parts of authenticator data `bs`: {:rp-id-hash :flags :sign-count}
  and, when the attested-credential flag is set, :credential-id and
  :public-key (the COSE key's CBOR bytes)."
  [^bytes bs]
  (when (< (count bs) 37) (refuse :authenticator-data "authenticator data is shorter than 37 bytes"))
  (let [flags (bit-and 0xff (aget bs 32))
        u32 (fn [o] (reduce (fn [acc i] (+ (* acc 256) (bit-and 0xff (aget bs (+ o i))))) 0 (range 4)))
        base {:rp-id-hash (Arrays/copyOfRange bs 0 32)
              :flags flags
              :sign-count (u32 33)}]
    (if (zero? (bit-and flags flag-at))
      base
      (let [_ (when (< (count bs) 55) (refuse :authenticator-data "attested credential data ends early"))
            n (+ (* 256 (bit-and 0xff (aget bs 53))) (bit-and 0xff (aget bs 54)))
            _ (when (or (zero? n) (> n 1023) (> (+ 55 n) (count bs)))
                (refuse :authenticator-data "the credential id length is out of range"))
            cred (Arrays/copyOfRange bs 55 (int (+ 55 n)))
            [_ end] (cbor bs (+ 55 n))]
        (assoc base
               :credential-id cred
               :public-key (Arrays/copyOfRange bs (int (+ 55 n)) (int end)))))))

(defn- client-data
  "The parsed clientDataJSON `bs`, checked for the ceremony `type`, the
  expected `challenge` bytes and `origin`."
  [^bytes bs type ^bytes challenge origin]
  (let [m (try (json/parse-string (String. bs "UTF-8") {:max-bytes 8192})
               (catch Exception _ (refuse :client-data "clientDataJSON does not parse")))]
    (when-not (map? m) (refuse :client-data "clientDataJSON is not an object"))
    (when-not (= type (get m "type")) (refuse :type (str "the ceremony is not " type)))
    (let [got (unb64url (get m "challenge"))]
      (when-not (and got (MessageDigest/isEqual got challenge))
        (refuse :challenge "the challenge is not the one this server issued")))
    (when-not (= origin (get m "origin"))
      (refuse :origin (str "the ceremony ran on " (pr-str (get m "origin")) ", not " origin)))
    (when (true? (get m "crossOrigin")) (refuse :origin "the ceremony ran in a cross-origin frame"))
    m))

(defn- check-flags
  "Refuse authenticator data `ad` for another relying party, or made
  without user presence and verification."
  [ad rp-id]
  (when-not (MessageDigest/isEqual ^bytes (:rp-id-hash ad) (sha256 (.getBytes ^String rp-id "UTF-8")))
    (refuse :rp-id (str "the credential is not scoped to " rp-id)))
  (when (zero? (bit-and (:flags ad) flag-up)) (refuse :user-presence "the authenticator saw no touch"))
  (when (zero? (bit-and (:flags ad) flag-uv)) (refuse :user-verification "the authenticator did not verify its user")))

(defn registration
  "The credential of a registration ceremony's answer, checked:
  {:credential-id <base64url> :public-key <base64url COSE key> :alg}.
  `answer` holds the browser's base64url `clientDataJSON` and
  `attestationObject`; `expect` the :challenge bytes the server issued,
  the :origin and the :rp-id. Refuses with the rule it broke."
  [answer {:keys [challenge origin rp-id]}]
  (let [cd (or (unb64url (get answer "clientDataJSON")) (refuse :client-data "no clientDataJSON"))
        ao (or (unb64url (get answer "attestationObject")) (refuse :attestation "no attestationObject"))
        _ (client-data cd "webauthn.create" challenge origin)
        [att end] (cbor ao)
        _ (when-not (and (map? att) (= end (count ao)) (bytes? (get att "authData")))
            (refuse :attestation "the attestation object holds no authenticator data"))
        ad (authenticator-data (get att "authData"))]
    (check-flags ad rp-id)
    (when-not (:credential-id ad) (refuse :attestation "the registration carries no credential"))
    {:credential-id (b64url (:credential-id ad))
     :public-key (b64url (:public-key ad))
     :alg (:alg (cose-key (:public-key ad)))}))

(defn assertion
  "Verify an authentication ceremony's answer against the credential it
  names. `answer` holds the browser's base64url `id`,
  `authenticatorData`, `clientDataJSON` and `signature`; `public-key` is
  the bound credential's base64url COSE key; `expect` the :challenge
  bytes, :origin and :rp-id. Returns {:credential-id :sign-count} or
  refuses with the rule it broke."
  [answer public-key {:keys [challenge origin rp-id]}]
  (let [ad-bytes (or (unb64url (get answer "authenticatorData")) (refuse :authenticator-data "no authenticatorData"))
        cd (or (unb64url (get answer "clientDataJSON")) (refuse :client-data "no clientDataJSON"))
        sig (or (unb64url (get answer "signature")) (refuse :signature "no signature"))
        cose (or (unb64url public-key) (refuse :cose "the bound public key is not base64url"))
        _ (client-data cd "webauthn.get" challenge origin)
        ad (authenticator-data ad-bytes)]
    (check-flags ad rp-id)
    (when-not (signature-verifies? cose (concat-bytes ad-bytes (sha256 cd)) sig)
      (refuse :signature "the signature does not verify under the bound credential"))
    {:credential-id (get answer "id") :sign-count (:sign-count ad)}))

(defn credential-id?
  "Whether `s` reads as a base64url credential id of 16 to 1023 bytes."
  [s]
  (boolean (when-let [bs (unb64url s)] (<= 16 (count bs) 1023))))

(defn host-origin
  "The origin a browser shows for the board on `port` of localhost."
  [port]
  (str "http://localhost:" port))

(defn localhost-host?
  "Whether the Host header `host` names localhost, the one name WebAuthn
  accepts as a relying party for a board on loopback."
  [host]
  (boolean (some-> host str/lower-case (str/starts-with? "localhost:"))))

(defn claimed-challenge
  "The challenge `answer`'s clientDataJSON claims, as base64url text, or
  nil. Unverified: it only tells the server which of its issued
  challenges to check the answer against."
  [answer]
  (let [cd (unb64url (get answer "clientDataJSON"))
        m (when (and cd (< (count cd) 8192))
            (try (json/parse-string (String. cd "UTF-8") {:max-bytes 8192})
                 (catch Exception _ nil)))
        c (when (map? m) (get m "challenge"))]
    (when (and (string? c) (< (count c) 200)) c)))
