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
            [clojure.string :as str]
            [tik.cose :as cose])
  (:import (java.security KeyFactory MessageDigest Signature)
           (java.security.spec X509EncodedKeySpec)
           (java.util Arrays)))

(set! *warn-on-reflection* true)

(defn- signature-verifies?
  "Whether `sig` is the signature of `data` under the COSE key `cose-bytes`."
  [cose-bytes ^bytes data ^bytes sig]
  (let [{:keys [alg spki]} (cose/cose-key cose-bytes)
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
  (when (< (count bs) 37) (cose/refuse :authenticator-data "authenticator data is shorter than 37 bytes"))
  (let [flags (bit-and 0xff (aget bs 32))
        u32 (fn [o] (reduce (fn [acc i] (+ (* acc 256) (bit-and 0xff (aget bs (+ o i))))) 0 (range 4)))
        base {:rp-id-hash (Arrays/copyOfRange bs 0 32)
              :flags flags
              :sign-count (u32 33)}]
    (if (zero? (bit-and flags flag-at))
      base
      (let [_ (when (< (count bs) 55) (cose/refuse :authenticator-data "attested credential data ends early"))
            n (+ (* 256 (bit-and 0xff (aget bs 53))) (bit-and 0xff (aget bs 54)))
            _ (when (or (zero? n) (> n 1023) (> (+ 55 n) (count bs)))
                (cose/refuse :authenticator-data "the credential id length is out of range"))
            cred (Arrays/copyOfRange bs 55 (int (+ 55 n)))
            [_ end] (cose/cbor bs (+ 55 n))]
        (assoc base
               :credential-id cred
               :public-key (Arrays/copyOfRange bs (int (+ 55 n)) (int end)))))))

(defn- client-data
  "The parsed clientDataJSON `bs`, checked for the ceremony `type`, the
  expected `challenge` bytes and `origin`."
  [^bytes bs type ^bytes challenge origin]
  (let [m (try (json/parse-string (String. bs "UTF-8") {:max-bytes 8192})
               (catch Exception _ (cose/refuse :client-data "clientDataJSON does not parse")))]
    (when-not (map? m) (cose/refuse :client-data "clientDataJSON is not an object"))
    (when-not (= type (get m "type")) (cose/refuse :type (str "the ceremony is not " type)))
    (let [got (cose/unb64url (get m "challenge"))]
      (when-not (and got (MessageDigest/isEqual got challenge))
        (cose/refuse :challenge "the challenge is not the one this server issued")))
    (when-not (= origin (get m "origin"))
      (cose/refuse :origin (str "the ceremony ran on " (pr-str (get m "origin")) ", not " origin)))
    (when (true? (get m "crossOrigin")) (cose/refuse :origin "the ceremony ran in a cross-origin frame"))
    m))

(defn- check-flags
  "Refuse authenticator data `ad` for another relying party, or made
  without user presence and verification."
  [ad rp-id]
  (when-not (MessageDigest/isEqual ^bytes (:rp-id-hash ad) (cose/sha256 (.getBytes ^String rp-id "UTF-8")))
    (cose/refuse :rp-id (str "the credential is not scoped to " rp-id)))
  (when (zero? (bit-and (:flags ad) flag-up)) (cose/refuse :user-presence "the authenticator saw no touch"))
  (when (zero? (bit-and (:flags ad) flag-uv)) (cose/refuse :user-verification "the authenticator did not verify its user")))

(defn registration
  "The credential of a registration ceremony's answer, checked:
  {:credential-id <base64url> :public-key <base64url COSE key> :alg}.
  `answer` holds the browser's base64url `clientDataJSON` and
  `attestationObject`; `expect` the :challenge bytes the server issued,
  the :origin and the :rp-id. Refuses with the rule it broke."
  [answer {:keys [challenge origin rp-id]}]
  (let [cd (or (cose/unb64url (get answer "clientDataJSON")) (cose/refuse :client-data "no clientDataJSON"))
        ao (or (cose/unb64url (get answer "attestationObject")) (cose/refuse :attestation "no attestationObject"))
        _ (client-data cd "webauthn.create" challenge origin)
        [att end] (cose/cbor ao)
        _ (when-not (and (map? att) (= end (count ao)) (bytes? (get att "authData")))
            (cose/refuse :attestation "the attestation object holds no authenticator data"))
        ad (authenticator-data (get att "authData"))]
    (check-flags ad rp-id)
    (when-not (:credential-id ad) (cose/refuse :attestation "the registration carries no credential"))
    {:credential-id (cose/b64url (:credential-id ad))
     :public-key (cose/b64url (:public-key ad))
     :alg (:alg (cose/cose-key (:public-key ad)))}))

(defn assertion
  "Verify an authentication ceremony's answer against the credential it
  names. `answer` holds the browser's base64url `id`,
  `authenticatorData`, `clientDataJSON` and `signature`; `public-key` is
  the bound credential's base64url COSE key; `expect` the :challenge
  bytes, :origin and :rp-id. Returns {:credential-id :sign-count} or
  refuses with the rule it broke."
  [answer public-key {:keys [challenge origin rp-id]}]
  (let [ad-bytes (or (cose/unb64url (get answer "authenticatorData")) (cose/refuse :authenticator-data "no authenticatorData"))
        cd (or (cose/unb64url (get answer "clientDataJSON")) (cose/refuse :client-data "no clientDataJSON"))
        sig (or (cose/unb64url (get answer "signature")) (cose/refuse :signature "no signature"))
        cose (or (cose/unb64url public-key) (cose/refuse :cose "the bound public key is not base64url"))
        _ (client-data cd "webauthn.get" challenge origin)
        ad (authenticator-data ad-bytes)]
    (check-flags ad rp-id)
    (when-not (signature-verifies? cose (cose/concat-bytes ad-bytes (cose/sha256 cd)) sig)
      (cose/refuse :signature "the signature does not verify under the bound credential"))
    {:credential-id (get answer "id") :sign-count (:sign-count ad)}))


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
  (let [cd (cose/unb64url (get answer "clientDataJSON"))
        m (when (and cd (< (count cd) 8192))
            (try (json/parse-string (String. cd "UTF-8") {:max-bytes 8192})
                 (catch Exception _ nil)))
        c (when (map? m) (get m "challenge"))]
    (when (and (string? c) (< (count c) 200)) c)))
