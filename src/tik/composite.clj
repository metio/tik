;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.composite
  "RFC 10073 composite signatures with id-MLDSA87-Ed448-SHAKE256, the one
  scheme ADR 0055 adopts (OID 1.3.6.1.5.5.7.6.51).

  Both halves sign the message representative

    M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHAKE256(M, 64 bytes)

  ML-DSA-87 signs M' hedged, with the label as its FIPS 204 context
  string, and Ed448 signs M' with an empty context. Keys and signatures
  are the raw RFC 10073 encodings, the ML-DSA part first:

    public key   ML-DSA-87 public key (2592) ‖ Ed448 public key (57)
    private key  ML-DSA-87 seed (32) ‖ Ed448 private key (57)
    signature    ML-DSA-87 signature (4627) ‖ Ed448 signature (114)

  A signature counts only when both halves verify. Verification is
  fail-closed: bytes in, a boolean out, false for every input of the wrong
  length.

  The two halves run on separate implementations, so a defect in one
  library cannot forge both. Ed448 and SHAKE256 come from the JDK, which
  babashka carries too. The JDK's ML-DSA has no public way to pass a
  context string, so the ML-DSA half runs on a backend:

    :bouncycastle  BouncyCastle's MLDSASigner, on the JVM and in the native
                   image (tik.composite.bc)
    :openssl       the openssl 3.5 or later program, for babashka, which
                   cannot load BouncyCastle (tik.composite.openssl)

  Each is reached through requiring-resolve, so loading this namespace
  under babashka never touches BouncyCastle. A native image must require
  tik.composite.bc from its entry point, because it cannot load a
  namespace at run time."
  (:import (java.io ByteArrayOutputStream)
           (java.nio.charset StandardCharsets)
           (java.security KeyFactory MessageDigest SecureRandom Signature)
           (java.security.spec PKCS8EncodedKeySpec X509EncodedKeySpec)
           (java.util Arrays)))

(def scheme
  "The RFC 10073 row this namespace implements, with the sizes of RFC
  10073 Table 6 and its components."
  {:name "id-MLDSA87-Ed448-SHAKE256"
   :oid "1.3.6.1.5.5.7.6.51"
   :label "COMPSIG-MLDSA87-Ed448-SHAKE256"
   :public-key-bytes 2649
   :private-key-bytes 89
   :signature-bytes 4741
   :mldsa-public-key-bytes 2592
   :mldsa-seed-bytes 32
   :mldsa-signature-bytes 4627
   :ed448-key-bytes 57
   :ed448-signature-bytes 114
   :prehash-bytes 64})

(def ^:private prefix
  (.getBytes "CompositeAlgorithmSignatures2025" StandardCharsets/US_ASCII))

(def label
  "The scheme's label as bytes: part of M' and the ML-DSA context string."
  (.getBytes ^String (:label scheme) StandardCharsets/US_ASCII))

(def ^:private ed448-spki-header
  "The DER prefix of an Ed448 SubjectPublicKeyInfo (RFC 8410): the
  AlgorithmIdentifier id-Ed448 (1.3.101.113) and a 57-byte BIT STRING."
  (byte-array (map unchecked-byte
                   [0x30 0x43 0x30 0x05 0x06 0x03 0x2b 0x65 0x71 0x03 0x3a 0x00])))

(def ^:private ed448-pkcs8-header
  "The DER prefix of an Ed448 PKCS#8 private key (RFC 8410): version 0,
  id-Ed448, and the 57-byte private key in an OCTET STRING in an OCTET
  STRING."
  (byte-array (map unchecked-byte
                   [0x30 0x47 0x02 0x01 0x00 0x30 0x05 0x06 0x03 0x2b 0x65
                    0x71 0x04 0x3b 0x04 0x39])))

(def ^:private backends
  {:bouncycastle "tik.composite.bc"
   :openssl "tik.composite.openssl"})

(defn default-backend
  "The ML-DSA backend of this runtime: :openssl under babashka, which
  cannot load BouncyCastle, and :bouncycastle everywhere else."
  []
  (if (System/getProperty "babashka.version") :openssl :bouncycastle))

(defn- backend-fn [backend f]
  (let [ns-name (or (backends backend)
                    (throw (ex-info (str "unknown ML-DSA backend: " backend)
                                    {:backend backend})))]
    (requiring-resolve (symbol ns-name f))))

(defn- concat-bytes ^bytes [& parts]
  (let [out (ByteArrayOutputStream.)]
    (doseq [^bytes p parts] (.write out p 0 (alength p)))
    (.toByteArray out)))

(defn- slice ^bytes [^bytes b from to]
  (Arrays/copyOfRange b (int from) (int to)))

(defn- length? [b n]
  (and (bytes? b) (= n (alength ^bytes b))))

(defn- check-context! [^bytes ctx]
  (when-not (bytes? ctx)
    (throw (ex-info "the context string must be bytes" {})))
  (when (< 255 (alength ctx))
    (throw (ex-info "the context string is longer than 255 bytes"
                    {:length (alength ctx)}))))

(defn prehash
  "PH(M) of the scheme: the first 64 bytes of SHAKE256 over `message`."
  ^bytes [^bytes message]
  (.digest (MessageDigest/getInstance "SHAKE256-512") message))

(defn message-representative
  "M' for `message` under the application context string `ctx` (bytes,
  at most 255 of them; empty when the application has none)."
  ^bytes [^bytes ctx ^bytes message]
  (check-context! ctx)
  (concat-bytes prefix label (byte-array [(unchecked-byte (alength ctx))])
                ctx (prehash message)))

(defn- ed448-sign ^bytes [^bytes private-key ^bytes m']
  (let [k (.generatePrivate (KeyFactory/getInstance "Ed448")
                            (PKCS8EncodedKeySpec.
                             (concat-bytes ed448-pkcs8-header private-key)))]
    (.sign (doto (Signature/getInstance "Ed448")
             (.initSign k)
             (.update m')))))

(defn- ed448-verify [^bytes public-key ^bytes m' ^bytes signature]
  (try
    (let [k (.generatePublic (KeyFactory/getInstance "Ed448")
                             (X509EncodedKeySpec.
                              (concat-bytes ed448-spki-header public-key)))]
      (.verify (doto (Signature/getInstance "Ed448")
                 (.initVerify k)
                 (.update m'))
               signature))
    ;; babashka knows none of the java.security exception classes, and
    ;; any failure to read the key or check the signature is a refusal
    (catch Exception _ false)))

(defn sign
  "The composite signature (4741 bytes) of `private-key` (the 89-byte
  RFC 10073 encoding) over `message` under the context string `ctx`.

  `opts` may name the ML-DSA :backend (default `default-backend`) and the
  :random source of the hedged ML-DSA signature (a fresh SecureRandom)."
  (^bytes [private-key ctx message] (sign private-key ctx message {}))
  (^bytes [^bytes private-key ^bytes ctx ^bytes message
           {:keys [backend random]
            :or {backend (default-backend)}}]
   (when-not (length? private-key (:private-key-bytes scheme))
     (throw (ex-info "not an id-MLDSA87-Ed448-SHAKE256 private key"
                     {:length (when (bytes? private-key)
                                (alength ^bytes private-key))})))
   (let [random (or random (SecureRandom.))
         m' (message-representative ctx message)
         seed-end (:mldsa-seed-bytes scheme)
         seed (slice private-key 0 seed-end)
         ed-key (slice private-key seed-end (alength private-key))]
     (try
       (concat-bytes ((backend-fn backend "sign") seed label m' random)
                     (ed448-sign ed-key m'))
       (finally
         (Arrays/fill seed (byte 0))
         (Arrays/fill ed-key (byte 0)))))))

(defn verify
  "Whether `signature` is a composite signature by `public-key` (the
  2649-byte RFC 10073 encoding) over `message` under the context string
  `ctx`: true only when both the ML-DSA-87 and the Ed448 half verify.
  `opts` may name the ML-DSA :backend."
  ([public-key ctx message signature]
   (verify public-key ctx message signature {}))
  ([public-key ctx message signature
    {:keys [backend] :or {backend (default-backend)}}]
   (boolean
    (when (and (length? public-key (:public-key-bytes scheme))
               (length? signature (:signature-bytes scheme))
               (bytes? message)
               (bytes? ctx)
               (<= (alength ^bytes ctx) 255))
      ;; Both halves are checked whatever the first answers, so the time
      ;; taken does not say which half failed.
      (let [m' (message-representative ctx message)
            pk-end (:mldsa-public-key-bytes scheme)
            sig-end (:mldsa-signature-bytes scheme)
            mldsa? ((backend-fn backend "verify")
                    (slice public-key 0 pk-end) label m'
                    (slice signature 0 sig-end))
            ed448? (ed448-verify (slice public-key pk-end (alength ^bytes public-key))
                                 m'
                                 (slice signature sig-end (alength ^bytes signature)))]
        (and (true? mldsa?) (true? ed448?)))))))
