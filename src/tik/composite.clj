;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.composite
  "RFC 10073 composite ML-DSA-87 signatures. Two rows are implemented,
  each a value the caller names, never a tag read from input:

    `mldsa87-ed448-shake256`      id-MLDSA87-Ed448-SHAKE256    OID .51
    `mldsa87-ecdsa-p384-sha512`   id-MLDSA87-ECDSA-P384-SHA512 OID .49

  Both halves sign the message representative

    M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)

  with PH the row's pre-hash (SHAKE256 to 64 bytes, or SHA-512). ML-DSA-87
  signs M' hedged, with the label as its FIPS 204 context string; the
  classical half signs M' as the row says (Ed448 with an empty context, or
  ECDSA P-384 with SHA-384). Keys and signatures are the RFC 10073
  encodings, the ML-DSA part first:

    public key   ML-DSA-87 public key (2592) ‖ classical public key
    private key  ML-DSA-87 seed (32) ‖ classical private key
    signature    ML-DSA-87 signature (4627) ‖ classical signature

  The classical parts are the raw Ed448 values (57, 57, 114 bytes), or for
  P-384 the uncompressed point (97 bytes), the DER ECPrivateKey of RFC 5915
  with the curve and without the public key (64 bytes), and the DER
  Ecdsa-Sig-Value (at most 104 bytes, so the composite signature varies in
  length).

  A signature counts only when both halves verify. Verification is
  fail-closed: bytes in, a boolean out, false for every input of the wrong
  length.

  The two halves run on separate implementations, so a defect in one
  library cannot forge both. The classical half and the pre-hash come from
  the JDK, which babashka carries too. The JDK's ML-DSA has no public way
  to pass a context string, so the ML-DSA half runs on a backend:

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

(defn- der-prefix ^bytes [xs] (byte-array (map unchecked-byte xs)))

(defn- concat-bytes ^bytes [& parts]
  (let [out (ByteArrayOutputStream.)]
    (doseq [^bytes p parts] (.write out p 0 (alength p)))
    (.toByteArray out)))

(defn- slice ^bytes [^bytes b from to]
  (Arrays/copyOfRange b (int from) (int to)))

(defn- jdk-sign ^bytes [algorithm key-algorithm ^bytes pkcs8 ^bytes message]
  (let [k (.generatePrivate (KeyFactory/getInstance ^String key-algorithm)
                            (PKCS8EncodedKeySpec. pkcs8))]
    (.sign (doto (Signature/getInstance ^String algorithm)
             (.initSign k)
             (.update message)))))

(defn- jdk-verify [algorithm key-algorithm ^bytes spki ^bytes message ^bytes signature]
  (try
    (let [k (.generatePublic (KeyFactory/getInstance ^String key-algorithm)
                             (X509EncodedKeySpec. spki))]
      (.verify (doto (Signature/getInstance ^String algorithm)
                 (.initVerify k)
                 (.update message))
               signature))
    ;; babashka knows none of the java.security exception classes, and
    ;; any failure to read the key or check the signature is a refusal
    (catch Exception _ false)))

(def ^:private ed448-spki-header
  "An Ed448 SubjectPublicKeyInfo (RFC 8410) up to its 57-byte key."
  (der-prefix [0x30 0x43 0x30 0x05 0x06 0x03 0x2b 0x65 0x71 0x03 0x3a 0x00]))

(def ^:private ed448-pkcs8-header
  "An Ed448 PKCS#8 private key (RFC 8410) up to its 57-byte key."
  (der-prefix [0x30 0x47 0x02 0x01 0x00 0x30 0x05 0x06 0x03 0x2b 0x65
               0x71 0x04 0x3b 0x04 0x39]))

(def ^:private p384-spki-header
  "A P-384 SubjectPublicKeyInfo (RFC 5480: id-ecPublicKey, secp384r1) up
  to its 97-byte uncompressed point."
  (der-prefix [0x30 0x76 0x30 0x10 0x06 0x07 0x2a 0x86 0x48 0xce 0x3d 0x02
               0x01 0x06 0x05 0x2b 0x81 0x04 0x00 0x22 0x03 0x62 0x00]))

(def ^:private p384-pkcs8-header
  "A P-384 PKCS#8 private key up to its 64-byte DER ECPrivateKey."
  (der-prefix [0x30 0x57 0x02 0x01 0x00 0x30 0x10 0x06 0x07 0x2a 0x86 0x48
               0xce 0x3d 0x02 0x01 0x06 0x05 0x2b 0x81 0x04 0x00 0x22 0x04
               0x40]))

(def ^:private p384-ec-private-key-header
  "The start of the 64-byte RFC 5915 ECPrivateKey RFC 10073 requires for
  P-384: version 1 and the 48-byte private key, followed by the curve."
  (der-prefix [0x30 0x3e 0x02 0x01 0x01 0x04 0x30]))

(defn- shake256-64 ^bytes [^bytes m]
  (.digest (MessageDigest/getInstance "SHAKE256-512") m))

(defn- sha512 ^bytes [^bytes m]
  (.digest (MessageDigest/getInstance "SHA-512") m))

(def mldsa87-ed448-shake256
  "RFC 10073 id-MLDSA87-Ed448-SHAKE256, with the sizes of Table 6."
  {:name "id-MLDSA87-Ed448-SHAKE256"
   :oid "1.3.6.1.5.5.7.6.51"
   :label "COMPSIG-MLDSA87-Ed448-SHAKE256"
   :prehash shake256-64
   :public-key-bytes 2649
   :private-key-bytes 89
   :signature-bytes [4741 4741]
   :classical-sign (fn [^bytes private-key ^bytes m']
                     (jdk-sign "Ed448" "Ed448" (concat-bytes ed448-pkcs8-header private-key) m'))
   :classical-verify (fn [^bytes public-key ^bytes m' ^bytes signature]
                       (jdk-verify "Ed448" "Ed448" (concat-bytes ed448-spki-header public-key)
                                   m' signature))})

(def mldsa87-ecdsa-p384-sha512
  "RFC 10073 id-MLDSA87-ECDSA-P384-SHA512, with the sizes of Table 6. The
  signature is 4627 bytes plus a DER Ecdsa-Sig-Value of 8 to 104 bytes.
  The JDK's ECDSA draws each nonce from a SecureRandom; it does not derive
  it as RFC 6979 does."
  {:name "id-MLDSA87-ECDSA-P384-SHA512"
   :oid "1.3.6.1.5.5.7.6.49"
   :label "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
   :prehash sha512
   :public-key-bytes 2689
   :private-key-bytes 96
   :signature-bytes [(+ 4627 8) 4731]
   :classical-sign (fn [^bytes private-key ^bytes m']
                     (when-not (Arrays/equals ^bytes p384-ec-private-key-header
                                              (Arrays/copyOf private-key
                                                             (alength ^bytes p384-ec-private-key-header)))
                       (throw (ex-info "not an RFC 5915 P-384 ECPrivateKey" {})))
                     (jdk-sign "SHA384withECDSA" "EC" (concat-bytes p384-pkcs8-header private-key) m'))
   :classical-verify (fn [^bytes public-key ^bytes m' ^bytes signature]
                       (jdk-verify "SHA384withECDSA" "EC" (concat-bytes p384-spki-header public-key)
                                   m' signature))})

(def ^:private mldsa {:public-key-bytes 2592 :seed-bytes 32 :signature-bytes 4627})

(def ^:private prefix
  (.getBytes "CompositeAlgorithmSignatures2025" StandardCharsets/US_ASCII))

(defn- label-bytes ^bytes [scheme]
  (.getBytes ^String (:label scheme) StandardCharsets/US_ASCII))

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

(defn- length? [b n]
  (and (bytes? b) (= n (alength ^bytes b))))

(defn- check-context! [^bytes ctx]
  (when-not (bytes? ctx)
    (throw (ex-info "the context string must be bytes" {})))
  (when (< 255 (alength ctx))
    (throw (ex-info "the context string is longer than 255 bytes"
                    {:length (alength ctx)}))))

(defn message-representative
  "M' of `scheme` for `message` under the application context string
  `ctx` (bytes, at most 255 of them; empty when the application has none)."
  ^bytes [scheme ^bytes ctx ^bytes message]
  (check-context! ctx)
  (concat-bytes prefix (label-bytes scheme)
                (byte-array [(unchecked-byte (alength ctx))])
                ctx ((:prehash scheme) message)))

(defn sign
  "The composite signature of `scheme` by `private-key` (its RFC 10073
  encoding) over `message` under the context string `ctx`.

  `opts` may name the ML-DSA :backend (default `default-backend`) and the
  :random source of the hedged ML-DSA signature (a fresh SecureRandom)."
  (^bytes [scheme private-key ctx message] (sign scheme private-key ctx message {}))
  (^bytes [scheme ^bytes private-key ^bytes ctx ^bytes message
           {:keys [backend random]
            :or {backend (default-backend)}}]
   (when-not (length? private-key (:private-key-bytes scheme))
     (throw (ex-info (str "not an " (:name scheme) " private key")
                     {:length (when (bytes? private-key)
                                (alength ^bytes private-key))})))
   (let [random (or random (SecureRandom.))
         m' (message-representative scheme ctx message)
         seed (slice private-key 0 (:seed-bytes mldsa))
         classical (slice private-key (:seed-bytes mldsa) (alength private-key))]
     (try
       (concat-bytes ((backend-fn backend "sign") seed (label-bytes scheme) m' random)
                     ((:classical-sign scheme) classical m'))
       (finally
         (Arrays/fill seed (byte 0))
         (Arrays/fill classical (byte 0)))))))

(defn verify
  "Whether `signature` is a composite signature of `scheme` by
  `public-key` (its RFC 10073 encoding) over `message` under the context
  string `ctx`: true only when both the ML-DSA-87 and the classical half
  verify. `opts` may name the ML-DSA :backend."
  ([scheme public-key ctx message signature]
   (verify scheme public-key ctx message signature {}))
  ([scheme public-key ctx message signature
    {:keys [backend] :or {backend (default-backend)}}]
   (let [[min-sig max-sig] (:signature-bytes scheme)]
     (boolean
      (when (and (length? public-key (:public-key-bytes scheme))
                 (bytes? signature)
                 (<= min-sig (alength ^bytes signature) max-sig)
                 (bytes? message)
                 (bytes? ctx)
                 (<= (alength ^bytes ctx) 255))
        ;; Both halves are checked whatever the first answers, so the time
        ;; taken does not say which half failed.
        (let [m' (message-representative scheme ctx message)
              pk-end (:public-key-bytes mldsa)
              sig-end (:signature-bytes mldsa)
              mldsa? ((backend-fn backend "verify")
                      (slice public-key 0 pk-end) (label-bytes scheme) m'
                      (slice signature 0 sig-end))
              classical? ((:classical-verify scheme)
                          (slice public-key pk-end (alength ^bytes public-key))
                          m'
                          (slice signature sig-end (alength ^bytes signature)))]
          (and (true? mldsa?) (true? classical?))))))))
