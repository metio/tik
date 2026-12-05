;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.composite.bc
  "The ML-DSA-87 half of tik.composite on BouncyCastle's lightweight API,
  for the JVM and the native image. The JDK's ML-DSA takes no FIPS 204
  context string, which RFC 10073 needs; MLDSASigner takes one through
  ParametersWithContext. babashka cannot load this namespace."
  (:import (java.security SecureRandom)
           (org.bouncycastle.crypto.params MLDSAParameters
                                           MLDSAPrivateKeyParameters
                                           MLDSAPublicKeyParameters
                                           ParametersWithContext
                                           ParametersWithRandom)
           (org.bouncycastle.crypto.signers MLDSASigner)))

(defn sign
  "The hedged ML-DSA-87 signature of the key expanded from the 32-byte
  `seed` over `message` with the context string `ctx`, its randomness
  drawn from `random`."
  ^bytes [^bytes seed ^bytes ctx ^bytes message ^SecureRandom random]
  (let [k (MLDSAPrivateKeyParameters. MLDSAParameters/ml_dsa_87 seed)
        s (MLDSASigner.)]
    (try
      (.init s true (ParametersWithContext. (ParametersWithRandom. k random) ctx))
      (.update s message 0 (alength message))
      (.generateSignature s)
      (finally (.destroy k)))))

(defn verify
  "Whether `signature` is an ML-DSA-87 signature by the raw 2592-byte
  `public-key` over `message` with the context string `ctx`."
  [^bytes public-key ^bytes ctx ^bytes message ^bytes signature]
  (try
    (let [s (MLDSASigner.)]
      (.init s false (ParametersWithContext.
                      (MLDSAPublicKeyParameters. MLDSAParameters/ml_dsa_87 public-key)
                      ctx))
      (.update s message 0 (alength message))
      (.verifySignature s signature))
    (catch IllegalArgumentException _ false)))
