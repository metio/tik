;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.composite-test
  "The RFC 10073 composites id-MLDSA87-Ed448-SHAKE256 and
  id-MLDSA87-ECDSA-P384-SHA512 (ADR 0055) against the RFC's test vectors,
  on BouncyCastle and, where the openssl program has ML-DSA-87, across
  both backends."
  (:require [briko.digest :as digest]
            [briko.process :as proc]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.composite :as composite]
            [tik.composite-check :as check]))

(def ^:private source (edn/read-string (slurp "test/rfc10073/SOURCE.edn")))

(def ^:private vectors-text (slurp "test/rfc10073/testvectors.json"))

(def ^:private ed448 composite/mldsa87-ed448-shake256)

(def ^:private p384 composite/mldsa87-ecdsa-p384-sha512)

(def ^:private bc {:backend :bouncycastle})

(defn- vectors [scheme] (check/vectors vectors-text scheme))

(defn- openssl-has-ml-dsa-87? []
  (let [r (proc/run ["openssl" "list" "-signature-algorithms"] {:timeout-ms 10000})]
    (and (zero? (:exit r)) (str/includes? (:out r) "ML-DSA-87"))))

(deftest the-vectors-are-the-pinned-file
  (is (= (:sha256 source)
         (digest/sha256-hex-file "test/rfc10073/testvectors.json"))))

(deftest the-key-sizes-are-those-of-rfc-10073-table-6
  (doseq [[scheme pk sk] [[ed448 2649 89] [p384 2689 96]]]
    (let [v (vectors scheme)]
      (is (= [pk sk] [(alength ^bytes (:pk v)) (alength ^bytes (:sk v))]
             ((juxt :public-key-bytes :private-key-bytes) scheme))
          (:name scheme)))))

(deftest every-expectation-holds-on-bouncycastle
  (doseq [scheme check/schemes]
    (let [{:keys [ok? results]} (check/check scheme (vectors scheme) :bouncycastle)]
      (doseq [{:keys [name expected actual]} results]
        (is (= expected actual) (str (:name scheme) ": " name)))
      (is (true? ok?)))))

(deftest a-signature-of-one-scheme-does-not-verify-under-the-other
  (let [e (vectors ed448)
        p (vectors p384)]
    (is (false? (composite/verify p384 (:pk p) (:ctx e) (:m e) (:s-with-context e) bc)))
    (is (false? (composite/verify ed448 (:pk e) (:ctx p) (:m p) (:s-with-context p) bc)))))

(deftest the-label-is-part-of-what-both-halves-sign
  (let [v (vectors ed448)]
    (is (false? (composite/verify (assoc ed448 :label "COMPSIG-MLDSA87-Ed448-SHAKE257")
                                  (:pk v) (:ctx v) (:m v) (:s-with-context v) bc)))))

(deftest the-message-representative-has-the-rfc-layout
  (let [ctx (.getBytes "ctx" "US-ASCII")
        m (.getBytes "m" "US-ASCII")]
    (doseq [[scheme label] [[ed448 "COMPSIG-MLDSA87-Ed448-SHAKE256"]
                            [p384 "COMPSIG-MLDSA87-ECDSA-P384-SHA512"]]]
      (let [m' (composite/message-representative scheme ctx m)
            n (+ 32 (count label))]
        (is (= (+ n 1 3 64) (alength m')))
        (is (= (str "CompositeAlgorithmSignatures2025" label) (String. m' 0 n "US-ASCII")))
        (is (= 3 (aget m' n)))
        (is (= "ctx" (String. m' (inc n) 3 "US-ASCII")))))))

(deftest a-context-longer-than-255-bytes-is-refused
  (let [v (vectors ed448)
        ctx (byte-array 256)]
    (is (thrown? clojure.lang.ExceptionInfo (composite/sign ed448 (:sk v) ctx (:m v) bc)))
    (is (false? (composite/verify ed448 (:pk v) ctx (:m v) (:s v) bc)))))

(deftest a-key-of-the-wrong-length-is-refused
  (let [v (vectors ed448)]
    (is (thrown? clojure.lang.ExceptionInfo
                 (composite/sign ed448 (byte-array 88) (:ctx v) (:m v) bc)))
    (is (false? (composite/verify ed448 (byte-array 2648) (:ctx v) (:m v) (:s v) bc)))
    (is (false? (composite/verify ed448 nil (:ctx v) (:m v) (:s v) bc)))))

(deftest a-p384-private-key-must-be-an-rfc-5915-ec-private-key
  (let [v (vectors p384)
        sk (aclone ^bytes (:sk v))]
    (aset-byte sk 33 (byte 0x31))
    (is (thrown? clojure.lang.ExceptionInfo (composite/sign p384 sk (:ctx v) (:m v) bc)))))

(deftest an-unknown-backend-is-refused
  (let [v (vectors ed448)]
    (is (thrown? clojure.lang.ExceptionInfo
                 (composite/verify ed448 (:pk v) (:ctx v) (:m v) (:s v) {:backend :jdk})))))

(deftest the-backends-agree-where-openssl-has-ml-dsa-87
  (if-not (openssl-has-ml-dsa-87?)
    ;; an openssl without ML-DSA-87 (before 3.5) or none at all must
    ;; never accept, whether it answers false or is refused
    (let [v (vectors ed448)]
      (is (not (true? (try (composite/verify ed448 (:pk v) (:ctx v) (:m v) (:s-with-context v)
                                             {:backend :openssl})
                           (catch clojure.lang.ExceptionInfo _ :refused))))
          "openssl on PATH has no ML-DSA-87, so the openssl backend accepts nothing"))
    (doseq [scheme check/schemes]
      (let [{:keys [m ctx pk sk] :as v} (vectors scheme)]
        (testing (str (:name scheme) ": every expectation holds on openssl")
          (let [{:keys [ok? results]} (check/check scheme v :openssl)]
            (doseq [{:keys [name expected actual]} results]
              (is (= expected actual) name))
            (is (true? ok?))))
        (testing (str (:name scheme) ": BouncyCastle's signature verifies through openssl")
          (is (true? (composite/verify scheme pk ctx m (composite/sign scheme sk ctx m bc)
                                       {:backend :openssl}))))
        (testing (str (:name scheme) ": openssl's signature verifies through BouncyCastle")
          (is (true? (composite/verify scheme pk ctx m
                                       (composite/sign scheme sk ctx m {:backend :openssl})
                                       bc))))))))
