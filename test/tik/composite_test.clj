;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.composite-test
  "The RFC 10073 composite id-MLDSA87-Ed448-SHAKE256 (ADR 0055) against
  the RFC's test vectors, on BouncyCastle and, where the openssl program
  has ML-DSA-87, across both backends."
  (:require [briko.digest :as digest]
            [briko.process :as proc]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.composite :as composite]
            [tik.composite-check :as check]))

(def ^:private source (edn/read-string (slurp "test/rfc10073/SOURCE.edn")))

(def ^:private vectors-text (slurp "test/rfc10073/testvectors.json"))

(def ^:private v (check/vectors vectors-text))

(defn- openssl-has-ml-dsa-87? []
  (let [r (proc/run ["openssl" "list" "-signature-algorithms"] {:timeout-ms 10000})]
    (and (zero? (:exit r)) (str/includes? (:out r) "ML-DSA-87"))))

(deftest the-vectors-are-the-pinned-file
  (is (= (:sha256 source)
         (digest/sha256-hex-file "test/rfc10073/testvectors.json"))))

(deftest the-sizes-are-those-of-rfc-10073-table-6
  (is (= [2649 89 4741]
         (map (comp alength bytes) [(:pk v) (:sk v) (:s v)])
         ((juxt :public-key-bytes :private-key-bytes :signature-bytes) composite/scheme))))

(deftest every-expectation-holds-on-bouncycastle
  (let [{:keys [ok? results]} (check/check v :bouncycastle)]
    (doseq [{:keys [name expected actual]} results]
      (is (= expected actual) name))
    (is (true? ok?))))

(deftest the-label-is-part-of-what-both-halves-sign
  (with-redefs [composite/label (.getBytes "COMPSIG-MLDSA87-Ed448-SHAKE257" "US-ASCII")]
    (is (false? (composite/verify (:pk v) (:ctx v) (:m v) (:s-with-context v)
                                  {:backend :bouncycastle})))))

(deftest the-message-representative-has-the-rfc-layout
  (let [ctx (.getBytes "ctx" "US-ASCII")
        m' (composite/message-representative ctx (.getBytes "m" "US-ASCII"))]
    (is (= (+ 32 30 1 3 64) (alength m')))
    (is (= "CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-Ed448-SHAKE256"
           (String. m' 0 62 "US-ASCII")))
    (is (= 3 (aget m' 62)))
    (is (= "ctx" (String. m' 63 3 "US-ASCII")))))

(deftest a-context-longer-than-255-bytes-is-refused
  (let [ctx (byte-array 256)]
    (is (thrown? clojure.lang.ExceptionInfo
                 (composite/sign (:sk v) ctx (:m v) {:backend :bouncycastle})))
    (is (false? (composite/verify (:pk v) ctx (:m v) (:s v) {:backend :bouncycastle})))))

(deftest a-key-of-the-wrong-length-is-refused
  (is (thrown? clojure.lang.ExceptionInfo
               (composite/sign (byte-array 88) (:ctx v) (:m v) {:backend :bouncycastle})))
  (is (false? (composite/verify (byte-array 2648) (:ctx v) (:m v) (:s v)
                                {:backend :bouncycastle})))
  (is (false? (composite/verify nil (:ctx v) (:m v) (:s v) {:backend :bouncycastle}))))

(deftest an-unknown-backend-is-refused
  (is (thrown? clojure.lang.ExceptionInfo
               (composite/verify (:pk v) (:ctx v) (:m v) (:s v) {:backend :jdk}))))

(deftest the-backends-agree-where-openssl-has-ml-dsa-87
  (if-not (openssl-has-ml-dsa-87?)
    ;; an openssl without ML-DSA-87 (before 3.5) or none at all must
    ;; never accept, whether it answers false or is refused
    (is (not (true? (try (composite/verify (:pk v) (:ctx v) (:m v) (:s-with-context v)
                                           {:backend :openssl})
                         (catch clojure.lang.ExceptionInfo _ :refused))))
        "openssl on PATH has no ML-DSA-87, so the openssl backend accepts nothing")
    (let [{:keys [m ctx pk sk]} v]
      (testing "every expectation holds on openssl"
        (let [{:keys [ok? results]} (check/check v :openssl)]
          (doseq [{:keys [name expected actual]} results]
            (is (= expected actual) name))
          (is (true? ok?))))
      (testing "BouncyCastle's signature verifies through openssl"
        (is (true? (composite/verify pk ctx m (composite/sign sk ctx m {:backend :bouncycastle})
                                     {:backend :openssl}))))
      (testing "openssl's signature verifies through BouncyCastle"
        (is (true? (composite/verify pk ctx m (composite/sign sk ctx m {:backend :openssl})
                                     {:backend :bouncycastle})))))))
