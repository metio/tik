;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.composite-check
  "Checks tik.composite against the RFC 10073 test vectors in one
  runtime: the JVM test suite calls `check`, babashka runs
  `bb -m tik.composite-check <testvectors.json>`, and a native image
  built with TIK_MAIN=tik.composite-check runs the same `-main`, so one
  set of expectations proves each scheme on all three.

  Every expectation names what it shows. The negative ones make sure a
  verifier that accepted everything would fail the check."
  (:require [cheshire.core :as json]
            [tik.composite :as composite]
            ;; required here, not only resolved at run time, so that a
            ;; native image built from this entry point carries it
            #?(:bb [tik.composite.openssl] :clj [tik.composite.bc]))
  (:import (java.util Arrays Base64))
  (:gen-class))

(def schemes
  "The schemes tik.composite implements, in the order they are checked."
  [composite/mldsa87-ed448-shake256 composite/mldsa87-ecdsa-p384-sha512])

(defn- b64 ^bytes [^String s] (.decode (Base64/getDecoder) s))

(defn- flip ^bytes [^bytes b i]
  (let [c (Arrays/copyOf b (alength b))]
    (aset-byte c i (unchecked-byte (bit-xor 1 (aget c i))))
    c))

(defn vectors
  "The case of `scheme` in an RFC 10073 test-vector JSON text, with the
  shared message and context string, decoded to bytes."
  [json-text scheme]
  (let [v (json/parse-string json-text true)
        t (first (filter #(= (:name scheme) (:tcId %)) (:tests v)))]
    (when-not t
      (throw (ex-info (str "no " (:name scheme) " case in the vectors") {})))
    {:m (b64 (:m v))
     :ctx (b64 (:ctx v))
     :pk (b64 (:pk t))
     :sk (b64 (:sk t))
     :s (b64 (:s t))
     :s-with-context (b64 (:sWithContext t))}))

(defn check
  "Runs every expectation of `scheme` over its decoded `vectors` with the
  ML-DSA `backend` and returns {:ok? :results}, one result per
  expectation with :name, :expected and :actual."
  [scheme {:keys [m ctx pk sk s s-with-context]} backend]
  (let [opts {:backend backend}
        empty-ctx (byte-array 0)
        verify #(composite/verify scheme %1 %2 %3 %4 opts)
        fresh (composite/sign scheme sk ctx m opts)
        fresh-empty (composite/sign scheme sk empty-ctx m opts)
        split 4627
        [min-sig max-sig] (:signature-bytes scheme)
        results
        [["the RFC signature without context verifies" true
          (verify pk empty-ctx m s)]
         ["the RFC signature with context verifies" true
          (verify pk ctx m s-with-context)]
         ["the RFC signature without context fails under the vectors' context" false
          (verify pk ctx m s)]
         ["the RFC signature with context fails without it" false
          (verify pk empty-ctx m s-with-context)]
         ["a flipped message bit fails" false
          (verify pk ctx (flip m 0) s-with-context)]
         ["a flipped bit in the ML-DSA half fails" false
          (verify pk ctx m (flip s-with-context 0))]
         ["a flipped bit in the classical half fails" false
          (verify pk ctx m (flip s-with-context (- (alength ^bytes s-with-context) 3)))]
         ["a flipped bit in the ML-DSA public key fails" false
          (verify (flip pk 5) ctx m s-with-context)]
         ["a flipped bit in the classical public key fails" false
          (verify (flip pk (- (alength ^bytes pk) 2)) ctx m s-with-context)]
         ["a truncated signature fails" false
          (verify pk ctx m (Arrays/copyOf ^bytes s-with-context (int split)))]
         ["a fresh signature has the scheme's length" true
          (<= min-sig (alength ^bytes fresh) max-sig)]
         ["a fresh signature with context verifies" true
          (verify pk ctx m fresh)]
         ["a fresh signature without context verifies" true
          (verify pk empty-ctx m fresh-empty)]
         ["a fresh signature fails under another context" false
          (verify pk empty-ctx m fresh)]
         ["two fresh ML-DSA halves differ, because ML-DSA signs hedged" false
          (Arrays/equals (Arrays/copyOf ^bytes fresh (int split))
                         (Arrays/copyOf ^bytes (composite/sign scheme sk ctx m opts) (int split)))]]]
    {:ok? (every? (fn [[_ e a]] (= e a)) results)
     :results (mapv (fn [[n e a]] {:name n :expected e :actual a}) results)}))

(defn -main
  "Checks every scheme against the vectors file named by the first
  argument with the runtime's default ML-DSA backend, prints one line per
  expectation and exits 0 only when every expectation held."
  [& [path]]
  (let [backend (composite/default-backend)
        text (slurp path)
        oks (doall
             (for [scheme schemes]
               (let [{:keys [ok? results]} (check scheme (vectors text scheme) backend)]
                 (println (:name scheme) "backend" (name backend))
                 (doseq [{:keys [name expected actual]} results]
                   (println (if (= expected actual) "ok  " "FAIL") name))
                 ok?)))]
    (shutdown-agents)
    (System/exit (if (every? true? oks) 0 1))))
