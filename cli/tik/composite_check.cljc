;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.composite-check
  "Checks tik.composite against the RFC 10073 test vectors in one
  runtime: the JVM test suite calls `check`, babashka runs
  `bb -m tik.composite-check <testvectors.json>`, and a native image
  built with TIK_MAIN=tik.composite-check runs the same `-main`, so one
  set of expectations proves the scheme on all three.

  Every expectation names what it shows. The negative ones make sure a
  verifier that accepted everything would fail the check."
  (:require [cheshire.core :as json]
            [tik.composite :as composite]
            ;; required here, not only resolved at run time, so that a
            ;; native image built from this entry point carries it;
            ;; babashka never loads this namespace's -main path through it
            #?(:bb [tik.composite.openssl] :clj [tik.composite.bc]))
  (:import (java.util Arrays Base64))
  (:gen-class))

(defn- b64 ^bytes [^String s] (.decode (Base64/getDecoder) s))

(defn- flip ^bytes [^bytes b i]
  (let [c (Arrays/copyOf b (alength b))]
    (aset-byte c i (unchecked-byte (bit-xor 1 (aget c i))))
    c))

(defn vectors
  "The id-MLDSA87-Ed448-SHAKE256 case of an RFC 10073 test-vector JSON
  text, with the shared message and context string, decoded to bytes."
  [json-text]
  (let [v (json/parse-string json-text true)
        t (first (filter #(= (:name composite/scheme) (:tcId %)) (:tests v)))]
    (when-not t
      (throw (ex-info "no id-MLDSA87-Ed448-SHAKE256 case in the vectors" {})))
    {:m (b64 (:m v))
     :ctx (b64 (:ctx v))
     :pk (b64 (:pk t))
     :sk (b64 (:sk t))
     :s (b64 (:s t))
     :s-with-context (b64 (:sWithContext t))}))

(defn check
  "Runs every expectation over the decoded `vectors` with the ML-DSA
  `backend` and returns {:ok? :results}, one result per expectation with
  :name, :expected and :actual."
  [{:keys [m ctx pk sk s s-with-context]} backend]
  (let [opts {:backend backend}
        empty-ctx (byte-array 0)
        verify #(composite/verify %1 %2 %3 %4 opts)
        fresh (composite/sign sk ctx m opts)
        fresh-empty (composite/sign sk empty-ctx m opts)
        split (:mldsa-signature-bytes composite/scheme)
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
         ["a flipped bit in the Ed448 half fails" false
          (verify pk ctx m (flip s-with-context (inc split)))]
         ["a flipped bit in the ML-DSA public key fails" false
          (verify (flip pk 5) ctx m s-with-context)]
         ["a flipped bit in the Ed448 public key fails" false
          (verify (flip pk (- (alength ^bytes pk) 2)) ctx m s-with-context)]
         ["a truncated signature fails" false
          (verify pk ctx m (Arrays/copyOf ^bytes s-with-context (int split)))]
         ["a fresh signature is 4741 bytes" (:signature-bytes composite/scheme)
          (alength ^bytes fresh)]
         ["a fresh signature with context verifies" true
          (verify pk ctx m fresh)]
         ["a fresh signature without context verifies" true
          (verify pk empty-ctx m fresh-empty)]
         ["a fresh signature fails under another context" false
          (verify pk empty-ctx m fresh)]
         ["two fresh signatures differ, because ML-DSA signs hedged" false
          (Arrays/equals ^bytes fresh ^bytes (composite/sign sk ctx m opts))]]]
    {:ok? (every? (fn [[_ e a]] (= e a)) results)
     :results (mapv (fn [[n e a]] {:name n :expected e :actual a}) results)}))

(defn -main
  "Checks the vectors file named by the first argument with the runtime's
  default ML-DSA backend, prints one line per expectation and exits 0
  only when every expectation held."
  [& [path]]
  (let [backend (composite/default-backend)
        {:keys [ok? results]} (check (vectors (slurp path)) backend)]
    (println "backend" (name backend))
    (doseq [{:keys [name expected actual]} results]
      (println (if (= expected actual) "ok  " "FAIL") name))
    (shutdown-agents)
    (System/exit (if ok? 0 1))))
