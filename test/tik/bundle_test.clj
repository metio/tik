;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.bundle-test
  "The evidence bundle end to end: bundle a signed ticket, extract it
  somewhere tik-less, and require verify.sh (coreutils + ssh-keygen
  only) to pass on honest bytes and fail on one flipped byte or an
  unregistered signer."
  (:require [briko.ssh-sign :as ssh-sign]
            [tik.harness :as h]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]])
  (:import (java.nio.file Files)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- tmpdir
  "A fresh temporary directory named after `prefix`."
  [prefix]
  (h/temp-dir! prefix))

(defn- tik!
  "The stdout of tik run with `args` against the store at `root` as seb, with environment `env`."
  [root env & args]
  (:out (apply h/tik! {:root root :actor "seb" :env env} args)))

(deftest a_bundle_re_earns_a_rung_two_key_rather_than_asserting_it
  ;; A bundle that merely LISTED the keys a binding grants would be asking
  ;; the recipient to trust us, which is the one thing it exists not to do.
  ;; So the binding travels with its id-token and the issuer's public key,
  ;; and verify.sh checks the issuer's signature itself.
  (let [root (tmpdir "tik-bundle-rung2")
        key (io/file root "id_test")
        _ (h/keygen! key {:comment "k"})
        env {"TIK_KEY" (h/test-key)}
        _ (io/copy (io/file repo "processes/identity-registry.edn")
                   (io/file (doto (io/file root "processes") (.mkdirs))
                            "identity-registry.edn"))
        _ (tik! root env "actor" "add" "seb" (str key ".pub"))
        _ (h/grant-composite! root "seb")
        _ (h/signs-no-definitions! root)
        id (str/trim (tik! root env "new" "identity-registry"
                           "--title" "registry"))
        _ (h/sshsig! root id key)
        out (io/file root "evidence.tgz")
        _ (tik! root env "bundle" id "--out" (str out))
        dest (tmpdir "tik-bundle-rung2-dest")
        _ (sh/sh "tar" "xzf" (str out) "-C" (str dest))
        registry (io/file dest "actors")]
    (testing "the bundle verifies against a registry carrying both rungs"
      (is (.exists registry))
      (is (str/includes? (slurp registry) "seb")
          "rung 1 still travels")
      (let [r (sh/sh "sh" "./verify.sh" :dir (str dest))]
        (is (str/includes? (:out r) "PASS") (:out r))))))

(deftest bundle_verifies_without_tik_and_catches_tampering
  (let [root (tmpdir "tik-bundle-store")
        key (io/file root "id_test")
        _ (h/keygen! key {:comment "test key"})
        env {"TIK_KEY" (h/test-key)}
        _ (io/copy (io/file repo "processes/support-request.edn")
                   (io/file (doto (io/file root "processes") (.mkdirs))
                            "support-request.edn"))
        _ (tik! root env "actor" "add" "seb" (str key ".pub"))
        _ (h/grant-composite! root "seb")
        _ (h/signs-no-definitions! root)
        id (str/trim (tik! root env "new" "support-request"
                           "--title" "bundled evidence"))
        _ (tik! root env "set" id "category=:billing" "severity=:low")
        _ (h/sshsig! root id key)
        out (io/file root "evidence.tgz")
        _ (tik! root env "bundle" id "--out" (str out))
        dest (tmpdir "tik-bundle-dest")
        _ (sh/sh "tar" "xzf" (str out) "-C" (str dest))
        verify #(sh/sh "sh" "./verify.sh" :dir (str dest))]
    (testing "honest bytes pass with coreutils + ssh-keygen alone"
      (let [r (verify)]
        (is (zero? (:exit r)) (:out r))
        (is (re-find #"bundle: PASS" (:out r)))
        (is (re-find #"verifies as seb" (:out r)))))
    (testing "one flipped byte fails the bundle"
      (let [f (->> (file-seq (io/file dest "tickets"))
                   (filter #(str/ends-with? (str %) ".edn"))
                   first)
            bytes (Files/readAllBytes (.toPath ^java.io.File f))]
        (aset-byte bytes 10 (unchecked-byte
                             (bit-xor (aget ^bytes bytes 10) 1)))
        (Files/write (.toPath ^java.io.File f) ^bytes bytes
                     ^"[Ljava.nio.file.OpenOption;"
                     (make-array java.nio.file.OpenOption 0))
        (let [r (verify)]
          (is (= 1 (:exit r)))
          (is (re-find #"bytes do not match their name" (:out r))))))
    (testing "an unregistered signer fails even with honest bytes"
      (sh/sh "tar" "xzf" (str out) "-C" (str dest))   ; restore
      (spit (io/file dest "actors") "")               ; empty registry
      (let [r (verify)]
        (is (= 1 (:exit r)))
        ;; "the registry does not grant" rather than "is absent from":
        ;; a key can now be granted by a verified binding as well as
        ;; listed, and the message has to cover both
        (is (re-find #"signed by a key the registry does not grant" (:out r)))))
    (testing "a registered actor cannot forge another actor's authorship"
      ;; the threat is INSIDE the trust boundary: mallory is a fully
      ;; registered principal, yet signs an event that names seb as its
      ;; author. Binding find-principals alone would accept it (mallory
      ;; is registered); the audit must instead verify the signature AS
      ;; the event's own :event/actor, matching in-process L1.
      (sh/sh "tar" "xzf" (str out) "-C" (str dest))   ; honest bytes + actors
      (let [mkey (io/file dest "id_mallory")
            mpub (h/keygen! mkey)
            _ (spit (io/file dest "actors")
                    (str "mallory namespaces=\"tik-*\" " mpub "\n") :append true)
            sig (->> (file-seq (io/file dest "tickets"))
                     (filter #(re-find #"\.sig\." (.getName ^java.io.File %)))
                     first)
            event (io/file (str/replace (str sig) #"\.sig\..*$" ".edn"))]
        ;; mallory re-signs seb's event (its bytes, hence its :event/actor
        ;; "seb", are untouched — L0 still passes) and overwrites the sidecar
        (io/copy (ssh-sign/sign-bytes mkey (Files/readAllBytes (.toPath event)) "tik-event") sig)
        (let [r (verify)]
          (is (= 1 (:exit r)))
          (is (re-find #"does not verify as its event's actor" (:out r))
              (:out r)))))
    (testing "suppressing a referenced event is caught (DAG completeness)"
      ;; deleting an interior/root event leaves every remaining file
      ;; hashing (L0) and verifying (L1), so only a parents/single-root
      ;; check catches the suppressed history — the bundle advertises
      ;; verify.sh as sufficient, so it must enforce it like `tik verify`.
      (sh/sh "tar" "xzf" (str out) "-C" (str dest))   ; restore honest bundle
      (let [edns (filter #(str/ends-with? (.getName ^java.io.File %) ".edn")
                         (file-seq (io/file dest "tickets")))
            root-ev (first (filter #(str/includes? (slurp %) ":event/parents #{}")
                                   edns))
            rid (str/replace (.getName ^java.io.File root-ev) #"\.edn$" "")]
        (.delete ^java.io.File root-ev)
        (doseq [^java.io.File s (file-seq (io/file dest "tickets"))
                :when (str/includes? (.getName s) (str rid ".sig."))]
          (.delete s))
        (let [r (verify)]
          (is (= 1 (:exit r)))
          (is (re-find #"missing parent|one root event" (:out r)) (:out r)))))))
