;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.delegation-bundle-test
  "A bundle carries the delegations that cover its events, and both of its
  verifiers credit a delegated verdict only inside them (ADR 0037 point
  5): `tik rederive` in process, and `verify.sh` with ssh-keygen and
  coreutils. A delegation must verify through the bundle's curated
  `actors` lines, never through a key a binding earned."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.canonical :as canonical]
            [tik.delegation-fixture :as f]
            [tik.harness :as h]
            [tik.sign :as sign]
            [tik.sk-fixture :as sk]
            [tik.store.protocol :as store])
  (:import (java.time Instant)))

(defn- bundle! [{:keys [root ticket]}]
  (let [out (io/file root "ev.tgz")
        dest (h/temp-dir! "tik-delegation-bundle-dest")]
    (h/tik! {:root root :actor "seb"} "bundle" (str ticket) "--out" (str out))
    (sh/sh "tar" "xzf" (str out) "-C" (str dest))
    dest))

(defn- rederive-passes? [out]
  (and (str/includes? out "the bytes are what they claim to be")
       (not (re-find #"(?m)^\s*FAIL" out))))

(defn- rederive-fails? [out] (boolean (re-find #"(?m)^\s*FAIL" out)))

(defn- verify-sh [dest] (:out (sh/sh "sh" "./verify.sh" :dir (str dest))))

(defn- rederive [{:keys [root]} dest]
  (let [r (h/run-tik! {:root root :actor "seb"} "rederive" (str dest))]
    (str (:out r) (:err r))))

(deftest the-delegation-travels-and-both-verifiers-credit-the-verdict
  (let [fx (f/fixture)
        d (f/delegate! fx (:seb fx))
        _ (f/verdict! fx)
        dest (bundle! fx)]
    (is (.isFile (io/file dest "identity" (str (:event/id d) ".edn"))))
    (is (seq (filter #(str/includes? (.getName ^java.io.File %) ".sig.")
                     (.listFiles (io/file dest "identity")))))
    (testing "tik rederive"
      (let [out (rederive fx dest)]
        (is (re-find #"verifies as seb \(delegated by sha256-" out) out)
        (is (rederive-passes? out) out)))
    (testing "verify.sh"
      (let [out (verify-sh dest)]
        (is (re-find #"verifies as seb \(delegated by sha256-" out) out)
        (is (str/includes? out "bundle: PASS") out)))))

(defn- both-fail [fx dest]
  (testing "tik rederive" (is (rederive-fails? (rederive fx dest))))
  (testing "verify.sh" (is (str/includes? (verify-sh dest) "bundle: FAIL"))))

(deftest a-verdict-outside-the-delegation-fails-both-verifiers
  (doseq [[why setup]
          {"a fact the delegation does not allow"
           (fn [fx] (f/delegate! fx (:seb fx)) (f/verdict! fx :path [:summary]))
           "a verdict after the delegation expired"
           (fn [fx] (let [d (f/delegate! fx (:seb fx))]
                      (f/verdict! fx :at (.plusSeconds ^Instant (:event/at d) 241))))
           "a head the reviewer was not shown"
           (fn [fx] (f/delegate! fx (:seb fx) :scope #{[(:ticket fx) (:registry-head fx)]})
             (f/verdict! fx))
           "a delegation signed by the throwaway key itself"
           (fn [fx] (f/delegate! fx (:throwaway fx)) (f/verdict! fx))}]
    (testing why
      (let [fx (f/fixture)]
        (setup fx)
        (both-fail fx (bundle! fx))))))

(deftest a-delegation-whose-signature-was-removed-fails-both-verifiers
  (let [fx (f/fixture)
        _ (f/delegate! fx (:seb fx))
        _ (f/verdict! fx)
        dest (bundle! fx)]
    (doseq [^java.io.File s (.listFiles (io/file dest "identity"))
            :when (str/includes? (.getName s) ".sig.")]
      (.delete s))
    (both-fail fx dest)))

(deftest the-touch-requirement-travels
  (testing "a plain-key delegation from a store that requires a touch"
    (let [fx (f/fixture)]
      (spit (io/file (:root fx) "oidc.edn") "{:delegation {:require-touch true}}")
      (f/delegate! fx (:seb fx))
      (f/verdict! fx)
      (let [dest (bundle! fx)]
        (is (str/includes? (slurp (io/file dest "delegation.edn")) ":require-touch true"))
        (both-fail fx dest))))
  (testing "a touched security-key delegation passes both"
    (let [fx (f/fixture)]
      (spit (io/file (:root fx) "oidc.edn") "{:delegation {:require-touch true}}")
      (f/delegate-with-security-key! fx (sk/signer) sk/flag-user-present)
      (f/verdict! fx)
      (let [dest (bundle! fx)]
        (is (rederive-passes? (rederive fx dest)))
        (is (str/includes? (verify-sh dest) "bundle: PASS") (verify-sh dest))))))

(deftest an-ecdsa-security-key-delegation-agrees-across-verifiers
  (testing "without a touch, both refuse it"
    (let [fx (f/fixture)]
      (spit (io/file (:root fx) "oidc.edn") "{:delegation {:require-touch true}}")
      (f/delegate-with-security-key! fx (sk/ecdsa-signer) 0)
      (f/verdict! fx)
      (both-fail fx (bundle! fx))))
  (testing "with a touch, both credit it"
    (let [fx (f/fixture)]
      (spit (io/file (:root fx) "oidc.edn") "{:delegation {:require-touch true}}")
      (f/delegate-with-security-key! fx (sk/ecdsa-signer) sk/flag-user-present)
      (f/verdict! fx)
      (let [dest (bundle! fx)]
        (is (rederive-passes? (rederive fx dest)))
        (is (str/includes? (verify-sh dest) "bundle: PASS") (verify-sh dest))))))

(deftest without-ml-dsa-a-verdict-under-a-composite-signed-delegation-is-unchecked
  (let [{:keys [env]} (h/openssl-without-ml-dsa-env)
        run #(sh/sh "sh" "./verify.sh" :dir (str %) :env env)
        ;; seb signs the delegation with the composite key alone
        sshsig (fn []
                 (let [fx (f/fixture)]
                   (f/composite-sign! fx (f/delegate! fx nil) (h/test-key))
                   (f/verdict! fx)
                   fx))
        composite (fn []
                    (let [fx (f/fixture)
                          {:keys [file line]} (h/composite-key! "throwaway")]
                      (f/composite-sign! fx (f/delegate! fx nil :public-key line) (h/test-key))
                      (f/composite-sign! fx (f/verdict! (assoc fx :throwaway nil)) file)
                      fx))]
    (doseq [[kind setup] {"an SSHSIG verdict" sshsig "a composite verdict" composite}]
      (testing kind
        (let [fx (setup)
              dest (bundle! fx)]
          (is (rederive-passes? (rederive fx dest)))
          (let [r (run dest)]
            (is (= 3 (:exit r)) (:out r))
            (is (not (re-find #"(?m)^FAIL" (:out r))) (:out r)))
          (testing "where a touch is required"
            (spit (io/file dest "delegation.edn") "{:require-touch true}")
            (is (= 1 (:exit (run dest))))
            (spit (io/file dest "delegation.edn") "{:require-touch false}"))
          (testing "whose delegation lost its signature"
            (doseq [^java.io.File s (.listFiles (io/file dest "identity"))
                    :when (str/includes? (.getName s) ".csig.")]
              (.delete s))
            (is (= 1 (:exit (run dest))))))))))

(deftest a-travelling-policy-without-the-setting-fails-both-verifiers
  (let [fx (f/fixture)
        _ (f/delegate! fx (:seb fx))
        _ (f/verdict! fx)
        dest (bundle! fx)]
    (doseq [policy ["{}" "{:require-tuoch true}" "{:require-touch false :extra 1}"]]
      (testing policy
        (spit (io/file dest "delegation.edn") policy)
        (both-fail fx dest)))))

;; ------------------------------------------------ events named by digest

(defn- named-store!
  "The fixture with two unsigned verdicts one manifest delegation names,
  the delegation signed by `sign!`, a function of the fixture and the
  delegation."
  [sign!]
  (let [fx (f/fixture)
        a (f/fact fx [:category] :billing)
        b (f/fact fx [:severity] :high :after a)
        d (f/manifest! fx [a b] nil)]
    (sign! fx d)
    (run! #(store/append! (:s fx) %) [a b])
    (assoc fx :named [a b] :delegation d)))

(defn- ssh-signed!
  "Sign the delegation `d` with seb's OpenSSH key, which any host's
  verify.sh can check."
  [{:keys [s seb]} d]
  (store/put-sidecar! s (:event/ticket d)
                      (str (:event/id d) ".sig." (sign/fingerprint (sign/pubkey seb)))
                      (sign/sign-bytes seb (f/bytes-of d))))

(defn- fails [out] (re-seq #"(?m)^\s*FAIL.*" out))

(deftest a-bundle-carries-the-delegation-that-names-its-events
  (let [{:keys [delegation named] :as fx} (named-store! ssh-signed!)
        dest (bundle! fx)]
    (is (= "4" (second (re-find #":bundle/version (\d+)" (slurp (io/file dest "bundle.edn"))))))
    (is (.isFile (io/file dest "identity" (str (:event/id delegation) ".edn"))))
    (doseq [[verifier out] {"tik rederive" (rederive fx dest) "verify.sh" (verify-sh dest)}]
      (testing verifier
        (is (empty? (fails out)) out)
        (doseq [e named]
          (is (str/includes? out (str (:event/id e) " is named by the delegation "
                                      (subs (:event/id delegation) 0 19) "… as seb (by digest)"))
              out))
        (is (str/includes? out "2 event(s) are named by a delegation of their own actor") out)
        (is (not (str/includes? out "credits them nothing")) out)))))

(defn- drop-delegation-signatures! [dest]
  (doseq [^java.io.File s (.listFiles (io/file dest "identity"))
          :when (re-find #"\.c?sig\." (.getName s))]
    (.delete s)))

(deftest a-delegation-that-is-not-trusted-fails-both-verifiers-for-what-it-names
  (doseq [[why break!]
          {"its signature was removed" drop-delegation-signatures!
           "a touch is required and a plain key signed it"
           #(spit (io/file % "delegation.edn") "{:require-touch true}")
           "the policy does not read" #(spit (io/file % "delegation.edn") "{}")}]
    (testing why
      (let [fx (named-store! ssh-signed!)
            dest (bundle! fx)]
        (break! dest)
        (doseq [[verifier out] {"tik rederive" (rederive fx dest) "verify.sh" (verify-sh dest)}]
          (testing verifier
            (is (= 2 (count (filter #(str/includes? % "which is not trusted") (fails out)))) out)
            (is (str/includes? out "2 event(s) carry no composite signature, and no anchor or delegation")
                out)))))))

(deftest a-delegation-by-a-spiffe-id-names-events-in-both-verifiers
  (let [{:keys [root s throwaway] :as fx} (f/fixture)
        who "spiffe://example.org/agent/reviewer"
        _ (spit (io/file root "actors")
                (str who " namespaces=\"tik-event\" " (sign/pubkey throwaway) "\n") :append true)
        e (f/fact fx [:category] :billing :actor who)
        d (f/manifest! fx [e] nil :actor who)]
    (ssh-signed! (assoc fx :seb throwaway) d)
    (store/append! s e)
    (let [dest (bundle! fx)]
      (doseq [[verifier out] {"tik rederive" (rederive fx dest) "verify.sh" (verify-sh dest)}]
        (testing verifier
          (is (empty? (fails out)) out)
          (is (str/includes? out (str (:event/id e) " is named by the delegation ")) out)
          (is (str/includes? out (str " as " who " (by digest)")) out))))))

(defn- plant-delegation!
  "Put the delegation `d` and its signatures into the bundle at `dest`, for
  one the producer does not send because it covers no event."
  [{:keys [s registry]} dest d]
  (let [dir (doto (io/file dest "identity") (.mkdirs))]
    (io/copy (f/bytes-of d) (io/file dir (str (:event/id d) ".edn")))
    (doseq [n (store/sidecar-names s registry)
            :when (str/starts-with? n (:event/id d))]
      (io/copy (store/read-sidecar s registry n) (io/file dir n)))))

(deftest a-body-that-mixes-both-forms-covers-nothing-in-either-verifier
  (testing "a key delegation that also carries :delegation/events"
    (doseq [events [#{(str "sha512-" (str/join (repeat 128 "0")))} #{} nil]]
      (testing (pr-str events)
        (let [fx (f/fixture)
              d (f/delegate! fx (:seb fx) :extra {:delegation/events events})
              e (f/verdict! fx)
              dest (bundle! fx)]
          (plant-delegation! fx dest d)
          (doseq [[verifier out] {"tik rederive" (rederive fx dest) "verify.sh" (verify-sh dest)}]
            (testing verifier
              (is (some #(str/includes? % (:event/id e)) (fails out)) out)
              (is (not (str/includes? out "delegated by")) out)))))))
  (testing "a key delegation that names :delegation/events only in a path or a string"
    (let [fx (f/fixture)
          _ (f/delegate! fx (:seb fx)
                         :facts #{[:review :verdict] [:a :delegation/events :b]}
                         :extra {:note "a \"quoted\" { :delegation/events #{"})
          _ (f/verdict! fx)
          dest (bundle! fx)]
      (is (rederive-passes? (rederive fx dest)))
      (is (empty? (fails (verify-sh dest)))))))

(deftest a-delegation-names-only-exact-bytes-of-its-own-actor
  (testing "an event altered under its new name"
    (let [{:keys [named ticket] :as fx} (named-store! ssh-signed!)
          dest (bundle! fx)
          old (io/file dest "tickets" (str ticket) "events" (str (:event/id (second named)) ".edn"))
          text (str/replace (slurp old) ":high" ":low")]
      (.delete old)
      (spit (io/file (.getParentFile old) (str (canonical/address-of-text text) ".edn")) text)
      (doseq [[verifier out] {"tik rederive" (rederive fx dest) "verify.sh" (verify-sh dest)}]
        (testing verifier
          (is (str/includes? out "1 event(s) are named by a delegation") out)
          (is (str/includes? out "1 event(s) carry no composite signature, and no") out)))))
  (testing "an event of another actor, whose delegator is not believed for it"
    (let [fx (f/fixture)
          e (f/fact fx [:category] :billing :actor "eve")
          d (f/manifest! fx [e] nil)]
      (ssh-signed! fx d)
      (store/append! (:s fx) e)
      (let [dest (bundle! fx)]
        (plant-delegation! fx dest d)
        (doseq [[verifier out] {"tik rederive" (rederive fx dest) "verify.sh" (verify-sh dest)}]
          (testing verifier
            (is (not (str/includes? out "named by")) out)
            (is (str/includes? out "1 event(s) carry no composite signature, and no") out)))))))

(deftest without-ml-dsa-an-event-under-a-composite-signed-delegation-is-unchecked
  (let [fx (named-store! (fn [fx d] (f/composite-sign! fx d (h/test-key))))
        dest (bundle! fx)
        r (sh/sh "sh" "./verify.sh" :dir (str dest) :env (:env (h/openssl-without-ml-dsa-env)))]
    (is (rederive-passes? (rederive fx dest)))
    (is (= 3 (:exit r)) (:out r))
    (is (empty? (fails (:out r))) (:out r))
    (is (re-find #"1 delegation signature" (:out r)) "one signature, however many events it names")
    (is (not (str/includes? (:out r) "credits them nothing")) (:out r))))

(deftest a-version-2-bundle-of-a-key-delegation-still-verifies
  (let [fx (f/fixture)
        _ (f/delegate! fx (:seb fx))
        _ (f/verdict! fx)
        dest (bundle! fx)]
    (spit (io/file dest "bundle.edn") "{:bundle/format \"tik-evidence-bundle\" :bundle/version 2}\n")
    (is (rederive-passes? (rederive fx dest)))
    (is (empty? (fails (verify-sh dest))))))
