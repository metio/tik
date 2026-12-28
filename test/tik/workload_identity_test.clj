;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.workload-identity-test
  "The claim rung 2 exists to make good on, end to end: a pipeline holds
  no long-lived secret, generates a keypair for one run, binds it with
  the OIDC token its platform already issues, signs its work with it —
  and the signature still verifies afterwards, because the binding is on
  the log and the issuer's keys are pinned in the store.

  A generated RSA key stands in for the IdP. Everything else is the real
  thing: real ssh-ed25519 keys, real `tik bridge workload`, real
  `tik verify`."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.composite-key :as ck]
            [tik.harness :as h]
            [tik.identity-trust :as trust])
  (:import (java.security KeyPairGenerator Signature)
           (java.security.interfaces RSAPublicKey)
           (java.time Instant)
           (java.util Base64)))

(def ^:private issuer "https://token.actions.githubusercontent.com")
(def ^:private subject "repo:metio/tik:ref:refs/heads/main")

(defn- b64url [^bytes bs]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bs))

(defn- unsigned [^java.math.BigInteger bi]
  (let [bs (.toByteArray bi)]
    (if (and (> (count bs) 1) (zero? (aget bs 0))) (byte-array (rest bs)) bs)))

(def ^:private idp (delay (.generateKeyPair (doto (KeyPairGenerator/getInstance "RSA")
                                              (.initialize 2048)))))

(defn- idp-jwks []
  (let [^RSAPublicKey pub (.getPublic ^java.security.KeyPair @idp)]
    (str "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"kid\":\"k1\",\"n\":\""
         (b64url (unsigned (.getModulus pub))) "\",\"e\":\""
         (b64url (unsigned (.getPublicExponent pub))) "\"}]}")))

(defn- other-jwks
  "An RSA key set under the same kid: of `pair`, or of a key that never
  signed anything here."
  [& [pair]]
  (let [^java.security.KeyPair kp (or pair (.generateKeyPair
                                            (doto (KeyPairGenerator/getInstance "RSA")
                                              (.initialize 2048))))
        ^RSAPublicKey pub (.getPublic kp)]
    (str "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"kid\":\"k1\",\"n\":\""
         (b64url (unsigned (.getModulus pub))) "\",\"e\":\""
         (b64url (unsigned (.getPublicExponent pub))) "\"}]}")))

(defn- id-token
  "A token live right now, the way a real one is when a job presents it,
  unless the subject or window is named. `key` is the private key path
  whose public half the token commits to, as `bridge workload --github`
  asks GitHub for it."
  ([] (id-token {}))
  ([{:keys [sub iat exp pair key]}]
   (let [now (.getEpochSecond (Instant/now))
         aud (if key
               (str "tik#" (trust/key-commitment (slurp (str key ".pub"))))
               "tik")
         payload (str "{\"iss\":\"" issuer "\",\"sub\":\"" (or sub subject) "\","
                      "\"aud\":\"" aud "\",\"iat\":" (or iat (- now 30))
                      ",\"exp\":" (or exp (+ now 300)) "}")
         h (b64url (.getBytes "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}" "UTF-8"))
         p (b64url (.getBytes payload "UTF-8"))
         si (str h "." p)
         ^java.security.KeyPair kp (or pair @idp)
         s (doto (Signature/getInstance "SHA256withRSA")
             (.initSign (.getPrivate kp))
             (.update (.getBytes si "US-ASCII")))]
     (str si "." (b64url (.sign s))))))

(defn- keygen!
  "The ed25519 key pair `name` in `dir`, commented `name`, made on first
  use; returns the private key's path. A test that binds one actor twice
  binds the same key both times."
  [dir name]
  (let [path (str (io/file dir name))]
    (when-not (.exists (io/file path))
      (h/keygen! path {:comment name}))
    path))

(defn- setup!
  "A store with the sample process, an identity-registry ticket, and the
  IdP's keys pinned — the one-off an operator does and commits.

  Every write signs with a composite key, which a binding cannot bind
  until ADR 0055 ticket 5, so actors grants the run's composite test key
  to each actor that writes here. The bound OpenSSH key adds its SSHSIG
  signatures beside the composite ones (`h/sshsig!`), and those are what
  the binding has to vouch for."
  []
  (let [root (h/temp-dir! "tik-workload")
        repo (System/getProperty "user.dir")
        env {:root (str root) :actor "seb" :env {"TIK_KEY" (:file (h/composite-key! "seb"))}}]
    (io/make-parents (io/file root "processes" "x"))
    (io/copy (io/file repo "processes" "identity-registry.edn")
             (io/file root "processes" "identity-registry.edn"))
    (h/run-tik! env "init")
    (doseq [a ["seb" "ci" "ci-next"]] (h/grant-composite! root a a))
    (h/signs-no-definitions! root)
    (io/copy (io/file repo "processes" "identity-registry.edn")
             (io/file root "processes" "identity-registry.edn"))
    (let [f (trust/jwks-file root issuer)]
      (io/make-parents f)
      (spit f (idp-jwks)))
    {:root root :env env}))

(defn- as-actor
  "The run options `env` for `actor`, signing with that actor's composite key."
  [env actor]
  (assoc env :actor actor :env {"TIK_KEY" (:file (h/composite-key! actor))}))

(defn- ticket-id [out]
  (second (re-find #"([0-9a-f]{8}-[0-9a-f-]+)" out)))

(deftest a-pipeline-key-bound-by-its-token-signs-events-that-verify
  (let [{:keys [root env]} (setup!)
        registry (ticket-id (:out (h/run-tik! env "new" "identity-registry"
                                              "--title" "identity registry")))
        _ (is registry "the registry ticket should mint")
        ;; the job's ephemeral key: generated here, never stored anywhere
        ci-key (keygen! root "ci_key")
        token-file (str (io/file root "token.jwt"))
        _ (spit token-file (id-token {:key ci-key}))
        ci-env (as-actor env "ci")
        bound (h/run-tik! ci-env "bridge" "workload"
                          "--registry" registry
                          "--token-file" token-file
                          "--public-key" (str ci-key ".pub")
                          "--actor" "ci")]
    (is (zero? (:exit bound)) (str "binding failed: " (:err bound) (:out bound)))
    (is (str/includes? (:out bound) "bound") (:out bound))

    (testing "the bound key signs a ticket's facts"
      (let [work (ticket-id (:out (h/run-tik! ci-env "new" "identity-registry"
                                              "--title" "signed by the pipeline")))
            set* (h/run-tik! ci-env "set" work "description=built by CI" "--actor" "ci")
            _ (h/sshsig! root work ci-key)]
        (is (zero? (:exit set*)) (str (:err set*) (:out set*)))

        (testing "and verify accepts them through the binding alone"
          (let [v (h/run-tik! env "verify" work)]
            (is (zero? (:exit v))
                (str "verify should accept a rung-2 key:\n" (:out v) (:err v)))
            (is (re-find #"signed by ci\n" (:out v))
                (str "expected an L1 line crediting ci's bound key:\n" (:out v)))))))

    (testing "without the pinned keys the same signature is unverifiable"
      (let [pinned (trust/jwks-file root issuer)
            saved (slurp pinned)]
        (.delete pinned)
        (let [work (ticket-id (:out (h/run-tik! ci-env "new" "identity-registry"
                                                "--title" "unpinnable")))]
          (h/run-tik! ci-env "set" work "description=x" "--actor" "ci")
          (h/sshsig! root work ci-key)
          (let [v (h/run-tik! env "verify" work)]
            (is (not (re-find #"(?m)^ok .*signed by ci$" (:out v)))
                "an unverifiable binding must grant nothing")))
        (spit pinned saved)))))

(deftest a-binding-verify-would-refuse-is-never-written
  (testing "an unpinned issuer is refused at mint time, not months later"
    (let [{:keys [root env]} (setup!)
          registry (ticket-id (:out (h/run-tik! env "new" "identity-registry"
                                                "--title" "identity registry")))
          _ (.delete (trust/jwks-file root issuer))
          ci-key (keygen! root "ci_key")
          token-file (str (io/file root "token.jwt"))
          _ (spit token-file (id-token {:key ci-key}))
          r (h/run-tik! (as-actor env "ci")
                        "bridge" "workload" "--registry" registry
                        "--token-file" token-file
                        "--public-key" (str ci-key ".pub") "--actor" "ci")]
      (is (pos? (:exit r)))
      (is (str/includes? (str (:err r) (:out r)) "no-pinned-jwks")
          (str (:err r) (:out r)))
      (is (str/includes? (str (:err r) (:out r)) "tik bridge jwks")
          "the refusal should say how to fix it"))))

(deftest an-expired-token-cannot-bind
  (let [{:keys [root env]} (setup!)
        registry (ticket-id (:out (h/run-tik! env "new" "identity-registry"
                                              "--title" "identity registry")))
        ci-key (keygen! root "ci_key")
        token-file (str (io/file root "token.jwt"))
        old (let [t (- (.getEpochSecond (Instant/now)) 100000)
                  payload (str "{\"iss\":\"" issuer "\",\"sub\":\"" subject "\","
                               "\"iat\":" t ",\"exp\":" (+ t 300) "}")
                  h (b64url (.getBytes "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}" "UTF-8"))
                  p (b64url (.getBytes payload "UTF-8"))
                  si (str h "." p)
                  s (doto (Signature/getInstance "SHA256withRSA")
                      (.initSign (.getPrivate ^java.security.KeyPair @idp))
                      (.update (.getBytes si "US-ASCII")))]
              (str si "." (b64url (.sign s))))
        _ (spit token-file old)
        r (h/run-tik! (as-actor env "ci")
                      "bridge" "workload" "--registry" registry
                      "--token-file" token-file
                      "--public-key" (str ci-key ".pub") "--actor" "ci")]
    (is (pos? (:exit r)))
    (is (str/includes? (str (:err r) (:out r)) "token-not-live")
        (str (:err r) (:out r)))))

(defn- bind!
  "Run `tik bridge workload` for `actor` with `token`, or with the token
  `token` returns for the key path it is given; returns the result and the
  key it bound."
  [{:keys [root env]} registry actor token]
  (let [ci-key (keygen! root (str actor "_key"))
        token-file (str (io/file root (str actor ".jwt")))]
    (spit token-file (if (fn? token) (token ci-key) token))
    {:key ci-key
     :env (as-actor env actor)
     :result (h/run-tik! (as-actor env actor)
                         "bridge" "workload" "--registry" registry
                         "--token-file" token-file
                         "--public-key" (str ci-key ".pub") "--actor" actor)}))

(deftest a-token-from-another-repository-cannot-bind-ci-under-a-policy
  (let [{:keys [root env] :as st} (setup!)
        _ (spit (io/file root "oidc.edn")
                (pr-str {:audience "tik"
                         :bindings {"ci" [{:issuer issuer :subject subject}]}}))
        registry (ticket-id (:out (h/run-tik! env "new" "identity-registry"
                                              "--title" "identity registry")))]
    (testing "a genuine token from the same issuer, about somebody else"
      (let [{r :result} (bind! st registry "ci"
                               #(id-token {:sub "repo:attacker/evil:ref:refs/heads/main" :key %}))
            out (str (:err r) (:out r))]
        (is (pos? (:exit r)) out)
        (is (str/includes? out "actor-not-permitted") out)
        (is (str/includes? out ":bindings") "the refusal says where the policy lives")))
    (testing "the subject the policy names binds, and says nothing about a policy"
      (let [{r :result} (bind! st registry "ci" #(id-token {:key %}))]
        (is (zero? (:exit r)) (str (:err r) (:out r)))
        (is (not (str/includes? (str (:err r)) "no :bindings policy")))))))

(deftest a-store-without-a-policy-is-told-at-bind-time
  (let [{:keys [env] :as st} (setup!)
        registry (ticket-id (:out (h/run-tik! env "new" "identity-registry"
                                              "--title" "identity registry")))
        {r :result} (bind! st registry "ci" #(id-token {:key %}))]
    (is (zero? (:exit r)) (str (:err r) (:out r)))
    (is (str/includes? (str (:err r)) "no :bindings policy") (:err r))))

(deftest a-bound-key-signing-after-its-token-expired-fails-verify
  ;; The token expired 45s ago: inside the 60s leeway, so the binding is
  ;; written, and the window closes 15s from now. An event signed after
  ;; that is a signature by a key nobody vouches for any more.
  (let [{:keys [root env] :as st} (setup!)
        registry (ticket-id (:out (h/run-tik! env "new" "identity-registry"
                                              "--title" "identity registry")))
        now (.getEpochSecond (Instant/now))
        closes (+ now 15)
        {r :result ci-env :env ci-key :key} (bind! st registry "ci"
                                                   #(id-token {:iat (- now 400) :exp (- now 45) :key %}))]
    (is (zero? (:exit r)) (str (:err r) (:out r)))
    (let [inside (ticket-id (:out (h/run-tik! ci-env "new" "identity-registry"
                                              "--title" "inside the window")))
          _ (h/sshsig! root inside ci-key)]
      (Thread/sleep (long (* 1000 (+ 2 (- closes (.getEpochSecond (Instant/now)))))))
      (let [late (ticket-id (:out (h/run-tik! ci-env "new" "identity-registry"
                                              "--title" "after the window")))
            _ (h/sshsig! root late ci-key)
            composites (filter #(str/includes? (.getName ^java.io.File %) ".csig.")
                               (.listFiles (h/events-dir root late)))]
        (testing "a composite signature by the same actor alone credits the event signed after it"
          (let [v (h/run-tik! env "verify" late)]
            (is (zero? (:exit v)) (str (:out v) (:err v)))
            (is (str/includes? (:out v) "classical signature not judged") (:out v))))
        (is (seq composites))
        (run! io/delete-file composites)
        (testing "the event signed while the token was live verifies"
          (let [v (h/run-tik! env "verify" inside)]
            (is (zero? (:exit v)) (str (:out v) (:err v)))))
        (testing "the event only the expired key signed does not"
          (let [v (h/run-tik! env "verify" late)]
            (is (pos? (:exit v)) (str (:out v) (:err v)))
            (is (str/includes? (:out v) "FAIL") (:out v))))))))

(deftest a-reader-applies-their-own-policy-to-a-bundled-binding
  (let [{:keys [root env]} (setup!)
        registry (ticket-id (:out (h/run-tik! env "new" "identity-registry"
                                              "--title" "identity registry")))
        ci-key (keygen! root "ci_key")
        token-file (str (io/file root "token.jwt"))
        _ (spit token-file (id-token {:key ci-key}))
        ci-env (as-actor env "ci")
        _ (h/run-tik! ci-env "bridge" "workload" "--registry" registry
                      "--token-file" token-file "--public-key" (str ci-key ".pub")
                      "--actor" "ci")
        work (ticket-id (:out (h/run-tik! ci-env "new" "identity-registry"
                                          "--title" "signed by the pipeline")))
        _ (h/run-tik! ci-env "set" work "description=built by CI" "--actor" "ci")
        _ (h/sshsig! root work ci-key)
        tgz (str (io/file root "evidence.tgz"))
        _ (h/run-tik! env "bundle" work "--out" tgz)
        ;; the reader's own directory: their policy, and the issuer keys
        ;; THEY pinned, beside it the way a store root holds both
        reader! (fn [n sub jwks]
                  (let [dir (io/file root n)
                        f (io/file dir "oidc.edn")
                        k (trust/jwks-file dir issuer)]
                    (io/make-parents k)
                    (when jwks (spit k jwks))
                    (spit f (pr-str {:bindings {"ci" [{:issuer issuer :subject sub}]}}))
                    (str f)))
        rederive (fn [policy] (h/run-tik! env "rederive" tgz "--expect-bindings" policy))]
    (testing "the subject the reader names, under the key the reader pinned"
      (let [r (rederive (reader! "ours" subject (idp-jwks)))]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (:out r) "which your policy permits") (:out r))))
    (testing "a subject the reader does not name fails the gate"
      (let [r (rederive (reader! "dev" "repo:metio/tik:ref:refs/heads/dev" (idp-jwks)))]
        (is (= 1 (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (:out r) "does not permit") (:out r))))
    (testing "an issuer key the reader did not pin fails the gate"
      ;; the bundle ships the key that signed the token; a supplier who
      ;; made that key up would pass every check that trusts the bundle's
      (let [r (rederive (reader! "other-key" subject (other-jwks)))]
        (is (= 1 (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (:out r) "signed the token") (:out r))))
    (testing "no keys pinned for the issuer fails the gate"
      (let [r (rederive (reader! "no-keys" subject nil))]
        (is (= 1 (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (:out r) "pinned no keys") (:out r))))))

(deftest an-issuer-reusing-a-kid-keeps-both-keys-verifying
  (let [{:keys [root env]} (setup!)
        registry (ticket-id (:out (h/run-tik! env "new" "identity-registry"
                                              "--title" "identity registry")))
        bind! (fn [actor token]
                (let [k (keygen! root (str actor "_key"))
                      tf (str (io/file root (str actor ".jwt")))]
                  (spit tf (token k))
                  (h/run-tik! (as-actor env actor)
                              "bridge" "workload" "--registry" registry
                              "--token-file" tf "--public-key" (str k ".pub")
                              "--actor" actor)
                  (assoc (as-actor env actor) :key k)))
        ;; yesterday's binding, under the key pinned in setup!
        old-env (bind! "ci" #(id-token {:key %}))
        rotated (.generateKeyPair (doto (KeyPairGenerator/getInstance "RSA")
                                    (.initialize 2048)))
        new-jwks (str (io/file root "new-jwks.json"))
        _ (spit new-jwks (other-jwks rotated))
        repin (h/run-tik! env "bridge" "jwks" "--issuer" issuer "--jwks" new-jwks)
        new-env (bind! "ci-next" #(id-token {:pair rotated :key %}))
        work (ticket-id (:out (h/run-tik! old-env "new" "identity-registry"
                                          "--title" "signed by both")))]
    (h/run-tik! old-env "set" work "description=old" "--actor" "ci")
    (h/run-tik! new-env "set" work "summary=new" "--actor" "ci-next")
    (h/sshsig! root work (:key old-env) "ci")
    (h/sshsig! root work (:key new-env) "ci-next")
    (testing "the re-pin warns and keeps both keys"
      (is (zero? (:exit repin)) (str (:out repin) (:err repin)))
      (is (str/includes? (:err repin) "different key material under kid k1") (:err repin))
      (is (= 2 (count (re-seq #"\"kid\"" (slurp (trust/jwks-file root issuer)))))))
    (testing "verify credits both bound keys"
      (let [v (h/run-tik! env "verify" work)]
        (is (zero? (:exit v)) (str (:out v) (:err v)))
        (is (re-find #"signed by ci\n" (:out v)) (:out v))
        (is (re-find #"signed by ci-next\n" (:out v)) (:out v))))
    (testing "a bundle carries both keys and its verify.sh checks both bindings"
      (let [tgz (io/file root "evidence.tgz")
            dest (h/temp-dir! "tik-rotated-bundle")]
        (h/run-tik! env "bundle" work "--out" (str tgz))
        (sh/sh "tar" "xzf" (str tgz) "-C" (str dest))
        (is (= 2 (count (.listFiles (io/file dest "identity" "keys")))))
        (let [r (sh/sh "sh" "./verify.sh" :dir (str dest))]
          (is (zero? (:exit r)) (str (:out r) (:err r)))
          (is (str/includes? (:out r) "ci is bound") (:out r))
          (is (str/includes? (:out r) "ci-next is bound") (:out r)))
        (let [r (h/run-tik! env "rederive" (str tgz))]
          (is (zero? (:exit r)) (str (:out r) (:err r))))))))

(deftest the-bundle-script-checks-what-a-binding-claims
  (let [{:keys [root env]} (setup!)
        registry (ticket-id (:out (h/run-tik! env "new" "identity-registry" "--title" "registry")))
        ci-key (keygen! root "ci_key")
        token-file (str (io/file root "token.jwt"))
        _ (spit token-file (id-token {:key ci-key}))
        ci-env (as-actor env "ci")
        _ (h/run-tik! ci-env "bridge" "workload" "--registry" registry "--token-file" token-file
                      "--public-key" (str ci-key ".pub") "--actor" "ci")
        work (ticket-id (:out (h/run-tik! ci-env "new" "identity-registry" "--title" "w")))
        _ (h/run-tik! ci-env "set" work "description=x" "--actor" "ci")
        _ (h/sshsig! root work ci-key)
        tgz (io/file root "evidence.tgz")
        _ (h/run-tik! env "bundle" work "--out" (str tgz))
        unpacked (fn [edit]
                   (let [dest (h/temp-dir! "tik-binding-bundle")]
                     (sh/sh "tar" "xzf" (str tgz) "-C" (str dest))
                     (doseq [^java.io.File f (.listFiles (io/file dest "identity"))
                             :when (str/ends-with? (.getName f) ".edn")]
                       (spit f (edit (slurp f))))
                     (:out (sh/sh "sh" "./verify.sh" :dir (str dest)))))]
    (testing "an honest binding is credited"
      (is (str/includes? (unpacked identity) "ci is bound") (unpacked identity)))
    (testing "a binding written after its token expired is not"
      (let [out (unpacked #(str/replace % #":event/at #inst \"\d{4}" ":event/at #inst \"2099"))]
        (is (re-find #"FAIL .*not live" out) out)
        (is (not (str/includes? out "ci is bound")) out)))
    (testing "a binding whose token names another key is not"
      (let [out (unpacked #(str/replace % #":identity/public-key \"[^\"]*\""
                                        ":identity/public-key \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther\""))]
        (is (re-find #"FAIL .*does not name the key" out) out)
        (is (not (str/includes? out "ci is bound")) out)))
    (testing "a binding naming another subject is not"
      (let [out (unpacked #(str/replace % (str ":identity/subject \"" subject "\"")
                                        ":identity/subject \"repo:other/x:ref:refs/heads/main\""))]
        (is (re-find #"FAIL .*subject" out) out)
        (is (not (str/includes? out "ci is bound")) out)))))

(deftest a-token-that-names-no-key-is-refused-at-bind-time
  (let [{:keys [env] :as st} (setup!)
        registry (ticket-id (:out (h/run-tik! env "new" "identity-registry"
                                              "--title" "identity registry")))
        {r :result} (bind! st registry "ci" (id-token))
        out (str (:err r) (:out r))]
    (is (pos? (:exit r)) out)
    (is (str/includes? out "key-not-committed") out)
    (is (str/includes? out "tik#tik-key-") "the refusal names the audience to request")))

(deftest a-composite-key-a-workload-binds-earns-derivation-credit
  ;; the release job's shape: actors registers nobody for `ci-bound`, the
  ;; job generates a composite key, binds it with its token, and the
  ;; tickets it writes derive through the binding alone
  (let [{:keys [root env]} (setup!)
        registry (ticket-id (:out (h/run-tik! env "new" "identity-registry"
                                              "--title" "identity registry")))
        ;; generated outside the harness, which registers its own keys in
        ;; `actors` for whoever writes with them
        {:keys [file public-key]} (ck/generate! (str (io/file root "ci_composite")))
        pub (str file ".pub")
        _ (spit pub (str (ck/public-key-line public-key) "\n"))
        token-file (str (io/file root "ci-bound.jwt"))
        _ (spit token-file (id-token {:key file}))
        ci-env (assoc env :actor "ci-bound" :env {"TIK_KEY" file})
        bound (h/run-tik! ci-env "bridge" "workload" "--registry" registry
                          "--token-file" token-file "--public-key" pub
                          "--actor" "ci-bound")]
    (is (zero? (:exit bound)) (str "binding failed: " (:err bound) (:out bound)))
    (is (not (str/includes? (slurp (io/file root "actors")) "ci-bound"))
        "the key must reach credit through the binding, not through actors")
    (let [work (ticket-id (:out (h/run-tik! ci-env "new" "identity-registry"
                                            "--title" "recorded by the pipeline")))
          set* (h/run-tik! ci-env "set" work "description=\"built by CI\"")
          st (h/run-tik! env "status" work)]
      (is work)
      (is (zero? (:exit set*)) (str (:err set*) (:out set*)))
      (is (not (str/includes? (str (:out st) (:err st)) "derives nothing"))
          (str (:out st) (:err st)))
      (testing "and the same key signing after its token expired earns nothing"
        (spit (trust/jwks-file root issuer) (other-jwks))
        (let [st (h/run-tik! env "status" work)]
          (is (str/includes? (str (:out st) (:err st)) "derives nothing")
              (str (:out st) (:err st))))))))
