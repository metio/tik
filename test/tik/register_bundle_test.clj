;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-bundle-test
  "The role register in an evidence bundle (ADR 0039, landing step 6) and
  under a post-quantum signature policy (step 7). Every key here is a
  throwaway made for the test."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.harness :as h]
            [tik.pq-keys :as keys]))

(defn- proc []
  (str {:process/id :approval
        :process/version 1
        :process/guard-vocab 2
        :process/roles {:approver {:members []}}
        :process/facts {[:ok] :boolean}
        :process/stages [{:stage/id :open}
                         {:stage/id :approved :after [:open]
                          :guards [[:signed-by :approver [:ok]]]}]}))

(defn- store!
  "A store with the approval process and keys for seb and ana. `env`
  adds to every run's environment."
  ([] (store! {}))
  ([env]
   (let [root (h/temp-dir! "tik-register-bundle")
         keys (into {} (for [n ["seb" "ana"]]
                         (let [k (io/file root (str n "-key"))]
                           (h/keygen! k)
                           [n (str k)])))
         config (h/temp-dir! "tik-register-bundle-config")
         base (merge {"XDG_CONFIG_HOME" (str config)} env)
         run-as (fn [who & args]
                  (let [r (apply h/run-tik! {:root (str root) :actor who
                                             :env (assoc base "TIK_KEY" (get keys who))}
                                 args)]
                    (assoc r :all (str (:out r) (:err r)))))
         write-process! #(let [f (io/file root "processes" "approval.edn")]
                           (io/make-parents f)
                           (spit f (proc)))]
     (write-process!)
     (run-as "seb" "init")
     (write-process!)
     ;; the bundle's authorship check reads actors, so both keys are in it
     (doseq [n ["seb" "ana"]]
       (run-as "seb" "actor" "add" n (str (get keys n) ".pub")))
     (h/signs-no-definitions! root)
     {:root root :keys keys :base base :run-as run-as :run (partial run-as "seb")})))

(defn- ok [{:keys [exit all] :as r}]
  (is (zero? exit) all)
  r)

(defn- new-ticket [run]
  (second (re-find #"([0-9a-f]{8}-[0-9a-f-]{27})" (:out (run "new" "approval" "--title" "t")))))

(defn- register-id [root]
  (str/trim (slurp (io/file root "role-register"))))

(defn- roots [{:keys [keys]}]
  (let [f (str (get keys "seb") ".pub")]
    (second (str/split (:out (sh/sh "ssh-keygen" "-l" "-f" f)) #" "))))

(defn- approved-ticket!
  "A register with seb as approver and a ticket seb approved."
  [{:keys [run]}]
  (let [id (new-ticket run)]
    (ok (run "register" "init"))
    (ok (run "roles" "add" "approver" "seb"))
    (ok (run "set" id "ok=true"))
    id))

(defn- bundle! [{:keys [root run]} id]
  (let [out (io/file root (str "ev-" (System/nanoTime) ".tgz"))
        dest (h/temp-dir! "tik-register-bundle-dest")]
    (ok (run "bundle" id "--out" (str out)))
    (sh/sh "tar" "xzf" (str out) "-C" (str dest))
    dest))

(defn- verify-sh [dest & args]
  (let [r (apply sh/sh "sh" "./verify.sh" (concat args [:dir (str dest)]))]
    {:pass? (str/includes? (:out r) "bundle: PASS") :out (str (:out r) (:err r))}))

(defn- rederive [{:keys [run]} dest & args]
  (let [r (apply run "rederive" (str dest) args)]
    {:pass? (zero? (:exit r)) :out (:all r)}))

;; ------------------------------------------------------------ bundles

(deftest a-bundle-carries-the-register-and-both-verifiers-pass-it
  (let [st (store!)
        id (approved-ticket! st)
        dest (bundle! st id)]
    (is (.isDirectory (io/file dest "register" "tickets" (register-id (:root st)) "events")))
    (is (not (.exists (io/file dest "roles.edn"))))
    (let [v (verify-sh dest)]
      (is (:pass? v) (:out v))
      (is (str/includes? (:out v) "genesis is signed by every root"))
      (is (str/includes? (:out v) (roots st))))
    (let [r (rederive st dest)]
      (is (:pass? r) (:out r))
      (is (str/includes? (:out r) ":approved") "membership comes from the bundled register"))))

(deftest the-expected-root-passes-and-a-wrong-one-fails-both-verifiers
  (let [st (store!)
        dest (bundle! st (approved-ticket! st))
        wrong "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
    (is (:pass? (verify-sh dest "--expect-register-root" (roots st))))
    (is (:pass? (rederive st dest "--expect-register-root" (roots st))))
    (let [v (verify-sh dest "--expect-register-root" wrong)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "not the expected")))
    (let [r (rederive st dest "--expect-register-root" wrong)]
      (is (not (:pass? r)))
      (is (str/includes? (:out r) "not the expected")))))

(deftest a-forged-edit-fails-both-verifiers
  (let [st (store!)
        id (approved-ticket! st)]
    (ok (h/run-tik! {:root (str (:root st)) :actor "seb" :env (:base st)}
                    "set" (register-id (:root st)) "role.approver.members=[\"ana\"]"))
    (let [dest (bundle! st id)
          v (verify-sh dest)
          r (rederive st dest)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "claims the authority seb"))
      (is (not (:pass? r)))
      (is (str/includes? (:out r) "claims the authority seb")))))

(deftest an-edit-by-a-non-authority-is-a-note-in-both-verifiers
  (let [st (store!)
        id (approved-ticket! st)]
    (ok ((:run-as st) "ana" "set" (register-id (:root st)) "role.approver.members=[\"ana\"]"))
    (let [dest (bundle! st id)
          v (verify-sh dest)
          r (rederive st dest)]
      (is (:pass? v) (:out v))
      (is (str/includes? (:out v) "counts for nothing"))
      (is (:pass? r) (:out r)))))

(deftest a-missing-genesis-signature-fails-both-verifiers
  (let [st (store!)
        dest (bundle! st (approved-ticket! st))
        evdir (io/file dest "register" "tickets" (register-id (:root st)) "events")
        genesis (some (fn [^java.io.File f]
                        (when (and (str/ends-with? (.getName f) ".edn")
                                   (str/includes? (slurp f) ":fact/path [:register :authorities]"))
                          (str/replace (.getName f) #"\.edn$" "")))
                      (.listFiles evdir))]
    (is genesis)
    (doseq [^java.io.File f (.listFiles evdir)
            :when (str/starts-with? (.getName f) (str genesis ".sig."))]
      (io/delete-file f))
    (let [v (verify-sh dest)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "no genesis signed by every key")))
    (let [r (rederive st dest)]
      (is (not (:pass? r)))
      (is (str/includes? (:out r) "no genesis signed by every root")))))

(deftest a-bundle-with-two-registers-is-refused
  (let [st (store!)
        dest (bundle! st (approved-ticket! st))
        src (io/file dest "register" "tickets" (register-id (:root st)))
        other (io/file dest "register" "tickets" "018f2f6e-7c1a-7000-8000-00000000dead" "events")]
    (.mkdirs other)
    (doseq [^java.io.File f (.listFiles (io/file src "events"))]
      (io/copy f (io/file other (.getName f))))
    (is (not (:pass? (verify-sh dest))))
    (let [r (rederive st dest)]
      (is (not (:pass? r)))
      (is (str/includes? (:out r) "2 register tickets")))))

(deftest a-store-without-a-register-bundles-roles-edn-as-before
  (let [{:keys [root run] :as st} (store!)
        id (new-ticket run)]
    (spit (io/file root "roles.edn") (pr-str {:approver {:members ["seb"]}}))
    (ok (run "set" id "ok=true"))
    (let [dest (bundle! st id)]
      (is (.exists (io/file dest "roles.edn")))
      (is (not (.exists (io/file dest "register"))))
      (is (:pass? (verify-sh dest)))
      (let [r (rederive st dest)]
        (is (:pass? r) (:out r))
        (is (str/includes? (:out r) ":approved"))))))

;; ------------------------------------------------------- post-quantum

(def ^:private past-policy
  "{:require #{:ssh-ed25519 :ml-dsa-65} :from #inst \"2000-01-01T00:00:00Z\"}")

(defn- pq-store!
  "A store under a post-quantum policy where seb holds two ML-DSA-65 keys
  pq-signers grants, and writes with the first."
  []
  (let [k1 (or (keys/openssl-key) (keys/jdk-key))
        k2 (keys/jdk-key)
        dir (h/temp-dir! "tik-register-pq")
        pem1 (doto (io/file dir "pq1.pem") (spit (:pem k1)))
        pem2 (doto (io/file dir "pq2.pem") (spit (:pem k2)))
        st (store! {"TIK_PQ_KEY" (str pem1)})]
    (spit (io/file (:root st) "pq-signers")
          (str "seb namespaces=\"tik-*\" ml-dsa-65 " (:public-key-b64 k1) "\n"
               "seb namespaces=\"tik-*\" ml-dsa-65 " (:public-key-b64 k2) "\n"))
    (spit (io/file (:root st) "signatures.edn") past-policy)
    (assoc st :pem2 (str pem2))))

(deftest under-a-pq-policy-the-genesis-names-the-pq-key-and-signed-edits-count
  (let [{:keys [root run] :as st} (pq-store!)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (is (str/includes? (slurp (some #(when (str/includes? (slurp %) ":register :authorities") %)
                                    (filter #(str/ends-with? (.getName ^java.io.File %) ".edn")
                                            (.listFiles (io/file root "tickets" (register-id root) "events")))))
                       ":pq-key"))
    (ok (run "roles" "add" "approver" "seb"))
    (ok (run "set" id "ok=true"))
    (is (re-find #"stage:[^\n]*approved" (:out (run "status" id))))
    (is (not (str/includes? (:all (run "register" "show")) "not counted")) "nothing failed to count")
    (testing "verify passes"
      (is (str/includes? (:all (run "verify")) "verify: PASS")))
    (testing "the bundle passes rederive"
      (is (:pass? (rederive st (bundle! st id)))))))

(deftest under-a-pq-policy-an-edit-without-the-authoritys-pq-signature-does-not-count
  (let [{:keys [root keys base pem2 run]} (pq-store!)]
    (ok (run "register" "init"))
    (testing "missing sidecar after :from"
      ;; written without TIK_PQ_KEY, so only the SSH signature exists;
      ;; the store's own write policy is not what the register relies on
      (h/run-tik! {:root (str root) :actor "seb"
                   :env (-> base (dissoc "TIK_PQ_KEY") (assoc "TIK_KEY" (get keys "seb")))}
                  "set" (register-id root) "role.approver.members=[\"seb\"]")
      (is (not (str/includes? (:all (run "register" "show")) "role approver: seb"))))
    (testing "a sidecar by a key that is not the authority's"
      (ok (h/run-tik! {:root (str root) :actor "seb"
                       :env (assoc base "TIK_KEY" (get keys "seb") "TIK_PQ_KEY" pem2)}
                      "set" (register-id root) "role.approver.members=[\"seb\"]"))
      (let [show (:all (run "register" "show"))]
        (is (not (str/includes? show "role approver: seb")))
        (is (str/includes? show "post-quantum-missing"))))))
