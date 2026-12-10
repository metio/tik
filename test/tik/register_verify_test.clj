;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-verify-test
  "What `tik verify` reports about the role register (ADR 0039 point 7).
  Every key here is a throwaway made for the test."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.harness :as h]
            [tik.register :as reg]))

(defn- store!
  "A store with keys for seb, ana and mallory, and runners acting with
  each one's key. Pins go to a configuration directory of the test's own."
  []
  (let [root (h/temp-dir! "tik-register-verify")
        keys (into {} (for [n ["seb" "ana" "mallory"]]
                        (let [k (io/file root (str n "-key"))]
                          (h/keygen! k)
                          [n (str k)])))
        config (h/temp-dir! "tik-register-verify-config")
        run-as (fn [who & args]
                 (apply h/run-tik! {:root (str root) :actor who
                                    :env {"TIK_KEY" (get keys who)
                                          "XDG_CONFIG_HOME" (str config)}}
                        args))]
    (run-as "seb" "init")
    {:root root :keys keys :config config :run-as run-as
     :run (partial run-as "seb")}))

(defn- register-id [root]
  (str/trim (slurp (io/file root "role-register"))))

(defn- verify [run & args]
  (let [{:keys [exit out err]} (apply run "verify" args)]
    {:pass? (zero? exit) :out (str out err)}))

(defn- ok [{:keys [exit out err] :as r}]
  (is (zero? exit) (str out err))
  r)

(deftest a-store-without-a-register-passes-and-notes-an-unsigned-roles-file
  (let [{:keys [root run]} (store!)]
    (testing "no roles.edn: nothing to say"
      (let [v (verify run)]
        (is (:pass? v) (:out v))
        (is (not (str/includes? (:out v) "role register")))))
    (spit (io/file root "roles.edn") (pr-str {:approver {:members ["seb"]}}))
    (let [v (verify run)]
      (is (:pass? v) (:out v))
      (is (str/includes? (:out v) "the role register is unsigned")))))

(deftest an-unpinned-register-passes-with-a-note-naming-its-roots
  (let [{:keys [run]} (store!)]
    (ok (run "register" "init"))
    (let [v (verify run)]
      (is (:pass? v) (:out v))
      (is (str/includes? (:out v) "is unpinned"))
      (is (re-find #"SHA256:[A-Za-z0-9+/]{43}" (:out v))))))

(deftest a-pinned-register-passes-and-a-wrong-root-fails
  (let [{:keys [root keys run]} (store!)]
    (ok (run "register" "init"))
    (ok (run "register" "pin" "--yes"))
    (let [v (verify run)]
      (is (:pass? v) (:out v))
      (is (not (str/includes? (:out v) "unpinned"))))
    (let [right (str/join "," (reg/roots [{:key (str/trim (slurp (str (get keys "seb") ".pub")))}]))
          v (verify run "--expect-register-root" right)]
      (is (:pass? v) (str right "\n" (:out v))))
    (let [v (verify run "--expect-register-root" "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "not the pinned")))
    (is (.exists (io/file root "role-register")))))

(deftest two-registers-fail-verify
  (let [{:keys [root run run-as]} (store!)]
    (ok (run "register" "init"))
    (let [first-id (register-id root)]
      (io/delete-file (io/file root "role-register"))
      (ok (run-as "ana" "register" "init"))
      (is (not= first-id (register-id root)))
      (let [v (verify run)]
        (is (not (:pass? v)))
        (is (str/includes? (:out v) "2 role-register tickets"))
        (is (str/includes? (:out v) first-id))))))

(deftest a-register-the-marker-does-not-name-fails-verify
  (let [{:keys [root run]} (store!)]
    (ok (run "register" "init"))
    (io/delete-file (io/file root "role-register"))
    (let [v (verify run)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "the role-register file does not name")))))

(deftest a-marker-naming-a-missing-register-fails-verify
  (let [{:keys [root run]} (store!)]
    (spit (io/file root "role-register") (str (reg/register-id ["SHA256:x"]) "\n"))
    (let [v (verify run)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "which this store does not hold")))))

(deftest an-unsigned-edit-under-an-authoritys-name-fails-verify
  (let [{:keys [root run]} (store!)]
    (ok (run "register" "init"))
    (ok (h/run-tik! {:root (str root) :actor "seb"}
                    "set" (register-id root) "role.approver.members=[\"ana\"]"))
    (let [v (verify run)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "claims the authority seb")))))

(deftest an-edit-by-a-non-authority-is-a-note
  (let [{:keys [root run-as run]} (store!)]
    (ok (run "register" "init"))
    (ok (run-as "ana" "set" (register-id root) "role.approver.members=[\"ana\"]"))
    (let [v (verify run)]
      (is (:pass? v) (:out v))
      (is (str/includes? (:out v) "counts for nothing (not-an-authority)")))))

(deftest an-agent-signed-into-a-humans-role-fails-verify
  (let [{:keys [root run]} (store!)]
    (ok (run "register" "init"))
    ;; no definition declares :approver, so it is reserved for humans
    (ok (run "set" (register-id root) "role.approver.members=[\"claude\" \"seb\"]"))
    (let [v (verify run)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "puts claude"))
      (is (str/includes? (:out v) "no definition opens to agents")))))

(deftest roles-edn-beside-a-register-is-noted-as-ignored
  (let [{:keys [root run]} (store!)]
    (ok (run "register" "init"))
    (spit (io/file root "roles.edn") (pr-str {:approver {:members ["mallory"]}}))
    (let [v (verify run)]
      (is (:pass? v) (:out v))
      (is (str/includes? (:out v) "roles.edn is ignored")))))
