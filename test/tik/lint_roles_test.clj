;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.lint-roles-test
  "`tik lint <definition>` in a store judges the roles a definition names
  against who the store registers: a role nobody can act for is a warning,
  a role with some unregistered members an info line that stays clean."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.harness :as h]
            [tik.linting :as linting]))

(defn- proc
  "A definition whose stages name :signer in a guard and :waiter only as
  whom they wait on, with `roles` declared."
  [roles]
  {:process/id :p :process/version 1 :lint {:runbooks :off}
   :process/roles roles
   :process/facts {[:x] :string}
   :process/stages [{:stage/id :a :guards [[:or [:fact [:x]] [:signed-by :signer [:x]]]]}
                    {:stage/id :b :after [:a] :waits-on :waiter
                     :guards [[:signed-by :signer [:x]]]}]})

(defn- levels
  "{role level} of the findings, read off the role each message starts with."
  [findings]
  (into {} (for [{:keys [level msg]} findings]
             [(keyword (second (re-find #"^role :(\S+)," msg))) level])))

(deftest a-role-is-judged-by-who-can-act-for-it
  (let [find* (fn [signer & [register]]
                (linting/role-findings (proc {:signer {:members signer}
                                              :waiter {:members ["ada"]}})
                                       register #{"ada" "bob"}))]
    (is (empty? (find* ["ada" "bob"])))
    (let [[f :as fs] (find* ["ada" "ghost"])]
      (is (= {:signer :info} (levels fs)))
      (is (re-find #"ghost" (:msg f)))
      (is (re-find #":a, :b" (:msg f)) "the stages that name the role"))
    (is (= {:signer :warning} (levels (find* ["ghost" "spook"]))))
    (is (= {:signer :warning} (levels (find* []))))
    (testing "the register replaces the definition's members"
      (is (empty? (find* ["ghost"] {:signer {:members ["bob"]}})))
      (is (= {:signer :warning}
             (levels (find* ["ada"] {:signer {:members ["ghost"]}})))))))

(deftest an-undeclared-role-is-a-warning
  (let [fs (linting/role-findings (proc {:signer {:members ["ada"]}}) nil #{"ada"})]
    (is (= {:waiter :warning} (levels fs)) "named by :waits-on alone")
    (is (re-find #"declared in neither" (:msg (first fs)))))
  (is (empty? (linting/role-findings (proc {:signer {:members ["ada"]}})
                                     {:waiter {:members ["ada"]}} #{"ada"}))
      "the register can declare it"))

(deftest actors-are-the-principals-of-every-line
  (is (= #{"seb" "claude" "a" "b"}
         (#'linting/actor-names
          (str "# a comment\n\n"
               "seb namespaces=\"tik-*\" ssh-ed25519 AAAA seb key\n"
               "claude namespaces=\"tik-event\" mldsa87-p384 BBBB\n"
               "  # indented comment\n"
               "a,b ssh-ed25519 CCCC\n")))))

(deftest a-malformed-register-is-a-finding
  (let [f (h/temp-file! "roles" ".edn")
        read* #(do (spit f %) (#'linting/register-for-lint f))]
    (is (= {:register {:r {:members ["ada"]}}} (read* "{:r {:members [\"ada\"]}}")))
    (doseq [bad ["{:r {:members" "{:r [\"ada\"]}" ""]]
      (let [{:keys [problem] :as r} (read* bad)]
        (is (not (contains? r :register)) (pr-str bad))
        (is (= :warning (:level problem)) (pr-str bad))
        (is (str/includes? (:msg problem) (str f)))))
    (io/delete-file f)
    (is (= {:register nil} (#'linting/register-for-lint f)))))

(deftest lint-reads-the-store-it-runs-in
  (let [root (h/temp-dir! "tik-lint-roles")
        outside (h/temp-dir! "tik-lint-outside")
        definition #(let [f (io/file outside "p.edn")]
                      (spit f (pr-str (proc {:signer {:members %} :waiter {:members ["ada"]}})))
                      (str f))
        lint (fn [opts members]
               (h/run-tik! (merge {:actor "ada"} opts) "lint" (definition members)))
        ;; the :waiter role signs nothing, which is the linter's own finding
        clean-proc (fn [members]
                     (let [f (io/file outside "clean.edn")]
                       (spit f (pr-str (update (proc {:signer {:members members}})
                                               :process/stages
                                               (partial mapv #(dissoc % :waits-on)))))
                       (str f)))]
    (.mkdirs (io/file root "tickets"))
    (spit (io/file root "actors") "ada ssh-ed25519 AAAA\n")
    (testing "a role nobody registered can act for: a warning, exit 0"
      (let [r (lint {:root root} ["ghost"])]
        (is (zero? (:exit r)) (:err r))
        (is (re-find #"\[warning\] role :signer.*ghost" (:out r)))
        (is (not (re-find #"(?m)^clean$" (:out r))))))
    (testing "info lines alone are clean"
      (let [r (h/run-tik! {:root root :actor "ada"} "lint" (clean-proc ["ada" "ghost"]))]
        (is (zero? (:exit r)) (:err r))
        (is (re-find #"\[info\] role :signer.*ghost" (:out r)))
        (is (re-find #"(?m)^clean$" (:out r)))))
    (testing "a malformed register is reported in place of the members"
      (spit (io/file root "roles.edn") "{:signer")
      (let [r (lint {:root root} ["ghost"])]
        (is (zero? (:exit r)) (:err r))
        (is (re-find #"\[warning\] malformed role register" (:out r)))
        (is (not (re-find #"role :signer" (:out r))))))
    (testing "outside a store there is nobody to judge against"
      (let [r (lint {:dir (str outside)} ["ghost"])]
        (is (zero? (:exit r)) (:err r))
        (is (not (re-find #"role :signer|role register" (:out r))))))))
