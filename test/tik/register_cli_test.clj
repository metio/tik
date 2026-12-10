;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-cli-test
  "The role register through the CLI (ADR 0039 point 3 and 7): init, pin,
  signed role edits and resolution. Every key here is a throwaway made
  for the test."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.harness :as h]
            [tik.register :as reg]))

(defn- proc
  "A one-role process: :approved needs a signature from `role`, which the
  definition declares with `admits` (nil: no :admits)."
  [role admits]
  (str {:process/id :approval
        :process/version 1
        :process/guard-vocab 2
        :process/roles {role (cond-> {:members []} admits (assoc :admits admits))}
        :process/facts {[:ok] :boolean}
        :process/stages [{:stage/id :open}
                         {:stage/id :approved :after [:open]
                          :guards [[:signed-by role [:ok]]]}]}))

(defn- store!
  "A store with the approval process, keys for seb (the authority to be),
  ana and mallory, and a runner acting as seb with seb's key. Pins go to a
  configuration directory of the test's own."
  ([] (store! :approver nil))
  ([role admits]
   (let [root (h/temp-dir! "tik-register")
         keys (into {} (for [n ["seb" "ana" "mallory" "claude"]]
                         (let [k (io/file root (str n "-key"))]
                           (h/keygen! k)
                           [n (str k)])))
         config (h/temp-dir! "tik-register-config")
         run-as (fn [who & args]
                  (apply h/run-tik! {:root (str root) :actor who
                                     :env {"TIK_KEY" (get keys who)
                                           "XDG_CONFIG_HOME" (str config)}}
                         args))
         write-process! #(let [f (io/file root "processes" "approval.edn")]
                           (io/make-parents f)
                           (spit f (proc role admits)))]
     (write-process!)
     (run-as "seb" "init")
     (write-process!)
     {:root root :keys keys :config config :run-as run-as
      :run (partial run-as "seb")})))

(defn- new-ticket [run]
  (second (re-find #"([0-9a-f]{8}-[0-9a-f-]{27})" (:out (run "new" "approval" "--title" "t")))))

(defn- approved? [run id]
  (boolean (re-find #"stage:[^\n]*approved" (:out (run "status" id)))))

(defn- register-id [root]
  (str/trim (slurp (io/file root "role-register"))))

(defn- ok [{:keys [exit out err] :as r}]
  (is (zero? exit) (str out err))
  r)

;; --------------------------------------------------------------- init

(deftest init-dry-run-writes-nothing
  (let [{:keys [root run]} (store!)
        r (ok (run "register" "init" "--dry-run"))]
    (is (str/includes? (:out r) "dry run"))
    (is (re-find #"SHA256:[A-Za-z0-9+/]{43}" (:out r)))
    (is (not (.exists (io/file root "role-register"))))
    (is (empty? (filter #(.isDirectory ^java.io.File %)
                        (.listFiles (io/file root "tickets")))))))

(deftest init-is-deterministic-in-its-keys
  (let [{:keys [root keys run]} (store!)
        dry (:out (ok (run "register" "init" "--dry-run")))
        _ (ok (run "register" "init"))
        id (register-id root)
        other (store!)
        ;; the same key in another store names the same register
        _ (spit (io/file (:root other) "seb-key") (slurp (get keys "seb")))
        _ (spit (io/file (:root other) "seb-key.pub") (slurp (str (get keys "seb") ".pub")))
        _ (ok ((:run other) "register" "init"))]
    (is (str/includes? dry id) "the dry run names the id init then uses")
    (is (= id (register-id (:root other))))
    (testing "a second init is refused"
      (is (pos? (:exit (run "register" "init")))))))

(deftest init-imports-roles-edn-and-stops-reading-it
  (let [{:keys [root run]} (store!)
        id (new-ticket run)]
    (ok (run "set" id "ok=true"))
    (spit (io/file root "roles.edn") (pr-str {:approver {:members ["seb" "claude"]}}))
    (is (approved? run id) "roles.edn names seb")
    (let [r (ok (run "register" "init"))]
      (is (str/includes? (:err r) "not importing claude")))
    (is (approved? run id) "imported into the register")
    (spit (io/file root "roles.edn") (pr-str {:approver {:members ["ana"]}}))
    (is (approved? run id) "roles.edn is no longer read")
    (is (str/includes? (:out (ok (run "register" "show"))) "role approver: seb"))))

;; ------------------------------------------------------------ edits

(deftest roles-add-without-a-register-points-to-init
  (let [{:keys [root run]} (store!)
        r (run "roles" "add" "approver" "seb")]
    (is (pos? (:exit r)))
    (is (str/includes? (str (:err r) (:out r)) "tik register init"))
    (is (not (.exists (io/file root "roles.edn"))) "the unsigned file is no longer written")))

(deftest a-hire-gains-authority-through-a-signed-edit
  (let [{:keys [root keys run]} (store!)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (ok (run "register" "humans" "add" "ana" (str (get keys "ana") ".pub")))
    (ok (run "set" id "ok=true" "--actor" "ana"))
    (is (not (approved? run id)))
    (ok (run "roles" "add" "approver" "ana"))
    (is (approved? run id) "the cached row does not outlive the register it was derived under")
    (ok (run "roles" "remove" "approver" "ana"))
    (is (not (approved? run id)))
    (is (not (.exists (io/file root "roles.edn"))))))

(deftest roles-add-refuses-what-would-not-count
  (let [{:keys [root keys run run-as]} (store!)]
    (ok (run "register" "init"))
    (ok (run "register" "humans" "add" "ana" (str (get keys "ana") ".pub")))
    (testing "without a key"
      (let [r (h/run-tik! {:root (str root) :actor "seb"} "roles" "add" "approver" "seb")]
        (is (pos? (:exit r)))
        (is (str/includes? (str (:err r) (:out r)) "signed"))))
    (testing "with a key that is no authority"
      (let [r (run-as "ana" "roles" "add" "approver" "ana")]
        (is (pos? (:exit r)))
        (is (str/includes? (str (:err r) (:out r)) "no authority"))))
    (testing "the authority's actor name with another key"
      (let [r (run "roles" "add" "approver" "seb" "--key" (get keys "mallory"))]
        (is (pos? (:exit r)))))
    (testing "an agent into a role no definition declares"
      (let [r (run "roles" "add" "approver" "claude")]
        (is (pos? (:exit r)))
        (is (str/includes? (str (:err r) (:out r)) "not declared human"))))
    (is (not (str/includes? (:out (run "register" "show")) "role approver"))
        "nothing above reached the register")))

(deftest a-humans-only-role-refuses-an-agent
  (let [{:keys [run]} (store! :approver :humans)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (testing "roles add refuses the agent"
      (let [r (run "roles" "add" "approver" "claude")]
        (is (pos? (:exit r)))
        (is (str/includes? (str (:err r) (:out r)) "reserved for humans"))))
    (ok (run "set" id "ok=true" "--actor" "claude"))
    (is (not (approved? run id)))))

(deftest an-anyone-role-admits-an-agent
  (let [{:keys [run]} (store! :approver :anyone)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (ok (run "roles" "add" "approver" "claude"))
    (ok (run "set" id "ok=true" "--actor" "claude"))
    (is (approved? run id))))

(deftest an-agent-signed-into-a-humans-role-by-hand-is-dropped-at-resolution
  (let [{:keys [root run]} (store! :approver :humans)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (let [rid (register-id root)]
      ;; bypass `roles add`: a direct, authority-signed assertion
      (ok (run "set" rid "role.approver.members=[\"claude\" \"seb\"]")))
    (ok (run "set" id "ok=true" "--actor" "claude"))
    (is (not (approved? run id)) "the register counts the edit, resolution drops the agent")))

(deftest an-actors-line-cannot-create-an-authority
  (let [{:keys [root keys run]} (store!)
        id (new-ticket run)]
    (ok (run "register" "init"))
    ;; mallory binds her key to the authority's actor name in actors
    (spit (io/file root "actors")
          (str "seb namespaces=\"tik-*\" " (str/trim (slurp (str (get keys "mallory") ".pub"))) "\n")
          :append true)
    (let [rid (register-id root)]
      (ok (run "set" rid "role.approver.members=[\"mallory\"]" "--key" (get keys "mallory"))))
    (ok (run "set" id "ok=true" "--actor" "mallory"))
    (is (not (approved? run id)))
    (let [show (:out (ok (run "register" "show")))]
      (is (str/includes? show "not counted"))
      (is (not (str/includes? show "role approver: mallory"))))))

(deftest an-unsigned-edit-under-the-authoritys-name-does-not-count
  (let [{:keys [root run]} (store!)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (let [rid (register-id root)]
      (ok (h/run-tik! {:root (str root) :actor "seb"} "set" rid "role.approver.members=[\"ana\"]")))
    (ok (run "set" id "ok=true" "--actor" "ana"))
    (is (not (approved? run id)))))

;; ---------------------------------------------------------- the instant

(deftest at-resolves-membership-as-it-stood
  (let [{:keys [run]} (store!)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (ok (run "set" id "ok=true"))
    (let [before (str (java.time.Instant/now))]
      (Thread/sleep 1100)
      (ok (run "roles" "add" "approver" "seb"))
      (is (approved? run id))
      (is (not (re-find #"stage:[^\n]*approved" (:out (run "status" id "--at" before))))
          "--at reads the register as it stood"))))

;; --------------------------------------------------------------- pin

(deftest a-pin-that-differs-refuses-every-derivation
  (let [{:keys [root config run]} (store!)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (let [r (ok (run "register" "pin"))]
      (is (str/includes? (:out r) "--yes"))
      (is (not (.exists (io/file config "tik" "register-pins.edn")))))
    (ok (run "register" "pin" "--yes"))
    (is (.exists (io/file config "tik" "register-pins.edn")))
    (ok (run "status" id))
    (spit (io/file config "tik" "register-pins.edn")
          (pr-str {(str (.getCanonicalFile (io/file root))) ["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]}))
    (let [r (run "status" id)]
      (is (pos? (:exit r)))
      (is (str/includes? (str (:err r) (:out r)) "differ from the pin")))))

(deftest a-pointer-to-a-missing-register-refuses-rather-than-falls-back
  (let [{:keys [root run]} (store!)
        id (new-ticket run)]
    (spit (io/file root "role-register") (str (reg/register-id ["SHA256:x"]) "\n"))
    (let [r (run "status" id)]
      (is (pos? (:exit r)))
      (is (str/includes? (str (:err r) (:out r)) "role register")))
    (spit (io/file root "role-register") "not a uuid\n")
    (is (pos? (:exit (run "status" id))))))

;; -------------------------------------------------------------- lint

(deftest lint-warns-when-role-kinds-differ-across-the-store
  (let [{:keys [root run]} (store! :approver :anyone)]
    (spit (io/file root "processes" "other.edn")
          (str {:process/id :other :process/version 1
                :process/roles {:approver {:members [] :admits :humans}}
                :process/stages [{:stage/id :a :hint "x"}]}))
    (let [r (run "lint")]
      (is (str/includes? (:out r) "role :approver is declared"))
      (is (str/includes? (:out r) "treats it as :humans")))))
