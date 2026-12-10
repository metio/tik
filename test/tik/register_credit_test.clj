;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-credit-test
  "Authenticated credit (ADR 0039 point 6): a fact discharges a
  [:signed-by] guard of a role its definition reserves for humans only
  from an event signed by a key the role register pins for the asserting
  actor. Every key here is a throwaway made for the test."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.event :as event]
            [tik.guard :as guard]
            [tik.harness :as h]
            [tik.reduce :as red]
            [tik.shape :as shape]))

;; ------------------------------------------------------------ the kernel

(def ^:private tid #uuid "018f2f6e-7c1a-7000-8000-00000000c0de")
(def ^:private t0 (java.time.Instant/parse "2026-12-10T10:00:00Z"))

(def ^:private kernel-proc
  {:process/id :approval :process/version 1 :process/guard-vocab 2
   :process/roles {:approver {:members ["seb"] :admits :humans}}
   :process/facts {[:ok] :boolean}
   :process/stages [{:stage/id :open}
                    {:stage/id :approved :after [:open]
                     :guards [[:signed-by :approver [:ok]]]}]})

(defn- kernel-events []
  (let [create (event/create-ticket {:ticket tid :actor "seb" :at t0
                                     :title "t" :process :approval})
        ok (event/assert-fact {:ticket tid :actor "seb" :at (.plusSeconds t0 1)
                               :parents [(:event/id create)]
                               :path [:ok] :value true})]
    [create ok]))

(defn- verdict [roles]
  (let [evs (kernel-events)]
    (guard/eval-guard [:signed-by :approver [:ok]]
                      {:state (red/ticket-state evs) :process kernel-proc
                       :now (.plusSeconds t0 5) :roles roles :reached #{}})))

(deftest a-role-without-authenticated-credits-by-membership
  (is (:satisfied? (verdict {:approver {:members ["seb"]}}))))

(deftest an-authenticated-event-discharges-the-guard
  (let [ok-id (:event/id (second (kernel-events)))]
    (is (:satisfied? (verdict {:approver {:members ["seb"] :authenticated #{ok-id}}})))))

(deftest an-unauthenticated-event-fails-with-its-own-reason
  (let [{:keys [satisfied? reasons]} (verdict {:approver {:members ["seb"] :authenticated #{}}})]
    (is (not satisfied?))
    (is (= {:reason :role/unauthenticated :role :approver :path [:ok] :by "seb"}
           (first reasons)))))

(deftest membership-is-checked-before-authentication
  (is (= :role/unsatisfied
         (:reason (first (:reasons (verdict {:approver {:members ["ana"] :authenticated #{}}})))))))

(deftest the-kernel-refuses-authenticated-that-is-no-set
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"malformed argument"
                        (shape/roles {:approver {:members ["seb"] :authenticated ["x"]}})))
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"malformed argument"
                        (shape/roles {:approver {:members ["seb"] :authenticated (sorted-set "x")}}))))

(deftest fact-status-names-the-asserting-event
  (let [evs (kernel-events)]
    (is (= (:event/id (second evs))
           (:event (red/fact-status (red/ticket-state evs) [:ok]))))))

;; ------------------------------------------------------------ the CLI

(defn- proc [admits]
  (str {:process/id :approval
        :process/version 1
        :process/guard-vocab 2
        :process/roles {:approver (cond-> {:members ["seb"]} admits (assoc :admits admits))}
        :process/facts {[:ok] :boolean}
        :process/stages [{:stage/id :open}
                         {:stage/id :approved :after [:open]
                          :guards [[:signed-by :approver [:ok]]]}]}))

(defn- store!
  "A store with the approval process, keys for seb and mallory, and a
  runner acting as seb with seb's key."
  [admits]
  (let [root (h/temp-dir! "tik-register-credit")
        keys (into {} (for [n ["seb" "mallory"]]
                        (let [k (io/file root (str n "-key"))]
                          (h/keygen! k)
                          [n (str k)])))
        config (h/temp-dir! "tik-register-credit-config")
        run (fn [& args]
              (apply h/run-tik! {:root (str root) :actor "seb"
                                 :env {"TIK_KEY" (get keys "seb")
                                       "XDG_CONFIG_HOME" (str config)}}
                     args))
        write-process! #(let [f (io/file root "processes" "approval.edn")]
                          (io/make-parents f)
                          (spit f (proc admits)))]
    (write-process!)
    (run "init")
    (write-process!)
    {:root root :keys keys :run run}))

(defn- new-ticket [run]
  (second (re-find #"([0-9a-f]{8}-[0-9a-f-]{27})" (:out (run "new" "approval" "--title" "t")))))

(defn- approved? [run id]
  (boolean (re-find #"stage:[^\n]*approved" (:out (run "status" id)))))

(defn- ok [{:keys [exit out err] :as r}]
  (is (zero? exit) (str out err))
  r)

(deftest a-fact-signed-by-the-pinned-key-passes
  (let [{:keys [run]} (store! :humans)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (ok (run "roles" "add" "approver" "seb"))
    (ok (run "set" id "ok=true"))
    (is (approved? run id))))

(deftest an-unsigned-fact-claiming-a-human-fails-the-guard
  (let [{:keys [root run]} (store! :humans)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (ok (run "roles" "add" "approver" "seb"))
    (ok (h/run-tik! {:root (str root) :actor "seb"} "set" id "ok=true"))
    (is (not (approved? run id)))
    (testing "explain names the reason and the fix"
      (let [out (:out (run "explain" id))]
        (is (str/includes? out "pins for them"))))
    (testing "re-asserting it signed with the pinned key discharges it"
      (ok (run "set" id "ok=true"))
      (is (approved? run id)))))

(deftest a-fact-signed-by-an-actors-key-the-register-does-not-pin-fails
  (let [{:keys [root keys run]} (store! :humans)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (ok (run "roles" "add" "approver" "seb"))
    (spit (io/file root "actors")
          (str "seb namespaces=\"tik-*\" " (str/trim (slurp (str (get keys "mallory") ".pub"))) "\n")
          :append true)
    (ok (run "set" id "ok=true" "--key" (get keys "mallory")))
    (is (not (approved? run id)))))

(deftest a-definition-without-admits-derives-as-before
  (let [{:keys [root run]} (store! nil)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (ok (run "roles" "add" "approver" "seb"))
    (ok (h/run-tik! {:root (str root) :actor "seb"} "set" id "ok=true"))
    (is (approved? run id) "membership alone decides")))

(deftest a-store-without-a-register-derives-as-before
  (let [{:keys [root run]} (store! :humans)
        id (new-ticket run)]
    (ok (h/run-tik! {:root (str root) :actor "seb"} "set" id "ok=true"))
    (is (approved? run id) "authentication starts with tik register init")))

(deftest a-signature-added-later-reaches-a-cached-row
  (let [{:keys [root keys run]} (store! :humans)
        id (new-ticket run)]
    (ok (run "register" "init"))
    (ok (run "roles" "add" "approver" "seb"))
    (ok (h/run-tik! {:root (str root) :actor "seb"} "set" id "ok=true"))
    (is (not (approved? run id)))
    (ok (h/run-tik! {:root (str root) :actor "seb" :env {"TIK_KEY" (get keys "seb")}} "sign" id))
    (is (approved? run id))))
