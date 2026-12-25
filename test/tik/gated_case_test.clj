;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.gated-case-test
  "Gated process tests: the steps of the actors a gate names are judged as
  store admission judges a gated actor's writes, and [:refused step]
  asserts a refusal. Every refusal is paired with the same steps passing
  where they should, so a gate that refuses everything fails here too."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.admit :as admit]
            [tik.cli-core :as core]
            [tik.compose :as compose]
            [tik.design :as design]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.process :as process]
            [tik.store.protocol :as store]))

(def ^:private revise
  "A revise stage that waits on an intent only the stage before it reads,
  so the frontier never offers the rewrite."
  {:process/id :revise :process/version 1 :process/guard-vocab 2
   :lint {:runbooks :off}
   :process/roles {:architect {:members ["ada"]} :verifier {:members ["vic"]}}
   :process/facts {[:intent] :string [:verdict] [:enum :accept :revise]}
   :process/stages
   [{:stage/id :requested :guards [[:signed-by :architect [:intent]]]}
    {:stage/id :revise-requested :after [:requested] :waits-on :architect
     :guards [[:fact= [:verdict] :revise] [:signed-by :verifier [:verdict]]]}
    {:stage/id :accepted :after [:requested]
     :guards [[:fact= [:verdict] :accept] [:signed-by :verifier [:verdict]]]}]})

(def ^:private attested
  "One stage that a fresh :sbom attestation reaches."
  {:process/id :attested :process/version 1 :process/guard-vocab 2
   :lint {:runbooks :off}
   :process/stages [{:stage/id :fresh :guards [[:attested-within :sbom "PT24H"]]}]})

(defn- run
  "`run-case` of `steps` against `proc` under `gate`, with `more` merged
  into the case."
  [proc gate steps & {:as more}]
  (design/run-case proc (process/resolve-roles (:process/roles proc {}) nil)
                   (merge {:case/name "c" :case/steps steps :case/expect {:excludes #{:none}}}
                          more)
                   gate))

(def ^:private ada {:roles [:architect]})

(def ^:private to-revise
  [[:actor "ada"] [:set [:intent] "first"]
   [:actor "vic"] [:set [:verdict] :revise]
   [:actor "ada"] [:set [:intent] "second"]])

(deftest a-stage-that-asks-for-what-nobody-ahead-reads-fails-gated
  (testing "ungated, the stuck stage goes unnoticed"
    (is (empty? (:problems (run revise nil to-revise)))))
  (testing "gated, the case stops at the step production would refuse"
    (let [{:keys [problems events]} (run revise ada to-revise)
          [p & more] problems]
      (is (empty? more))
      (is (str/starts-with? (str p) "step 6 [:set [:intent] \"second\"] by ada is not admitted"))
      (is (re-find #":revise-requested" (str p)) "the current stage is named")
      (is (= 3 (count events)) "the refused write is not applied"))))

(deftest a-gate-judges-the-actors-it-names
  (let [by (fn [actor] [[:actor actor] [:set [:intent] "x"]])]
    (testing "a member's admitted write passes, by role and by name"
      (is (empty? (:problems (run revise ada (by "ada")))))
      (is (empty? (:problems (run revise {:actors ["ada"]} (by "ada"))))))
    (testing "a gated actor outside the role is refused"
      (is (re-find #"by bob is not admitted"
                   (str (first (:problems (run revise {:actors ["bob"]} (by "bob"))))))))
    (testing "an actor the gate does not name writes unjudged"
      (let [r (run revise ada (by "bob"))]
        (is (empty? (:problems r)))
        (is (= 2 (count (:events r))))))
    (testing "a role's members are the resolved ones"
      (let [roles (process/resolve-roles (:process/roles revise)
                                         {:architect {:members ["eve"]}})
            problems #(:problems (design/run-case revise roles
                                                  {:case/name "c" :case/steps (by %)
                                                   :case/expect {:excludes #{:none}}}
                                                  {:roles [:verifier :architect]}))]
        (is (empty? (problems "eve")))
        (is (empty? (problems "ada")) "no longer a member, so not gated")
        (is (seq (problems "vic")))))))

(deftest a-gated-actor-only-sets-and-attests
  (doseq [step [[:retract [:intent]] [:dispute [:intent] "why"] [:attach "log/x"]]
          :let [steps [[:actor "ada"] [:set [:intent] "x"] step]]]
    (testing (pr-str step)
      (is (empty? (:problems (run revise nil steps))))
      (is (re-find #"step 3 .* is not admitted" (str (first (:problems (run revise ada steps))))))))
  (testing "an attestation is judged by its claim"
    (let [attest (fn [claim] [[:actor "ci"] [:attest {:claim claim}]])
          gate {:actors ["ci"]}]
      (is (= #{:fresh} (:reached (run attested gate (attest :sbom)))))
      (is (seq (:problems (run attested gate (attest :other))))))))

(deftest a-refusal-can-be-expected
  (let [refused [:refused [:set [:intent] "x"]]]
    (testing "it holds for a non-member, gated or not, and applies nothing"
      (doseq [gate [nil {:actors ["bob"]}]
              :let [r (run revise gate [[:actor "bob"] refused])]]
        (is (empty? (:problems r)))
        (is (= 1 (count (:events r))))
        (is (= design/test-epoch (:now r)))))
    (testing "it fails when the frontier admits the write"
      (is (= ["step 2 expected [:set [:intent] \"x\"] by ada to be refused, the frontier admits it"]
             (:problems (run revise nil [[:actor "ada"] refused])))))
    (testing "a retraction is refused by rule"
      (is (empty? (:problems (run revise nil [[:actor "ada"] [:set [:intent] "x"]
                                              [:refused [:retract [:intent]]]])))))
    (testing "only a write can be refused"
      (doseq [bad [[:refused] [:refused [:now "+PT1H"]] [:refused refused]
                   [:refused [:set [:intent] "x"] [:set [:intent] "y"]]]]
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #":refused takes one"
                              (with-redefs [core/die #(throw (ex-info (str %) {}))]
                                (run revise nil [bad])))
            (pr-str bad))))))

(deftest a-case-replaces-the-files-gate
  (is (empty? (:problems (run revise ada to-revise :case/gated false))))
  (is (seq (:problems (run revise nil to-revise :case/gated ada))))
  (is (empty? (:problems (run revise ada to-revise :case/gated {:actors ["vic"]})))))

(defn- test-file
  "What `tik test` prints for a file with `spec` merged in, or the message
  it dies with."
  [spec]
  (let [dir (h/temp-dir! "tik-gated")]
    (spit (io/file dir "p.edn") (pr-str revise))
    (spit (io/file dir "p.tests.edn")
          (pr-str (merge {:test/process "p.edn"
                          :test/cases [{:case/name "rewrites" :case/steps to-revise
                                        :case/expect {:includes #{:revise-requested}}}]}
                         spec)))
    (with-redefs [core/die #(throw (ex-info (str %) {:died true}))
                  core/exit! (fn [_])]
      (try (with-out-str (design/cmd-test {:pos [(str (io/file dir "p.tests.edn"))]}))
           (catch clojure.lang.ExceptionInfo e (ex-message e))))))

(deftest the-command-reads-the-gate
  (is (str/includes? (test-file {}) "test: PASS"))
  (let [out (test-file {:test/gated ada})]
    (is (str/includes? out "test: FAIL (1)"))
    (is (str/includes? out "by ada is not admitted")))
  (testing "a malformed gate is refused, in the file and in a case"
    (doseq [[bad why] [[true "not a map"] [{} "names nobody"] [{:actor ["ada"]} "unknown keys"]
                       [{:actors "ada"} ":actors is not"] [{:roles ["architect"]} ":roles is not"]
                       [{:roles [:architekt]} "has no members"]]]
      (is (str/includes? (test-file {:test/gated bad}) why))
      (is (str/includes? (test-file {:test/cases [{:case/name "c" :case/gated bad
                                                   :case/expect {:excludes #{:accepted}}}]})
                         why)))
    (is (str/includes? (test-file {:test/gated false}) "not a map"))))

(deftest the-agent-surface-and-a-gated-test-share-one-judgement
  (let [{:keys [root store]} (h/temp-store!)
        tid (random-uuid)
        now (core/now)
        create (event/create-ticket {:ticket tid :actor "ada" :at now :title "t"
                                     :process :revise
                                     :process-hash (process/process-hash revise)})]
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "revise.edn") (pr-str revise))
    (store/append! store create)
    (h/sign-event! store create)
    (binding [core/*root* (str root)]
      (doseq [actor ["ada" "vic" "bob"]]
        (is (= (admit/admissible-actions tid revise [create] (core/now)
                                         (:process/roles revise) actor)
               (compose/admissible tid actor))
            actor))
      (is (= [[:set [:intent]]] (mapv :action (compose/admissible tid "ada")))))))
