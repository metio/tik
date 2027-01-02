;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-credit-test
  "Authenticated credit (ADR 0039 point 6): in a role its definition
  reserves for humans, a fact counts only when a key the role register pins
  for its actor stands behind it."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.admit :as admit]
            [tik.cli-core :as core]
            [tik.composite-key :as ck]
            [tik.credit :as credit]
            [tik.dag :as dag]
            [tik.delegation :as delegation]
            [tik.delegation-fixture :as f]
            [tik.delegation-trust :as delegation-trust]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.guard :as guard]
            [tik.harness :as h]
            [tik.reduce :as red]
            [tik.register-fixture :as rf]
            [tik.role-source :as membership]
            [tik.shape :as shape]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.waiting :as waiting])
  (:import (java.time Instant)))

;; ------------------------------------------------------------ the kernel

(def ^:private tid #uuid "018f2f6e-7c1a-7000-8000-00000000c0de")
(def ^:private t0 (Instant/parse "2026-12-10T10:00:00Z"))

(defn- kernel-events []
  (let [create (event/create-ticket {:ticket tid :actor "seb" :at t0 :title "t" :process :work})]
    [create (event/assert-fact {:ticket tid :actor "seb" :at (.plusSeconds ^Instant t0 1)
                                :parents [(:event/id create)] :path [:ok] :value true})]))

(defn- verdict [roles]
  (guard/eval-guard [:signed-by :maintainer [:ok]]
                    {:state (red/ticket-state (kernel-events)) :process rf/definition
                     :now (.plusSeconds ^Instant t0 5) :roles roles :reached #{}}))

(deftest the-guard-asks-for-an-authenticated-event-where-the-role-says-so
  (let [[_ {id :event/id}] (kernel-events)]
    (is (:satisfied? (verdict {:maintainer {:members ["seb"]}})) "membership alone decides")
    (is (:satisfied? (verdict {:maintainer {:members ["seb"] :authenticated #{id}}})))
    (is (= [{:reason :role/unauthenticated :role :maintainer :path [:ok] :by "seb" :event id}]
           (:reasons (verdict {:maintainer {:members ["seb"] :authenticated #{}}}))))
    (is (= [:role/unsatisfied]
           (map :reason (:reasons (verdict {:maintainer {:members ["ana"] :authenticated #{}}}))))
        "membership is judged first")
    (is (= id (:event (red/fact-status (red/ticket-state (kernel-events)) [:ok]))))))

(deftest authenticated-is-a-plain-set
  (doseq [bad [["x"] (sorted-set "x") nil "x"]]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"malformed argument"
                          (shape/roles {:maintainer {:members ["seb"] :authenticated bad}}))
        (pr-str bad))))

;; ------------------------------------------------------------ each way of credit

(defn- vouched
  "How the event of a store with one fact by seb is credited, and whether
  `authenticated` counts it, when seb's pinned key is `pinned`. `sign` are
  the key files that sign the fact and `trust` what the identity registry
  says of it, a function of the fact."
  [{:keys [pinned sign trust anchored?]}]
  (let [root (str (h/temp-dir! "tik-vouched"))
        s (fstore/file-store root)
        [create fact] (kernel-events)
        bytes (f/bytes-of fact)]
    (.mkdirs (io/file root "tickets"))
    (h/grant-composite! root "seb" "vouch-pinned")
    (h/grant-composite! root "seb" "vouch-other")
    (run! #(store/append! s %) [create fact])
    (doseq [k sign
            :let [{:keys [name signature]} (event-signature/signed k (:event/id fact) bytes)]]
      (store/put-sidecar! s tid name signature))
    (let [ctx (cond-> (assoc (credit/context s root {:registry-events (constantly []) :cache? false})
                             :trust (delay (merge {:delegations [] :manifests {} :bound-at (constantly {})}
                                                  (when trust (trust fact)))))
                anchored? (assoc :judged (atom [{:digest "d" :verdicts {(:event/id fact) [:verified "seb" "k"]}}])))]
      [(get-in (credit/judge ctx s tid [fact]) [:via (:event/id fact)])
       (contains? (:events (credit/authenticated ctx s tid [fact] {"seb" [(rf/fingerprint pinned)]}))
                  (:event/id fact))])))

(defn- key-delegation
  "A trusted delegation of the key form to the key file `throwaway`, signed
  by keys with the `fingerprints`, covering `fact`."
  [throwaway fingerprints fact]
  {:trusted? true :form :key :actor "seb" :problems [] :fingerprints fingerprints
   :public-key (ck/public-key-line (ck/public-key-of throwaway))
   :at t0 :not-after (.plusSeconds ^Instant t0 60)
   :scope #{[tid (first (:event/parents fact))]} :facts #{[:ok]}})

(defn- manifest [fingerprints fact]
  (let [digest (delegation/digest (f/bytes-of fact))]
    {:trusted? true :form :manifest :actor "seb" :problems [] :fingerprints fingerprints
     :events #{digest}}))

(deftest each-way-of-credit-counts-under-a-pinned-key-alone
  (let [pinned (:file (h/composite-key! "vouch-pinned"))
        other (:file (h/composite-key! "vouch-other"))
        throwaway (:file (h/composite-key! "vouch-throwaway"))
        fpr (fn [k] #{(rf/fingerprint k)})
        manifests (fn [& ms] (fn [fact] {:manifests (delegation-trust/manifest-index (map #(manifest % fact) ms))}))
        bound (fn [k] (fn [_] {:bound-at (constantly {(rf/fingerprint k) {:actor "seb" :public-key (ck/public-key-of k)}})}))
        by-key (fn [& fprs] (fn [fact] {:delegations (map #(key-delegation throwaway % fact) fprs)}))]
    (doseq [[what expected given]
            [["actors, the pinned key" [:actors true] {:sign [pinned]}]
             ["actors, another key" [:actors false] {:sign [other]}]
             ["actors, both keys" [:actors true] {:sign [other pinned]}]
             ["a binding of the pinned key" [:binding true] {:sign [throwaway] :trust (bound throwaway) :pinned throwaway}]
             ["a binding of another key" [:binding false] {:sign [throwaway] :trust (bound throwaway)}]
             ["a key delegation the pinned key signed" [:delegation true] {:sign [throwaway] :trust (by-key (fpr pinned))}]
             ["a key delegation another key signed" [:delegation false] {:sign [throwaway] :trust (by-key (fpr other))}]
             ["a key delegation an SSHSIG alone trusts" [:delegation false] {:sign [throwaway] :trust (by-key #{})}]
             ["two key delegations, one by the pinned key" [:delegation true]
              {:sign [throwaway] :trust (by-key (fpr other) (fpr pinned))}]
             ["a manifest the pinned key signed" [:manifest true] {:trust (manifests (fpr pinned))}]
             ["a manifest another key signed" [:manifest false] {:trust (manifests (fpr other))}]
             ["a manifest an SSHSIG alone trusts" [:manifest false] {:trust (manifests #{})}]
             ["two manifests, one by the pinned key" [:manifest true] {:trust (manifests (fpr other) (fpr pinned))}]
             ["signed by another key and named by the pinned one" [:actors true]
              {:sign [other] :trust (manifests (fpr pinned))}]
             ["the migration anchor" [:anchor false] {:anchored? true}]
             ["nothing" [nil false] {}]]]
      (testing what
        (is (= expected (vouched (merge {:pinned pinned} given))))))))

(deftest a-delegation-names-the-composite-keys-that-trust-it
  (let [fx (f/fixture)
        fact (f/fact fx [:category] :billing)
        assessed (fn [e] (first (filter #(= (:event/id e) (:event %))
                                        (delegation-trust/assess (:root fx) (:s fx)
                                                                 (store/events (:s fx) (:registry fx))))))]
    (is (= {:trusted? true :fingerprints #{(rf/fingerprint (h/test-key))}}
           (select-keys (assessed (f/manifest! fx [fact] (h/test-key))) [:trusted? :fingerprints])))
    (is (= {:trusted? true :fingerprints #{}}
           (select-keys (assessed (f/delegate! fx (:seb fx))) [:trusted? :fingerprints]))
        "an SSHSIG trusts it and pins no composite key")))

;; ------------------------------------------------------------ a store

(defn- new-ticket! [fx]
  (str/trim (:out (rf/as-claude fx "new" "work" "--title" "a task"))))

(defn- reached [fx id]
  (set (:reached (edn/read-string (:out (rf/tik fx "status" id "--edn"))))))

(defn- as-seb-with
  "Run `tik args` as seb signing with the key file `k`."
  [fx k & args]
  (apply rf/tik (assoc fx :keys [k]) args))

(deftest a-fact-in-a-humans-role-needs-the-humans-pinned-key
  (let [fx (rf/registered!)
        id (new-ticket! fx)
        unpinned (:file (h/composite-key! "credit-unpinned"))]
    (h/grant-composite! (:root fx) "seb" "credit-unpinned")
    (is (str/includes? (:out (rf/tik fx "whatif" id "ok=true")) ":approved")
        "a hypothesis counts as its author's")
    (is (zero? (:exit (as-seb-with fx unpinned "set" id "ok=true"))))
    (is (not (contains? (reached fx id) :approved)))
    (is (str/includes? (:out (rf/tik fx "explain" id)) "pins for them"))
    (is (str/includes? (:out (rf/tik fx "next" "--actor" "seb")) (subs id 0 8)) "it is seb's turn")
    (is (str/includes? (:out (rf/tik fx "verify" id)) "no key the role register pins for seb stands behind it"))
    (testing "asserted again with the pinned key"
      (is (zero? (:exit (rf/tik fx "set" id "ok=true"))))
      (is (contains? (reached fx id) :approved))
      (is (re-find #"(?s):approved.*verify: PASS" (:out (rf/tik fx "verify" id)))))))

(deftest a-signature-added-later-reaches-a-cached-row
  (let [fx (rf/registered!)
        id (new-ticket! fx)
        unpinned (:file (h/composite-key! "credit-unpinned"))
        s (fstore/file-store (:root fx))
        row #(some (fn [r] (when (= id (str (:id r))) (set (:current r))))
                   (edn/read-string {:default (fn [_ v] v)} (:out (rf/tik fx "ls" "--all" "--edn"))))]
    (h/grant-composite! (:root fx) "seb" "credit-unpinned")
    (as-seb-with fx unpinned "set" id "ok=true")
    (is (not (contains? (row) :approved)))
    (let [fact (last (sort-by :event/at (store/events s (parse-uuid id))))
          {:keys [name signature]} (event-signature/signed (first (:keys fx)) (:event/id fact) (f/bytes-of fact))]
      (store/put-sidecar! s (parse-uuid id) name signature))
    (is (contains? (row) :approved))))

(deftest membership-alone-decides-without-a-register-or-without-admits
  (let [unpinned (:file (h/composite-key! "credit-unpinned"))]
    (testing "roles.edn"
      (let [fx (rf/store!)
            id (new-ticket! fx)]
        (h/grant-composite! (:root fx) "seb" "credit-unpinned")
        (as-seb-with fx unpinned "set" id "ok=true")
        (is (contains? (reached fx id) :approved))))
    (testing "a role open to agents"
      (let [fx (rf/registered!)
            id (new-ticket! fx)]
        (rf/as-claude fx "set" id "done=true")
        (is (contains? (reached fx id) :done))))))

(deftest a-review-is-offered-before-it-is-signed
  (let [fx (rf/registered!)
        id (parse-uuid (new-ticket! fx))]
    (binding [core/*root* (:root fx)]
      (let [{:keys [process events roles]} (core/ticket-ctx (core/the-store) id)]
        (is (= #{} (get-in roles [:maintainer :authenticated])))
        (is (= {:stage :approved :steps [[[:ok] true]]}
               (waiting/plan process events (Instant/now) roles "seb" {[:ok] true})))
        (is (nil? (waiting/plan process events (Instant/now) roles "claude" {[:ok] true})))))))

(deftest the-submit-gate-admits-a-gated-humans-step
  (let [fx (rf/registered!)
        id (parse-uuid (new-ticket! fx))
        s (fstore/file-store (:root fx))
        e (event/assert-fact {:ticket id :actor "seb" :at (Instant/now)
                              :parents (dag/heads (store/events s id)) :path [:ok] :value true})]
    (spit (io/file (:root fx) "write-policy.edn") (pr-str {:default :open :actors {"seb" :gated}}))
    (reset! membership/answers {})
    (binding [core/*root* (:root fx)]
      (is (= [:admitted]
             (map :verdict (:events (admit/admit (assoc (core/admission-ctx {:as "seb"}) :write? true)
                                                 {:events [{:ticket id :id (:event/id e) :bytes (f/bytes-of e)}]
                                                  :sidecars [(let [{:keys [name signature]} (event-signature/signed (first (:keys fx)) (:event/id e) (f/bytes-of e))]
                                                               {:ticket id :name name :bytes signature})]}))))))))

(deftest only-the-facts-a-human-role-must-sign-are-authenticated
  (is (= #{[:ok]} (membership/human-paths rf/definition)))
  (let [fx (rf/registered!)
        id (parse-uuid (new-ticket! fx))
        unpinned (:file (h/composite-key! "credit-unpinned"))
        on-registry? #(binding [core/*root* (:root fx)]
                        (boolean (:credit-registry? (core/ticket-ctx (core/the-store) id))))]
    (h/grant-composite! (:root fx) "seb" "credit-unpinned")
    (as-seb-with fx unpinned "set" (str id) "done=true")
    (is (not (on-registry?)) "no guard asks a human for this fact, so the row stays cacheable")
    (as-seb-with fx unpinned "set" (str id) "ok=true")
    (is (on-registry?) "a delegation may still vouch for this one")))
