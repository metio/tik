;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.digest-delegation-test
  "Events a delegation names by digest (ADR 0068), through every reader of
  a store and every way into one: derivation credits them, `tik verify`
  passes them, the lenses do not call them unsigned, the migration anchor
  counts them as covered, and admission and import take them only once the
  store holds the trusted delegation."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.admit :as admit]
            [tik.cli-core :as core]
            [tik.credit :as credit]
            [tik.delegation-fixture :as f]
            [tik.harness :as h]
            [tik.migrate :as migrate]
            [tik.store-watch :as store-watch]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.verify :as verify]))

(defn- tik [{:keys [root]} & args]
  (apply h/run-tik! {:root root :actor "seb"} args))

(defn- triaging-fixture
  "The fixture in whose store seb is a triager."
  []
  (let [fx (f/fixture)]
    (spit (io/file (:root fx) "roles.edn") "{:triager {:members [\"seb\"]}}\n")
    fx))

(defn- triage
  "The two chained facts that reach :triaged on the fixture's ticket."
  [fx]
  (let [a (f/fact fx [:category] :billing)]
    [a (f/fact fx [:severity] :high :after a)]))

(defn- judged
  "What the store credits of the fixture's ticket, its trust read afresh."
  [{:keys [root s ticket]}]
  (credit/forget!)
  (h/with-cli-root root #(core/credit-ticket s ticket (store/events s ticket))))

(defn- credited?
  "Whether the store credits `e`, and how."
  [fx e]
  (let [{:keys [credited via]} (judged fx)]
    (when (some #(= (:event/id e) (:event/id %)) credited) (via (:event/id e)))))

(defn- append-all! [{:keys [s]} events]
  (run! #(store/append! s %) events))

;; ------------------------------------------------------------ derivation

(deftest an-event-a-trusted-delegation-names-is-credited
  (let [fx (triaging-fixture)
        events (triage fx)]
    (append-all! fx events)
    (is (= [nil nil] (mapv #(credited? fx %) events)) "nothing covers them yet")
    (is (:registry? (judged fx)) "a delegation may still arrive")
    (is (not (str/includes? (:out (tik fx "status" (:ticket fx))) "stage:   triaged")))
    (f/manifest! fx events (h/test-key))
    (is (= [:manifest :manifest] (mapv #(credited? fx %) events)))
    (is (:registry? (judged fx)))
    (is (str/includes? (:out (tik fx "status" (:ticket fx))) "stage:   triaged"))))

(deftest a-delegation-credits-nothing-it-does-not-name-exactly
  (testing "an event of the same facts at another instant"
    (let [fx (f/fixture)
          a (f/fact fx [:category] :billing)
          b (do (Thread/sleep 2) (f/fact fx [:category] :billing))]
      (f/manifest! fx [a] (h/test-key))
      (append-all! fx [b])
      (is (not= (:event/id a) (:event/id b)))
      (is (nil? (credited? fx b)))))
  (testing "an event of another actor"
    (let [fx (f/fixture)
          e (f/fact fx [:category] :billing :actor "eve")]
      (f/manifest! fx [e] (h/test-key))
      (append-all! fx [e])
      (is (nil? (credited? fx e)))))
  (testing "stored bytes that are not the named event's"
    (let [fx (f/fixture)
          e (f/fact fx [:category] :billing)]
      (f/manifest! fx [e] (h/test-key))
      (append-all! fx [e])
      (spit (io/file (h/events-dir (:root fx) (:ticket fx)) (str (:event/id e) ".edn")) " " :append true)
      (is (nil? (credited? fx e))))))

(deftest an-untrusted-delegation-credits-nothing
  (doseq [[why touch? signer] [["unsigned" false (constantly nil)]
                               ["signed by a key actors does not register" false
                                #(:file (h/composite-key! "stranger"))]
                               ["untouched where a touch is required" true h/test-key]]]
    (testing why
      (let [fx (f/fixture)
            e (f/fact fx [:category] :billing)]
        (when touch? (spit (io/file (:root fx) "oidc.edn") "{:delegation {:require-touch true}}"))
        (f/manifest! fx [e] (signer))
        (append-all! fx [e])
        (is (nil? (credited? fx e)))
        (is (str/includes? (:out (tik fx "verify" (:ticket fx))) "1 event(s) unsigned"))))))

;; ------------------------------------------------------------ the readers

(deftest verify-and-the-lenses-know-a-named-event
  (let [fx (f/fixture)
        events (triage fx)
        {:keys [root s ticket]} fx
        unsigned (fn [] (:out (tik fx "ls" "--where" "unsigned" "--all")))
        watched (fn [] (h/with-cli-root root
                         #(store-watch/verify s ticket (store/events s ticket) #{})))
        linted (fn [] (:out (tik fx "lint")))
        short (subs (str ticket) 0 8)]
    (append-all! fx events)
    (testing "before the delegation they are unsigned"
      (is (= {:ok? false :why "2 new event(s) carry no signature"} (watched))))
    (let [d (f/manifest! fx events (h/test-key))
          v (tik fx "verify" ticket)]
      (testing "verify names the delegation of each and counts none as unsigned"
        (is (zero? (:exit v)) (:out v))
        (is (= 2 (count (re-seq (re-pattern (str "by seb, named by delegation "
                                                 (subs (:event/id d) 0 15)))
                                (:out v))))
            (:out v))
        (is (not (str/includes? (:out v) "event(s) unsigned")) (:out v)))
      (testing "the check names its scheme"
        (let [items (h/with-cli-root root
                      #(verify/ticket-ladder
                        {:root root :store s :id ticket :registry-events (core/registry-events s)
                         :load-process core/load-pinned-process
                         :roles-for (fn [proc _] (core/roles-for proc)) :now core/now}))]
          (is (= [[:delegated (:event/id d)] [:delegated (:event/id d)]]
                 (for [i items :when (= :manifest (:scheme i))] [(:verdict i) (:delegation i)])))))
      (testing "no lens calls them unsigned"
        (is (not (str/includes? (linted) "unsigned")) (linted))
        (is (not (str/includes? (unsigned) short)) (unsigned))
        (is (= {:ok? true} (watched)))))))

(deftest the-migration-anchor-counts-a-named-event-as-covered
  (let [{:keys [root s ticket] :as fx} (f/fixture)
        [a b :as events] (triage fx)
        verdicts (fn [] (migrate/ticket-verdicts
                         (verify/trust (str root) s (into [] (mapcat second) (verify/registry-tickets s)))
                         s ticket (store/events s ticket)))]
    (append-all! fx events)
    (f/manifest! fx [a] (h/test-key))
    (is (contains? (:covered (verdicts)) (:event/id a)))
    (is (= {(:event/id b) {:verdict :unsigned}} (:verdicts (verdicts))))))

;; ------------------------------------------------------------ admission

(defn- entry [e]
  {:ticket (:event/ticket e) :id (:event/id e) :bytes (f/bytes-of e)})

(defn- write-verdicts
  "The gate's verdict on a write of `events` and `sidecars` into the
  fixture's store: [[verdict step detail] …]."
  [{:keys [root]} events sidecars]
  (h/with-cli-root root
    #(mapv (juxt :verdict :step :detail)
           (:events (admit/admit (assoc (core/admission-ctx {:as "seb"}) :write? true)
                                 {:events (mapv entry events) :sidecars sidecars})))))

(defn- refused-first?
  "Whether `verdict` is a step 3 refusal that says to send the delegation
  first."
  [[verdict step detail]]
  (and (= :refused verdict) (= "3" (str step))
       (str/includes? detail "send the delegation first")))

(deftest a-write-without-a-signature-needs-a-stored-delegation
  (testing "a stored, trusted delegation admits the events it names"
    (let [fx (f/fixture)
          events (triage fx)]
      (f/manifest! fx events (h/test-key))
      (is (= [[:admitted nil nil] [:admitted nil nil]] (write-verdicts fx events [])))))
  (testing "no delegation"
    (let [fx (f/fixture)
          e (f/fact fx [:category] :billing)]
      (is (every? refused-first? (write-verdicts fx [e] [])))))
  (testing "an untrusted one"
    (let [fx (f/fixture)
          e (f/fact fx [:category] :billing)]
      (f/manifest! fx [e] nil)
      (is (every? refused-first? (write-verdicts fx [e] [])))))
  (testing "one that only the same batch carries"
    (let [fx (f/fixture)
          elsewhere (update fx :s (fn [_] (fstore/file-store (str (h/temp-dir! "tik-elsewhere")))))
          e (f/fact fx [:category] :billing)
          d (f/manifest! elsewhere [e] (h/test-key))
          sidecars (for [n (store/sidecar-names (:s elsewhere) (:registry fx))]
                     {:ticket (:registry fx) :name n
                      :bytes (store/read-sidecar (:s elsewhere) (:registry fx) n)})
          [dv ev] (write-verdicts fx [d e] sidecars)]
      (is (= :admitted (first dv)) (pr-str dv))
      (is (refused-first? ev) (pr-str ev))))
  (testing "a type no delegation names is not told to send one"
    (let [fx (f/fixture)
          [[verdict _ detail]] (write-verdicts fx [(assoc (f/fact fx [:category] :billing) :event/id "x")] [])]
      (is (= :refused verdict))
      (is (not (str/includes? (str detail) "delegation"))))))

(defn- bundle-dir
  "The fixture's ticket bundled and unpacked."
  [{:keys [root ticket] :as fx}]
  (let [out (io/file root "evidence.tgz")
        r (tik fx "bundle" ticket "--out" out)]
    (is (zero? (:exit r)) (:err r))
    (str out)))

(deftest an-import-takes-a-named-event-only-from-a-store-that-trusts-the-delegation
  (let [fx (triaging-fixture)
        events (triage fx)
        _ (append-all! fx events)
        _ (f/manifest! fx events (h/test-key))
        bundle (bundle-dir fx)
        importer (fn [with-registry?]
                   (let [root (h/temp-dir! "tik-digest-import")
                         dest (fstore/file-store (str root))]
                     (doseq [n ["actors" "roles.edn"]]
                       (io/copy (io/file (:root fx) n) (io/file root n)))
                     (h/signs-no-definitions! root)
                     (when with-registry?
                       (doseq [e (store/events (:s fx) (:registry fx))]
                         (store/append! dest e))
                       (doseq [n (store/sidecar-names (:s fx) (:registry fx))]
                         (store/put-sidecar! dest (:registry fx) n
                                             (store/read-sidecar (:s fx) (:registry fx) n))))
                     {:root root :s dest :ticket (:ticket fx)}))]
    (testing "refused, naming why, where the store does not hold the delegation"
      (doseq [flags [[] ["--verify"]]]
        (let [to (importer false)
              r (apply tik to "import" bundle flags)
              text (str (:out r) (:err r))]
          (is (pos? (:exit r)))
          (is (re-find #"no trusted delegation in this store names its digest|send the delegation first" text)
              text)
          (is (not-any? #(= :fact/assert (:event/type %))
                        (store/events (:s to) (:ticket to)))))))
    (testing "imported and derived where it does"
      (doseq [flags [[] ["--verify"]]]
        (let [to (importer true)
              r (apply tik to "import" bundle flags)]
          (is (zero? (:exit r)) (str (:out r) (:err r)))
          (is (str/includes? (:out (tik to "status" (:ticket to))) "stage:   triaged")))))))
