;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.process-test
  (:require [clojure.edn :as edn]
            [clojure.string]
            [clojure.test :refer [deftest is testing]]
            [malli.core :as m]
            [tik.design :as design]
            [tik.event :as event]
            [tik.lint :as lint]
            [tik.next :as next-lens]
            [tik.process :as process]))

(def sample (edn/read-string (slurp "processes/support-request.edn")))

(defn- errors [p] (filter #(= :error (:level %)) (lint/lint p)))
(defn- warnings [p] (filter #(= :warning (:level %)) (lint/lint p)))

(deftest sample-process-is-error-free
  (is (empty? (errors sample)))
  (is (some #(re-find #"bare boolean" (:msg %)) (warnings sample))
      "the deliberate facts-over-flags demo warning"))

(deftest boolean-lint-opt-out-is-explicit
  (let [opted (assoc sample :lint {:boolean-facts :off})]
    (is (not-any? #(re-find #"bare boolean" (:msg %)) (warnings opted)))))

(def strat-violation
  {:process/id :p :process/version 1
   :process/stages
   [{:stage/id :a :guards []}
    ;; :b and :c are the same stratum; :c negates :b -> ADR 0005 error
    {:stage/id :b :after [:a] :guards []}
    {:stage/id :c :after [:a] :guards [[:not [:stage-reached :b]]]}]})

(deftest stratified-negation-enforced
  (is (some #(re-find #"stratified negation" (:msg %))
            (errors strat-violation)))
  (testing "strictly earlier strata are fine"
    (let [p {:process/id :p :process/version 1
             :process/stages [{:stage/id :a :guards []}
                              {:stage/id :b :after [:a]
                               :guards [[:not [:stage-reached :a]]]}]}]
      (is (not-any? #(re-find #"stratified negation" (:msg %)) (errors p))))))

(defn- strat-errors [stages]
  (filter #(re-find #"stratified negation" (:msg %))
          (errors {:process/id :p :process/version 1 :process/stages stages})))

(deftest negation-is-seen-through-and-or-and-not
  (testing "an odd number of :not negates the reference wherever it sits"
    (doseq [g [[:not [:and [:stage-reached :a]]]
               [:not [:or [:fact [:f]] [:stage-reached :a]]]
               [:or [:fact [:f]] [:not [:stage-reached :a]]]
               [:and [:not [:and [:fact [:f]] [:not [:not [:stage-reached :a]]]]]]
               [:not [:not [:not [:stage-reached :a]]]]]]
      (is (seq (strat-errors [{:stage/id :a :guards []} {:stage/id :b :guards [g]}])) (pr-str g))))
  (testing "an even number reads it positively"
    (doseq [g [[:not [:not [:stage-reached :a]]]
               [:not [:or [:fact [:f]] [:not [:stage-reached :a]]]]
               [:and [:stage-reached :a] [:fact [:f]]]]]
      (is (empty? (strat-errors [{:stage/id :a :guards []} {:stage/id :b :guards [g]}])) (pr-str g)))))

(deftest a-positive-stage-reference-holds-the-target-back
  (testing ":c lies at depth 0 but waits for :b, so :d at depth 1 is judged before :c can enter"
    (let [[e :as es] (strat-errors [{:stage/id :a :guards []}
                                    {:stage/id :b :after [:a] :guards []}
                                    {:stage/id :c :guards [[:stage-reached :b]]}
                                    {:stage/id :d :after [:a] :guards [[:not [:stage-reached :c]]]}])]
      (is (= 1 (count es)))
      (is (re-find #"stage :d negates stage :c, which its stage references can hold back until sweep 2" (:msg e)))))
  (testing "the same reference inside :or holds it back too"
    (is (seq (strat-errors [{:stage/id :a :guards []}
                            {:stage/id :b :after [:a] :guards []}
                            {:stage/id :c :guards [[:or [:fact [:f]] [:stage-reached :b]]]}
                            {:stage/id :d :after [:a] :guards [[:not [:stage-reached :c]]]}]))))
  (testing "a negator one stratum above the held-back entry is fine"
    (is (empty? (strat-errors [{:stage/id :a :guards []}
                               {:stage/id :b :after [:a] :guards []}
                               {:stage/id :c :guards [[:stage-reached :b]]}
                               {:stage/id :x :after [:a] :guards []}
                               {:stage/id :y :after [:x] :guards []}
                               {:stage/id :d :after [:y] :guards [[:not [:stage-reached :c]]]}]))))
  (testing "a negated reference does not hold its stage back"
    (is (empty? (strat-errors [{:stage/id :a :guards []}
                               {:stage/id :b :after [:a] :guards []}
                               {:stage/id :c :after [:b] :guards [[:not [:stage-reached :a]]]}
                               {:stage/id :d :after [:c] :guards [[:not [:stage-reached :b]]]}])))))

(deftest a-negated-stage-on-a-reference-cycle-has-no-stratum
  (let [[e :as es] (strat-errors [{:stage/id :a :guards [[:stage-reached :b]]}
                                  {:stage/id :b :guards [[:stage-reached :a]]}
                                  {:stage/id :z :guards []}
                                  {:stage/id :d :after [:z] :guards [[:not [:stage-reached :a]]]}])]
    (is (= 1 (count es)))
    (is (re-find #"waits on a cycle of stage references" (:msg e)))))

(deftest one-error-per-negated-target-and-guard
  (is (= 1 (count (strat-errors [{:stage/id :a :guards []}
                                 {:stage/id :b :guards [[:and [:not [:stage-reached :a]]
                                                         [:not [:stage-reached :a]]]]}])))))

(deftest contradiction-detection-groups-by-path-not-value
  ;; [:fact= p v1] and [:fact= p v2] on the SAME path can never both hold —
  ;; a real contradiction. Two DIFFERENT paths at the same value is
  ;; satisfiable. The check must group by path, not value.
  (let [never? (fn [guard]
                 (->> (lint/lint
                       {:process/id :c :process/version 1
                        :process/stages [{:stage/id :a :guards []}
                                         {:stage/id :b :after [:a] :guards [guard]}]})
                      (some #(and (= :error (:level %))
                                  (re-find #"NEVER be satisfied" (:msg %))))
                      boolean))]
    (is (never? [:and [:fact= [:sev] :low] [:fact= [:sev] :high]])
        "same path, two values — a real contradiction (was silently missed)")
    (is (not (never? [:and [:fact= [:x] 1] [:fact= [:y] 1]]))
        "different paths at the same value — satisfiable (was a false error)")))

(deftest closed-guard-basis-enforced
  (testing "operators outside the basis are lint errors, not runtime throws"
    (doseq [g [[:not-stage :a] [:if [:fact [:x]] [:fact [:y]]]]]
      (let [p {:process/id :p :process/version 1
               :process/stages [{:stage/id :a :guards [g]}]}]
        (is (some #(re-find #"not admitted by guard-vocab" (:msg %)) (errors p))
            (pr-str g)))))
  (testing ":fact= is accepted sugar"
    (let [p {:process/id :p :process/version 1
             :process/facts {[:x] :keyword}
             :process/stages [{:stage/id :a :guards [[:fact= [:x] :y]]}]}]
      (is (empty? (errors p))))))

(deftest unknown-stage-refs-are-errors
  (let [p {:process/id :p :process/version 1
           :process/stages [{:stage/id :a
                             :guards [[:stage-reached :ghost]]}]}]
    (is (some #(re-find #"unknown stage :ghost" (:msg %)) (errors p)))))

(deftest elapsed-since-reference-must-be-a-known-clock-anchor
  ;; guard/eval-elapsed resolves only :ticket/create; any other ref
  ;; throws on EVERY derivation of a ticket pinned to the definition.
  ;; Lint validates the closed set exactly as it validates the duration.
  (let [bad {:process/id :p :process/version 1
             :process/stages
             [{:stage/id :a :guards []}
              {:stage/id :b :after [:a]
               :guards [[:elapsed-since :ticket/created "PT48H"]]}]}   ; typo
        good (assoc-in bad [:process/stages 1 :guards 0 1] :ticket/create)]
    (is (some #(re-find #":elapsed-since reference :ticket/created is unknown"
                        (:msg %))
              (errors bad)))
    (is (not-any? #(re-find #":elapsed-since reference" (:msg %))
                  (errors good)))))

(deftest pathless-signed-by-is-a-lint-error
  ;; a :signed-by with no over-path ranges over the fact at path nil,
  ;; whose status is always :absent — the guard can never pass, so the
  ;; stage is permanently blocked (and [:not [:signed-by :r]] is
  ;; vacuously true). Lint rejects it; the path form is fine.
  (let [without {:process/id :p :process/version 1
                 :process/roles {:r {:members ["a"]}}
                 :process/stages
                 [{:stage/id :a :guards []}
                  {:stage/id :b :after [:a] :guards [[:signed-by :r]]}]}
        bare (assoc-in without [:process/stages 1 :guards 0] [:signed-by])
        with (assoc-in without [:process/stages 1 :guards 0]
                       [:signed-by :r [:ok]])]
    (is (some #(re-find #":signed-by over no fact" (:msg %)) (errors without)))
    (is (some #(re-find #":signed-by over no fact" (:msg %)) (errors bare)))
    (is (not-any? #(re-find #":signed-by over no fact" (:msg %)) (errors with)))))

(deftest process-hash-is-stable-identity
  (is (= (process/process-hash sample)
         (process/process-hash (update sample :process/stages vec))))
  (is (not= (process/process-hash sample)
            (process/process-hash (assoc sample :process/version 2)))))

(deftest roles-gating-inverts-the-signature-graph
  (let [gating (process/roles-gating sample)]
    (is (= [:triaged] (get-in gating [:triager :stages]))
        "the triager gates exactly the stage demanding its signature")
    ;; the sample ships its roles EMPTY — who is in one is organisation
    ;; state and lives in a store's register, so the gating lens reports
    ;; the role and no members until a register names some
    (is (= [] (get-in gating [:triager :members])))
    (testing "declared-but-not-gating roles still appear"
      (is (contains? gating :billing))
      (is (= [] (get-in gating [:billing :stages]))))
    (testing "a role used by :signed-by but never declared surfaces memberless"
      (let [p {:process/id :p :process/version 1
               :process/stages [{:stage/id :a
                                 :guards [[:signed-by :ghost [:x]]]}]}]
        (is (= {:members [] :stages [:a]}
               (:ghost (process/roles-gating p))))))))

;; ---------------------------------------------------- schemas must be data

(def ^:private sexp-schema
  "A malli `:fn` whose child is an s-expression. On a runtime carrying
  sci, compiling this schema EVALUATES the string — so a definition
  could run whatever it liked inside derivation, and a definition
  arrives from evidence bundles strangers produce."
  [:fn "(fn [_] (throw (ex-info \"a schema called something\" {})))"])

(deftest a_schema_that_can_call_a_function_never_compiles
  (is (false? (process/schema-compiles? sexp-schema)))
  (is (false? (process/schema-compiles? [:multi {:dispatch "(fn [_] :a)"}
                                         [:a :any]])))
  (testing "and every data schema still does"
    (is (true? (process/schema-compiles? [:string {:min 6}])))
    (is (true? (process/schema-compiles? [:enum :ship :hold])))
    (is (true? (process/schema-compiles? [:map-of [:vector :keyword] :any])))
    (is (true? (process/schema-compiles? [:and :int [:> 3]])))))

(deftest evaluating_such_a_schema_refuses_rather_than_runs_it
  ;; the s-expression throws if it is ever called, so reaching a plain
  ;; ::unsupported is the whole assertion
  (is (= :tik.process/unsupported (process/schema-holds? sexp-schema {})))
  (is (nil? (process/schema-errors sexp-schema {}))))

(deftest lint_names_a_schema_that_is_not_data
  (let [p {:process/id :p :process/version 1 :lint {:runbooks :off}
           :process/facts {[:a] sexp-schema}
           :process/stages [{:stage/id :s :guards [[:malli sexp-schema]]}]}
        msgs (map :msg (errors p))]
    (is (some #(re-find #"fact \[:a\] carries a schema that is not data" %) msgs))
    (is (some #(re-find #":malli guard carries a schema that is not data" %)
              msgs))))

(deftest a-stage-defined-twice-is-an-error
  (let [p {:process/id :p :process/version 1
           :process/stages [{:stage/id :draft :guards []}
                            {:stage/id :approved :after [:draft] :guards [[:fact [:x]]]}
                            {:stage/id :approved :guards []}]}]
    (is (some #(re-find #"stage :approved is defined more than once" (:msg %)) (errors p)))))

(deftest an-artifact-guard-needs-a-string-prefix
  (doseq [g [[:artifact :receipts] [:artifact] [:artifact nil] [:artifact 42]]]
    (let [p {:process/id :p :process/version 1
             :process/stages [{:stage/id :open :guards []}
                              {:stage/id :paid :after [:open] :guards [g]}]}]
      (is (some #(re-find #"needs a string prefix" (:msg %)) (errors p)) (pr-str g)))))

(deftest a-guard-with-the-wrong-number-of-arguments-is-an-error
  (let [with-guard (fn [g] (assoc sample :process/stages
                                  [{:stage/id :a :hint "kb/runbooks/a.md" :guards [g]}]))]
    (testing "inside :and, the contradiction check does not crash"
      (is (some #(re-find #"\[:fact= \[:category\]\].*takes 2 argument" (:msg %))
                (errors (with-guard [:and [:fact= [:category]] [:fact [:severity]]])))))
    (testing "at the top level, where it would read as 'equals nil'"
      (is (some #(re-find #"takes 2 argument" (:msg %))
                (errors (with-guard [:fact= [:category]])))))
    (testing "each operator's arity"
      (doseq [g [[:fact] [:fact [:category] :x] [:signed-by :billing] [:stage-reached]
                 [:not] [:not [:fact [:category]] [:fact [:severity]]]
                 [:elapsed-since :ticket/create]]]
        (is (some #(re-find #"argument" (:msg %)) (errors (with-guard g))) (pr-str g))))
    (testing "an explicit nil is an argument"
      (is (not-any? #(re-find #"argument" (:msg %))
                    (errors (with-guard [:fact= [:category] nil])))))))

(deftest a-waiting-stage-names-the-role-it-waits-on
  (let [proc (fn [stage]
               {:process/id :w :process/version 1 :lint {:runbooks :off}
                :process/stages [{:stage/id :open :guards []} stage]})
        warns #(filter (fn [w] (re-find #":waits-on" (:msg w))) (warnings %))]
    (is (= 1 (count (warns (proc {:stage/id :waiting-on-supervisor :after [:open]})))))
    (is (re-find #":waits-on :supervisor"
                 (:msg (first (warns (proc {:stage/id :waiting-on-supervisor :after [:open]}))))))
    (is (empty? (warns (proc {:stage/id :waiting-on-supervisor :after [:open]
                              :waits-on :supervisor}))))
    (is (empty? (warns (proc {:stage/id :review :after [:open]}))))))

(defn- staged
  "A vocab-2 definition whose stage :g carries `guards`, with runbook
  lint off so only the guards' own findings appear."
  [facts guards]
  {:process/id :p :process/version 1 :process/guard-vocab 2
   :lint {:runbooks :off}
   :process/roles {:r {:members ["a"]}}
   :process/facts facts
   :process/stages [{:stage/id :open :guards []}
                    {:stage/id :g :after [:open] :guards guards}]})

(deftest an-operator-shaped-fact-path-is-not-a-guard
  (let [p {:process/id :p :process/version 1
           :lint {:runbooks :off :frozen-facts :off}
           :process/facts {[:artifact :sbom] :string [:stage-reached :x] :string}
           :process/stages [{:stage/id :a :guards [[:fact [:artifact :sbom]]]}
                            {:stage/id :b :guards [[:fact [:stage-reached :x]]]}
                            {:stage/id :c :guards [[:fact= [:artifact :sbom] "y"]]}]}]
    (is (empty? (lint/lint p)))))

(deftest an-operator-shaped-argument-is-data-for-every-operator
  (doseq [op process/guard-operators
          :let [path [op :x]
                value [op :nope "bad"]
                p (staged {path :string [:x] :any [:y] :string}
                          [[:fact path]
                           [:fact= path "v"]
                           [:fact= [:x] value]
                           [:signed-by :r path]
                           [:different-person path [:y]]
                           [:different-person [:y] path]
                           [:attested-within value "PT1H"]
                           [:malli [:map [op :int]]]])]]
    (is (empty? (errors p)) (pr-str op))
    (is (not-any? #(re-find #"not declared" (:msg %)) (warnings p)) (pr-str op))))

(deftest every-extractor-sees-through-every-combinator
  (doseq [[g level re] [[[:and [:artifact :x]] :error #"needs a string prefix"]
                        [[:or [:artifact "review"]] :warning #"raw string prefix"]
                        [[:not [:stage-reached :ghost]] :error #"unknown stage :ghost"]
                        [[:and [:fact [:undeclared]]] :warning #"not declared"]
                        [[:or [:elapsed-since :nope "bad"]] :error #"not ISO-8601"]
                        [[:or [:elapsed-since :nope "bad"]] :error #"is unknown"]
                        [[:and [:attested-within [:c] "bad"]] :error #"not ISO-8601"]
                        [[:not [:signed-by :r]] :error #"over no fact"]
                        [[:or [:malli [:fn "x"]]] :error #"not data"]
                        [[:or [:signed-by :r [:c]]] :warning #"fact \[:c\] freezes"]
                        [[:and [:or [:not [:stage-reached :ghost]]]] :error
                         #"unknown stage :ghost"]]]
    (let [found ((if (= :error level) errors warnings) (staged {[:c] :any} [g]))]
      (is (some #(re-find re (:msg %)) found) (pr-str g)))))

;; ------------------------------------------ facts the frontier stops offering

(defn- frozen
  "The path of every frozen-fact warning of `p`, in order."
  [p]
  (into [] (keep #(some-> (re-find #"^fact (\[.*?\]) freezes: " (:msg %))
                          second edn/read-string))
        (warnings p)))

(def ^:private open-facts {[:x] :string [:o] :string [:v] :keyword})

(deftest a-fact-only-presence-guards-read-is-frozen
  (doseq [[guards paths] [[[[:signed-by :r [:x]]] [[:x]]]
                          [[[:fact [:x]]] [[:x]]]
                          [[[:different-person [:x] [:o]]] [[:o] [:x]]]
                          [[[:signed-by :r [:x]] [:fact [:o]]] [[:o] [:x]]]]]
    (is (= paths (frozen (staged open-facts guards))) (pr-str guards)))
  (testing "the warning names the reading stages and who may still correct it"
    (let [msg (->> (warnings (staged open-facts [[:signed-by :r [:x]]]))
                   (map :msg) (filter #(re-find #"freezes" %)) first)]
      (is (re-find #"stage\(s\) :g read it" msg))
      (is (re-find #"no longer offers it to the actor that set it" msg))
      (is (re-find #"open actor, a pipeline actor.*another role" msg))
      (is (re-find #":lint/write-once" msg)))))

(deftest a-stage-that-can-reopen-offers-its-signed-facts-again
  (doseq [beside [[:fact= [:v] :ok]
                  [:malli [:map [[:v] :keyword]]]
                  [:attested-within :scan "PT1H"]
                  [:not [:fact [:v]]]
                  [:not [:fact= [:v] :ok]]
                  [:not [:signed-by :r [:v]]]
                  [:not [:different-person [:v] [:o]]]
                  [:not [:malli [:map [[:v] :keyword]]]]]
          :let [p (staged open-facts [[:signed-by :r [:x]] beside])]]
    (is (= [] (frozen p)) (pr-str beside))
    (testing "but a sticky stage stays reached"
      (is (= [[:x]] (frozen (assoc-in p [:process/stages 1 :stage/sticky?] true)))
          (pr-str beside)))
    (testing "and only a signature is offered again"
      (is (= [[:x]] (frozen (staged open-facts [[:fact [:x]] beside])))
          (pr-str beside))))
  (testing "a stage reference or a clock does not reopen one"
    (is (= [[:x]] (frozen (staged open-facts [[:signed-by :r [:x]]
                                              [:not [:stage-reached :open]]
                                              [:elapsed-since :ticket/create "PT1H"]])))))
  (testing "one reopening reader is enough"
    (is (= [] (frozen (-> (staged open-facts [[:signed-by :r [:x]]])
                          (update :process/stages conj
                                  {:stage/id :h :after [:g]
                                   :guards [[:signed-by :r [:x]] [:fact= [:v] :ok]]})))))))

(deftest a-value-reader-keeps-a-fact-correctable
  (is (= [] (frozen (staged open-facts [[:fact [:x]] [:fact= [:x] "a"]]))))
  (is (= [] (frozen (staged open-facts [[:fact [:x]] [:not [:not [:fact= [:x] "a"]]]]))))
  (testing "a negated value guard asks for no value"
    (is (= [[:x]] (frozen (staged open-facts [[:fact [:x]] [:not [:fact= [:x] "a"]]])))))
  (testing "a path only negated guards or :malli read was never offered"
    (is (= [] (frozen (staged open-facts [[:not [:fact [:x]]]
                                          [:malli [:map [[:x] :string]]]]))))))

(deftest a-frozen-fact-is-accepted-by-marker-or-opt-out
  (let [marked (fn [schema] (staged {[:x] schema} [[:signed-by :r [:x]]]))]
    (is (= [] (frozen (marked [:string {:min 2 :lint/write-once true}]))))
    (is (= [[:x]] (frozen (marked [:string {:lint/write-once false}]))))
    (is (= [[:x]] (frozen (marked [:string {:min 2}]))))
    (is (= [] (frozen (assoc-in (marked :string) [:lint :frozen-facts] :off))))
    (testing "the marker is no way around facts over flags"
      (let [flag (marked [:boolean {:lint/write-once true}])]
        (is (= [] (frozen flag)))
        (is (= 1 (count (warnings flag))))
        (is (re-find #"bare boolean" (:msg (first (warnings flag)))))
        (is (empty? (warnings (assoc-in flag [:lint :boolean-facts] :off))))))))

(deftest the-frozen-fact-lint-agrees-with-the-frontier
  ;; `steps` reach every stage that reads [:x] and then play the later
  ;; round the definition allows for; [:x] is frozen exactly when the
  ;; frontier still withholds it from its signer afterwards
  (let [offered (fn [p steps]
                  (let [create (event/create-ticket
                                {:ticket (random-uuid) :actor "a" :title "t"
                                 :at design/test-epoch :process :p})
                        {:keys [events now]} (reduce design/apply-step
                                                     {:events [create] :actor "a"
                                                      :now design/test-epoch}
                                                     steps)
                        actions (:actions (next-lens/contributions
                                           (:event/ticket create) p events now
                                           (:process/roles p)))]
                    (fn [actor]
                      (boolean (some #(and (= [:set [:x]] (:action %))
                                           (next-lens/admissible? % actor))
                                     actions)))))
        x [:set [:x] "x"]
        signed [:signed-by :r [:x]]
        tail {:stage/id :end :after [:g] :guards [[:fact= [:end] :yes]]}
        proc (fn [guards]
               (-> (staged (assoc open-facts [:end] :keyword) guards)
                   (assoc-in [:process/roles :s] {:members ["b"]})
                   (update :process/stages conj tail)))]
    (doseq [[guards steps frozen?]
            [[[signed] [x] true]
             [[signed [:fact [:o]]] [x [:set [:o] "o"]] true]
             [[signed [:fact= [:v] :ok]] [x [:set [:v] :ok] [:set [:v] :no]] false]
             [[signed [:not [:fact [:v]]]] [x [:set [:v] :no]] false]
             [[signed [:attested-within :scan "PT1H"]]
              [x [:attest {:claim :scan}] [:now "+PT2H"]] false]]
            :let [p (proc guards)]]
      (is (= frozen? (not ((offered p steps) "a"))) (pr-str guards))
      (is (= frozen? (contains? (set (frozen p)) [:x])) (pr-str guards)))
    (testing "an unreached reading stage still offers the fact"
      (is ((offered (proc [signed [:fact [:o]]]) [x]) "a")))
    (testing "a reopening stage withholds it while reached"
      (is (not ((offered (proc [signed [:fact= [:v] :ok]]) [x [:set [:v] :ok]]) "a"))))
    (testing "another role still asked to sign may overwrite it"
      (let [p (update (proc [signed]) :process/stages conj
                      {:stage/id :h :after [:open] :guards [[:signed-by :s [:x]]]})
            may? (offered p [x])]
        (is (= [[:x]] (frozen p)))
        (is (not (may? "a")))
        (is (may? "b"))))))

(deftest feature-v2-names-the-facts-that-froze-in-use
  (let [paths (set (frozen (edn/read-string (slurp "test/tik/feature/feature-v2.edn"))))]
    (is (contains? paths [:plan :base]))
    (is (contains? paths [:plan :revision]))
    (is (not (contains? paths [:result :head])))
    (is (not (contains? paths [:idea :review])))))

(deftest guard-findings-keep-their-order
  (let [p (staged {} [[:and [:artifact :a] [:or [:artifact :b]] [:artifact :c]]])]
    (is (= [":a" ":b" ":c"]
           (->> (errors p)
                (keep #(re-find #"guard \[:artifact (:\w)\] needs a string prefix" (:msg %)))
                (map second))))))

;; ------------------------------------------------- a regex runs under a bound

(def ^:private backtracking [:re "^(.*a){12}$"])
(def ^:private backtracking-value (str (clojure.string/join (repeat 40 \a)) "!"))

(defmacro ^:private within-ms
  "The value of `body`, asserting it took at most `ms` milliseconds; a
  regression then fails slowly rather than hanging the suite."
  [ms body]
  `(let [t# (System/nanoTime)
         v# ~body]
     (is (< (/ (- (System/nanoTime) t#) 1e6) ~ms) "answered within the bound")
     v#))

(deftest a_backtracking_regex_answers_unsupported_rather_than_running_on
  (is (= :tik.process/unsupported
         (within-ms 10000 (process/schema-holds? backtracking backtracking-value))))
  (is (nil? (within-ms 10000 (process/schema-errors backtracking backtracking-value))))
  (testing "the exhausted bound crosses every composite around it"
    (is (= :tik.process/unsupported
           (within-ms 10000 (process/schema-holds? [:or backtracking :string]
                                                   backtracking-value))))
    (is (= :tik.process/unsupported
           (within-ms 10000 (process/schema-holds? [:map-of :keyword backtracking]
                                                   {:k backtracking-value}))))))

(deftest the_matches_of_one_check_share_one_budget
  ;; each element alone stays under the budget, so only a shared count
  ;; stops the list before it has cost one budget per element
  (let [schema [:vector [:or backtracking :string]]
        value (vec (repeat 20 (str (clojure.string/join (repeat 17 \a)) "!")))]
    (is (false? (process/schema-holds? backtracking (first value))))
    (testing "and no spending carries over to the next check"
      (dotimes [_ 2]
        (is (= :tik.process/unsupported
               (within-ms 10000 (process/schema-holds? schema value)))))
      (is (true? (process/schema-holds? [:re "^x$"] "x"))))))

(deftest a_check_on_an_interrupted_thread_throws_rather_than_answers
  (doseq [check [process/schema-holds? process/schema-errors]]
    (is (= :tik.process/cancelled
           (try (.interrupt (Thread/currentThread))
                (check [:or backtracking :string] backtracking-value)
                (catch clojure.lang.ExceptionInfo e (:type (ex-data e)))
                (finally (Thread/interrupted)))))))

(deftest an_ordinary_regex_answers_as_malli_does
  (doseq [[pattern values] {"^[0-9a-f]{7,40}$" ["25d4522" "xyz" "" "25D4522"]
                            "^sha256-[0-9a-f]{64}$" [(str "sha256-" (clojure.string/join (repeat 64 \a))) "sha256-"]
                            "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
                            ["38c618fe-15c0-42f2-875b-eebf7b89c55a" "38c618fe"]
                            "^\\d{4}-\\d{2}-\\d{2}$" ["2026-12-22" "2026-1-2"]
                            "b" ["abc" "xyz"]}
          v values]
    (is (= (m/validate [:re pattern] v) (process/schema-holds? [:re pattern] v))
        (str pattern " on " (pr-str v))))
  (is (= ["should match regex"] (process/schema-errors [:re "^x$"] "y")))
  (is (= [:re "^x$"] (m/form (m/schema [:re "^x$"] {:registry process/schema-registry}))))
  (testing "a value that is not a string does not match"
    (is (false? (process/schema-holds? [:re "x"] 3))))
  (testing "a malformed :re does not compile"
    (doseq [s [[:re :kw] [:re] [:re "a" "b"] [:re "("]]]
      (is (= :tik.process/unsupported (process/schema-holds? s "a")) (pr-str s))))
  (is (true? (process/schema-compiles? [:re "^x$"])))
  (is (false? (process/schema-compiles? #"x"))))
