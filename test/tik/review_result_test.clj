;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.review-result-test
  "What a review reports about the tickets it sent to a server, from
  plain data: every outcome, its line, and the exit code."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.review-result :as result]))

(def ^:private row
  {:id #uuid "018f2f6e-7c1a-7000-8000-000000000001" :process "change" :stage :approved})

(def ^:private own [{:id "e1" :path [:merge :commit]} {:id "e2" :path [:ok]}])

(def ^:private stored {:end :complete :stored #{"e1" "e2"} :refused {} :unsent #{}})
(def ^:private unanswered {:end :unanswered :stored #{} :refused {} :unsent #{}})

(defn- present [event value by] {:status :present :event event :value value :by by})

(def ^:private signed
  {:facts {[:merge :commit] (present "e1" "46db877" "alice") [:ok] (present "e2" true "alice")}
   :reached #{:opened :approved} :newer #{}})

(def ^:private contested
  {:status :conflicted :claims [{:kind :assert :value true :by "alice"} {:kind :assert :value false :by "bob"}]})

(defn- report
  "The outcome and the line of `row` after `submission` and `read`."
  [submission read]
  (let [o (result/classify row own submission read)]
    [(:outcome o) (result/line row o)]))

(defn- derived
  "A read that holds both events, with `signed` changed by `f` and `args`."
  [f & args]
  {:held #{"e1" "e2"} :derived (apply f signed args)})

(deftest every-outcome-has-its-line
  (doseq [[why submission read outcome text]
          [["approved" stored (derived identity) :approved
            "approved change 018f2f6e → approved"]
           ["a lost answer whose events are there" unanswered (derived identity) :approved
            "approved change 018f2f6e → approved"]
           ["neither answer arrived" unanswered nil :unknown
            "unknown change 018f2f6e → approved: tik status 018f2f6e shows whether it was signed"]
           ["one event is not known to be stored" (assoc stored :stored #{"e1"}) nil :unknown
            "unknown change 018f2f6e → approved: tik status 018f2f6e shows whether it was signed"]
           ["stored and not read" stored nil :unread
            "signed, result unknown change 018f2f6e → approved: tik status 018f2f6e shows it"]
           ["held and not checked, after a lost answer" unanswered {:held #{"e1" "e2"}} :unread
            "signed, result unknown change 018f2f6e → approved: tik status 018f2f6e shows it"]
           ["refused" {:end :refused :stored #{} :refused {"e1" ":admit/signature: no key"} :unsent #{"e2"}} {:held #{}}
            :not-signed "not signed change 018f2f6e → approved: :admit/signature: no key"]
           ["never sent" {:end :refused :stored #{} :refused {} :unsent #{"e1" "e2"}} {:held #{}} :not-signed
            "not signed change 018f2f6e → approved: it was not sent; tik review lists it again"]
           ["lost on the way" unanswered {:held #{}} :not-signed
            "not signed change 018f2f6e → approved: the server does not hold it; tik review lists it again"]
           ["answered as stored and gone" stored {:held #{}} :not-signed
            (str "not signed change 018f2f6e → approved: the server answered that it stored it,"
                 " and does not hold it now")]
           ["one of two" {:end :refused :stored #{"e1"} :refused {"e2" ":admit/signature"} :unsent #{}} {:held #{"e1"}}
            :partly "signed in part change 018f2f6e → approved: merge.commit is stored, ok is not: :admit/signature"]
           ["a conflict over a reached sticky stage" stored (derived assoc-in [:facts [:ok]] contested) :conflicted
            (str "conflicted change 018f2f6e → approved: ok is true (alice) and false (bob);"
                 " record the value you mean with tik set 018f2f6e ok=<value>")]
           ["a retracted claim in a conflict" stored
            (derived assoc-in [:facts [:ok]] (assoc-in contested [:claims 1] {:kind :retract :by "bob"})) :conflicted
            (str "conflicted change 018f2f6e → approved: ok is true (alice) and retracted (bob);"
                 " record the value you mean with tik set 018f2f6e ok=<value>")]
           ["a reached stage that another one followed" stored (derived update :reached conj :released) :approved
            "approved change 018f2f6e → approved"]]]
    (is (= [outcome text] (report submission read)) why)))

(deftest a-stage-that-did-not-derive-names-what-stands-against-it
  (let [missed (fn [f & args] (apply derived (fn [d] (apply f (assoc d :reached #{:opened}) args)) nil))
        line (fn [read] (let [[outcome text] (report stored read)]
                          (is (= :not-reached outcome))
                          text))
        fact (fn [status] (line (missed assoc-in [:facts [:ok]] status)))]
    (is (= (str "signed, but not yet change 018f2f6e → approved: the stage does not derive from what the"
                " server holds; tik explain 018f2f6e says what is missing")
           (line (missed identity))))
    (is (str/includes? (line (missed assoc :newer #{"cy" "bob"})) ": bob, cy wrote to it before the signature arrived;"))
    (is (str/includes? (fact {:status :disputed :by "bob"}) "ok is disputed by bob"))
    (is (str/includes? (fact {:status :retracted :by "bob"}) "ok is retracted by bob"))
    (is (str/includes? (fact {:status :absent}) "ok is absent"))
    (is (str/includes? (fact (present "e9" false "bob")) "ok is now false (bob)"))))

(deftest a-recorded-value-cannot-draw-on-the-terminal
  (let [hostile (str "\u001b[2J" (str/join (repeat 200 "x")))
        [_ text] (report stored (derived assoc-in [:facts [:ok]] (assoc-in contested [:claims 1 :value] hostile)))]
    (is (not (str/includes? text "\u001b")))
    (is (str/includes? text "x… (bob)") "a long value is cut")))

(deftest the-exit-code-is-total
  (let [outcomes [{:outcome :approved} {:outcome :conflicted} {:outcome :not-reached} {:outcome :not-signed}
                  {:outcome :partly} {:outcome :unread} {:outcome :unknown}
                  {:outcome :not-signed :unaccounted? true} {:outcome :partly :unaccounted? true}]
        unsure #(or (:unaccounted? %) (#{:unread :unknown} (:outcome %)))]
    (doseq [a outcomes, b outcomes, end [:complete :refused :unanswered]
            :let [code (result/exit-code [a b] {:end end})]]
      (testing (pr-str a b end)
        (is (= (cond (or (= :unanswered end) (unsure a) (unsure b)) 69
                     (= :refused end) 3
                     (= :approved (:outcome a) (:outcome b)) 0
                     :else 1)
               code))))))

(deftest an-event-neither-held-nor-refused-is-unaccounted
  (let [unaccounted? #(boolean (:unaccounted? (result/classify row own %1 %2)))]
    (is (unaccounted? stored {:held #{"e1"}}))
    (is (unaccounted? unanswered {:held #{}}))
    (is (not (unaccounted? {:end :refused :stored #{} :refused {"e1" "no"} :unsent #{"e2"}} {:held #{}})))
    (is (not (unaccounted? stored (derived identity))))))
