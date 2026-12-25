;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.select-test
  "The selection grammar: each atom matches the right rows, `not` and
  conjunction compose, and compile is total over hostile expressions."
  (:require [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [tik.select :as select]))

(def ^:private row
  {:current #{:triaged :blocked}
   :facts {[:severity] :high [:customer :ack] "yes"}
   :actors #{"seb" "alice"}
   :derived-from #{"sha256-abc"}
   :process :bug
   :haystack "login fails on firefox"
   :disputed? true
   :conflicted? false
   :unsigned? false})

(defn- match? [expr r] ((select/compile expr) r))

(deftest atoms_match_their_dimension
  (is (match? "stage=:blocked" row))
  (is (match? "stage=blocked" row))                 ; bare name spelling
  (is (not (match? "stage=:closed" row)))
  (is (match? "fact:severity" row))
  (is (match? "fact:severity=:high" row))
  (is (match? "fact:severity=high" row))            ; keyword/string tolerant
  (is (not (match? "fact:severity=:low" row)))
  (is (not (match? "fact:missing" row)))
  (is (match? "fact:customer.ack=yes" row))         ; dotted path
  (is (match? "actor=seb" row))
  (is (not (match? "actor=carol" row)))
  (is (match? "derived-from=sha256-abc" row))
  (is (match? "process=bug" row))
  (is (match? "process=:bug" row))                  ; keyword spelling too
  (is (not (match? "process=change" row)))
  (is (not (match? "process=bug" (dissoc row :process)))
      "a row without a process name matches no process term")
  (is (match? "disputed" row))
  (is (not (match? "conflicted" row)))
  (is (match? "~firefox" row))
  (is (match? "firefox" row))                        ; bare word = haystack
  (is (not (match? "~safari" row))))

(deftest not_and_conjunction_compose
  (is (match? "not conflicted" row))
  (is (not (match? "not disputed" row)))
  (is (match? "stage=:blocked and fact:severity=:high" row))
  (is (match? "stage=:blocked fact:severity=:high not conflicted" row))  ; `and` optional
  (is (not (match? "stage=:blocked and conflicted" row)))
  (is (match? "" row) "the empty selector matches everything"))

(deftest bad_terms_fail_well
  (is (thrown? clojure.lang.ExceptionInfo (select/compile "bogus=nope")))
  (is (thrown? clojure.lang.ExceptionInfo (select/compile "stage=:blocked and not")))
  (is (thrown? clojure.lang.ExceptionInfo (select/compile "process="))
      "a process term names a process"))

(defspec compile_is_total_over_hostile_expressions 200
  ;; a selector comes from the command line; whatever a user types, it
  ;; either yields a predicate or a clean ex-info — never another throw.
  (prop/for-all [expr (gen/one-of
                       [gen/string
                        gen/string-alphanumeric
                        (gen/fmap #(str/join " " %)
                                  (gen/vector
                                   (gen/elements
                                    ["stage=:x" "fact:a" "fact:a=b" "actor=x" "process=x" "process="
                                     "disputed" "not" "and" "~z" "bogus=1"
                                     "=" ":" "~" "fact:" "stage="])
                                   0 6))])]
    (let [outcome (try {:pred (select/compile expr)}
                       (catch clojure.lang.ExceptionInfo _ :rejected)
                       (catch Throwable t {:crash t}))]
      (cond
        (= :rejected outcome) true
        (:crash outcome) false
        ;; a compiled predicate must itself be total over the row
        :else (try (boolean? ((:pred outcome) row))
                   (catch Throwable _ false))))))

(deftest waits-on-selects-by-member-or-role
  (let [r {:waits-on [{:stage :waiting-on-supervisor :role :supervisor
                       :members #{"claude"}}]}]
    (is (match? "waits-on=claude" r))
    (is (not (match? "waits-on=seb" r)))
    (is (match? "waits-on=:supervisor" r))
    (is (not (match? "waits-on=:maintainer" r)))
    (is (not (match? "waits-on=claude" {})) "a row that waits on nobody")
    (is (match? "not waits-on=seb" r))
    (is (thrown? clojure.lang.ExceptionInfo (select/compile "waits-on=")))))

(deftest acts-next-selects-by-role-or-member
  (let [r {:acts-next {:kind :derived
                       :steps [{:stage :planned :roles [:verifier] :vacant [] :anyone? false}
                               {:stage :noted :roles [] :vacant [] :anyone? true}]}
           :roles {:verifier {:members ["vera"]} :worker {:members ["wim"]}}}]
    (is (match? "acts-next=:verifier" r))
    (is (not (match? "acts-next=:worker" r)))
    (is (match? "acts-next=vera" r))
    (is (not (match? "acts-next=wim" r)) "a member of a role no step names")
    (is (not (match? "acts-next=anyone" r)) "a step open to anyone names no actor")
    (is (not (match? "acts-next=:verifier" {:acts-next {:kind :settled}})))
    (is (not (match? "acts-next=vera" {})))
    (is (match? "not acts-next=:worker" r))
    (is (thrown? clojure.lang.ExceptionInfo (select/compile "acts-next=")))))
