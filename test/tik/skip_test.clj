;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.skip-test
  "Which tests a host may skip. macOS skips the tests whose subject it
  does not have, each by name and with a reason; every other host skips
  none, so a missing tool fails there. kaocha loads every test namespace
  even for one --focus, so each run checks all of them."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.harness :as h]))

(def ^:private skipped-on-macos
  "Every test macOS skips."
  '#{tik.bridge-commit-test/the_flock_lock_excludes_a_shell_holding_the_same_lock
     tik.composite-bundle-test/verify_sh_checks_composite_signatures_with_openssl
     tik.pqsig-test/a-pkcs8-private-key-from-openssl-signs-what-the-verifier-accepts
     tik.store-lock-test/on_linux_only_flock_excludes_a_shell_holding_flock})

(defn- loaded-tests
  "Every test var of the loaded tik test namespaces, by symbol."
  []
  (into {}
        (for [n (all-ns)
              :when (re-matches #"tik\..*-test" (str (ns-name n)))
              v (vals (ns-interns n))
              :when (:test (meta v))]
          [(symbol v) v])))

(defn- skips
  "The value that skips each of `tests` that is skipped, by symbol."
  [tests]
  (into {} (keep (fn [[s v]]
                   (when-let [why (or (:kaocha/pending (meta v)) (:kaocha/skip (meta v)))]
                     [s why])))
        tests))

(deftest only-macos-makes-a-test-untestable
  (is (= "why" (h/untestable-on-macos "Mac OS X" "why")))
  (is (nil? (h/untestable-on-macos "Linux" "why"))))

(deftest macos-skips-the-named-tests-and-every-other-host-none
  (let [tests (loaded-tests)
        skipped (skips tests)]
    (testing "the population is the whole suite"
      (is (< 1000 (count tests)))
      (is (every? tests skipped-on-macos)))
    (if (h/untestable-on-macos "macOS")
      (do (is (= skipped-on-macos (set (keys skipped))))
          (doseq [[s why] skipped]
            (is (and (string? why) (not (str/blank? why))) (str s))))
      (is (= {} skipped)))))

(deftest the-report-names-each-skipped-test-and-its-reason
  (let [result {:kaocha.result/tests
                [{:kaocha.testable/id :unit
                  :kaocha.result/tests
                  [{:kaocha.testable/id :a/skipped
                    :kaocha.testable/meta {:kaocha/pending "no such thing here"}}
                   {:kaocha.testable/id :a/ran :kaocha.testable/meta {:kaocha/pending nil}}]}]}
        returned (atom nil)
        out (with-out-str (reset! returned (h/report-skips result)))]
    (is (= "SKIPPED a/skipped - no such thing here\n" out))
    (is (= result @returned))))
