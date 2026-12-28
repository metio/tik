;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.text-test
  "What the CLI prints for a person does not depend on the host's locale.
  A German default locale is set here, so a host with any other covers it
  too."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.harness :as h]
            [tik.pipeline-run :as run]
            [tik.query]
            [tik.text :as text])
  (:import (java.io File)
           (java.util Locale)))

(defn- in-germany
  "The value of `f` called with Locale/GERMANY as the default locale."
  [f]
  (let [given (Locale/getDefault)]
    (try (Locale/setDefault Locale/GERMANY)
         (f)
         (finally (Locale/setDefault given)))))

(deftest numbers-read-the-same-under-a-german-locale
  (in-germany
   (fn []
     (is (= "0,4" (format "%.1f" 0.4)) "the control: format follows the locale")
     (is (= "0.4 1,234,567" (text/fmt "%.1f %,d" 0.4 1234567)))
     (testing "the seconds of a timed-out run"
       (is (= "timed out after 0.4 s and was killed" (run/reason {:timed-out? true} 400))))
     (testing "the durations of tik stats"
       (is (= ["30m" "1.5h" "2.5d"]
              (map #(#'tik.query/human-ms (* 60000 (long %))) [30 90 3600]))))
     (testing "the totals of tik work cost"
       (let [root (h/temp-dir! "tik-locale")
             pricing (io/file root "pricing.edn")
             tik (fn [& args]
                   (let [r (h/with-cli-root root #(cli/run-argv (conj (vec args) "--actor" "seb")))]
                     (is (zero? (:exit r)) (:err r))
                     (:out r)))
             id (str/trim (tik "new" "track" "--title" "priced"))]
         (spit pricing "{\"m\" {:input 2.0}}")
         (tik "work" "record" id
              "{:work/kind :agent-run :agent/model \"m\" :usage {:input-tokens 1234567}}")
         (let [out (tik "work" "cost" "--pricing" (str pricing))]
           (is (str/includes? out "1,234,567") out)
           (is (str/includes? out "≈ 2.47") out)))))))

(def ^:private locale-bound
  "A call of clojure.core/format whose literal pattern holds a conversion
  that depends on the locale: a decimal or a grouped one."
  #"\(format\s+\"(?:[^\"\\]|\\.)*?%[-+ 0#(]*(?:,|\d*(?:\.\d+)?[feEgGaA])(?:[^\"\\]|\\.)*\"")

(deftest no-source-formats-a-number-by-the-locale
  (is (re-find locale-bound "(format \"%.1f\" x)") "the control")
  (is (re-find locale-bound "(format \"  %-20s %,d\" k v)") "the control")
  (is (not (re-find locale-bound "(format \"%-20s %d\" k v)")))
  (let [sources (for [dir ["cli" "src"]
                      ^File f (file-seq (io/file dir))
                      :when (re-find #"\.cljc?$" (.getName f))]
                  f)]
    (is (< 50 (count sources)) "the population is not empty")
    (doseq [f sources]
      (is (nil? (re-find locale-bound (slurp f))) (str f " formats a number without tik.text/fmt")))))
