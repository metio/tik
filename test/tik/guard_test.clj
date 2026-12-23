;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.guard-test
  "The guard walkers the re-admission rule reads: positive-signatures
  and different-person-paths descend only through combinator positions
  and keep polarity."
  (:require [clojure.test :refer [deftest is]]
            [tik.guard :as guard]))

(deftest positive-signatures-keep-only-leaves-under-an-even-count-of-not
  (doseq [[g expected]
          [[[:signed-by :r [:a]] [[:r [:a]]]]
           [[:not [:signed-by :r [:a]]] []]
           [[:not [:not [:signed-by :r [:a]]]] [[:r [:a]]]]
           [[:and [:fact [:x]] [:or [:signed-by :r [:a]] [:signed-by :s [:b]]]]
            [[:r [:a]] [:s [:b]]]]
           [[:not [:and [:signed-by :r [:a]] [:not [:signed-by :s [:b]]]]] [[:s [:b]]]]
           [[:signed-by :r] []]
           [[:signed-by :r [:not :x]] [[:r [:not :x]]]]
           [[:fact [:signed-by :r [:a]]] []]
           [[:fact= [:a] [:signed-by :r [:a]]] []]
           [nil []]
           ["text" []]
           [[] []]]]
    (is (= expected (guard/positive-signatures g)) (pr-str g))))

(deftest different-person-paths-are-read-in-either-polarity
  (is (= #{[:a] [:b]} (guard/different-person-paths [:different-person [:a] [:b]])))
  (is (= #{[:a] [:b]} (guard/different-person-paths [:not [:or [:different-person [:a] [:b]]]])))
  (is (= #{} (guard/different-person-paths [:fact [:different-person [:a] [:b]]])))
  (is (= #{} (guard/different-person-paths 7))))
