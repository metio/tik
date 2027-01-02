;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.slot-test
  "The slots replicas share: each instant lies in exactly one, which
  starts at a whole number of intervals since the epoch."
  (:require [clojure.test :refer [deftest is]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.slot :as s]))

(def ^:private minute 60000)

(deftest a_slot_starts_at_a_whole_number_of_intervals_since_the_epoch
  (let [hour (* 60 minute)
        ten (* 495500 hour)]
    (is (= ten (s/slot-start ten hour)) "a boundary starts its own slot")
    (is (= ten (s/slot-start (inc ten) hour) (s/slot-start (+ ten hour -1) hour)))
    (is (= (+ ten hour) (s/slot-start (+ ten hour) hour)))))

(defspec a_slot_holds_the_instant_it_was_computed_from 200
  (prop/for-all [now (gen/choose 0 2000000000000)
                 every (gen/choose 1 (* 1440 minute))]
    (let [start (s/slot-start now every)]
      (and (zero? (rem start every))
           (<= start now)
           (< now (+ start every))))))
