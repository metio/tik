;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.guard-test
  "The guard walkers the re-admission rule reads: positive-signatures
  and different-person-paths descend only through combinator positions
  and keep polarity. Schema answers are computed once per evaluation."
  (:require [clojure.test :refer [deftest is]]
            [tik.guard :as guard]
            [tik.process :as process]
            [tik.reduce :as red]
            [tik.stage :as stage])
  (:import (java.time Instant)))

(deftest one-evaluation-checks-each-schema-once
  (let [malli [:malli [:map-of :any [:re "^y$"]]]
        proc {:process/id :p :process/version 1
              :process/facts {[:x] [:re "^x$"]}
              :process/stages
              (into [{:stage/id :list :guards [(apply list malli)]}
                     {:stage/id :uncompilable :guards [[:malli (apply list (second malli))]]}]
                    (for [i (range 5)]
                      {:stage/id (keyword (str "s" i))
                       :guards (cond-> [[:fact [:x]]] (< 2 i) (conj malli))}))}
        at (Instant/parse "2026-07-08T10:00:00Z")
        state (red/ticket-state
               [{:event/id "sha256-a" :event/type :ticket/create :event/at at
                 :event/actor "seb" :event/parents #{} :event/body {}}
                {:event/id "sha256-b" :event/type :fact/assert :event/at at
                 :event/actor "seb" :event/parents #{"sha256-a"}
                 :event/body {:fact/path [:x] :fact/value "x"}}])
        calls (atom [])
        holds process/schema-holds?
        reached (with-redefs [process/schema-holds?
                              (fn [s v] (swap! calls conj s) (holds s v))]
                  (stage/reached-set proc state at {}))]
    (is (= #{:s0 :s1 :s2} reached))
    (is (= reached
           (set (for [{:stage/keys [id] :keys [guards]} (:process/stages proc)
                      :when (every? #(:satisfied? (guard/eval-guard
                                                   % {:state state :process proc :now at
                                                      :reached #{} :roles {}}))
                                    guards)]
                  id)))
        "the memo changes no answer")
    (is (= 1 (count (filter #{[:re "^x$"]} @calls))))
    (is (= [true false] (sort-by not (map vector? (remove #{[:re "^x$"]} @calls))))
        "once per distinct :malli schema; a list is not the vector it equals")))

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

(deftest reads-name-what-a-guard-depends-on
  (doseq [[g expected]
          [[[:fact [:a]] #{[:path [:a]]}]
           [[:fact= [:a] 1] #{[:path [:a]]}]
           [[:signed-by :r [:a]] #{[:path [:a]]}]
           [[:different-person [:a] [:b]] #{[:path [:a]] [:path [:b]]}]
           [[:artifact "re"] #{[:artifact "re"]}]
           [[:attested-within :ok "PT1H"] #{[:claim :ok]}]
           [[:stage-reached :s] #{[:stage :s]}]
           [[:elapsed-since :ticket/create "PT1H"] #{}]
           [[:malli [:map]] #{[:all]}]
           [[:unheard-of [:a]] #{[:all]}]
           [nil #{[:all]}]
           [[:not] #{[:all]}]
           [[:and [:fact [:a]] [:or [:not [:fact [:b]]] [:stage-reached :s]]]
            #{[:path [:a]] [:path [:b]] [:stage :s]}]]]
    (is (= expected (guard/reads g)) (pr-str g))))
