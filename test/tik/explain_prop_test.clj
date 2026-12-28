;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.explain-prop-test
  "explain's two laws (PLAN §8), property-tested:
  SOUND — every block is re-derivable: the stage is genuinely unreached,
  its prerequisites genuinely reached, every :satisfied guard genuinely
  satisfied, and :missing never empty. explain never speculates.
  COMPLETE — every unreached stage whose prerequisites are reached
  appears as a block. explain never omits."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.event :as event]
            [tik.explain :as explain]
            [tik.gen-events :as ge]
            [tik.guard :as guard]
            [tik.reduce :as red]
            [tik.stage :as stage])
  (:import (java.time Instant)))

(defn- stage-def [id]
  (first (filter #(= id (:stage/id %)) (:process/stages ge/process))))

(defspec explain-is-sound 60
  (prop/for-all [events ge/gen-events
                 now ge/gen-now]
    (let [reached (stage/effective-reached ge/process events now ge/roles)
          ctx {:state (red/ticket-state events) :process ge/process
               :now now :roles ge/roles :reached reached}]
      (every? (fn [{:keys [stage satisfied missing blocks]}]
                (and (not (contains? reached stage))
                     (every? reached (:after (stage-def stage) []))
                     (every? #(:satisfied? (guard/eval-guard % ctx))
                             satisfied)
                     (seq missing)
                     (= blocks (stage/downstream ge/process stage))))
              (explain/explain ge/process events now ge/roles)))))

(defspec explain-is-complete 60
  (prop/for-all [events ge/gen-events
                 now ge/gen-now]
    (let [reached (stage/effective-reached ge/process events now ge/roles)
          blocked (into #{} (map :stage)
                        (explain/explain ge/process events now ge/roles))]
      (every? (fn [s]
                (or (contains? reached (:stage/id s))
                    (not (every? reached (:after s [])))
                    (contains? blocked (:stage/id s))))
              (:process/stages ge/process)))))

(defspec every-reason-renders 60
  ;; the lens boundary is total: every structured reason the kernel can
  ;; produce has a text rendering, and render never throws
  (prop/for-all [events ge/gen-events
                 now ge/gen-now]
    (let [blocks (explain/explain ge/process events now ge/roles)]
      (and (every? string?
                   (mapcat #(map explain/reason->text (:missing %)) blocks))
           (string? (explain/render blocks))))))

(defspec missing-is-ranked-by-actionability 60
  ;; ADR 0016: :missing is sorted most-actionable-first, stably — the
  ;; rank sequence is non-decreasing on every block, always
  (prop/for-all [events ge/gen-events
                 now ge/gen-now]
    (every? (fn [{:keys [missing]}]
              (let [ranks (map explain/actionability missing)]
                (apply <= 0 (concat ranks [10]))))
            (explain/explain ge/process events now ge/roles))))

(defspec capability-filter-loses-nothing 60
  ;; for-actor partitions: an actor's view plus its hidden count always
  ;; equals the full block — filtering can never silently drop a reason
  (prop/for-all [events ge/gen-events
                 now ge/gen-now
                 who (gen/elements ["seb" "billing" "rando" "nobody"])]
    (let [blocks (explain/explain ge/process events now ge/roles)
          mine (explain/for-actor blocks ge/roles who)]
      (every? (fn [[b m]]
                (and (= (count (:missing b))
                        (+ (count (:missing m)) (:hidden m)))
                     (every? #(explain/actionable-by? % ge/roles who)
                             (:missing m))))
              (map vector blocks mine)))))

(deftest an-all-waiting-alternative-is-nobody's-work
  (testing "an :or every branch of which is a pure wait"
    (let [r {:reason :alternatives
             :options [[{:reason :time/not-elapsed :duration "P7D"
                         :since :ticket/create}]
                       [{:reason :stage/not-reached :stage :qa}]]}]
      (is (not (explain/actionable-by? r {} "seb"))
          "nothing in either branch is anyone's to do")
      (is (= 5 (explain/actionability r))
          "and it ranks as its most actionable branch, not last"))))

(deftest an-alternative-with-one-open-branch-is-anyone's-work
  (testing "a choice is as reachable as its easiest option"
    (let [r {:reason :alternatives
             :options [[{:reason :time/not-elapsed :duration "P7D"
                         :since :ticket/create}]
                       [{:reason :fact/missing :path [:category]}]]}]
      (is (explain/actionable-by? r {} "seb"))
      (is (zero? (explain/actionability r))))))

(deftest role-bound-alternatives-follow-the-role
  (let [roles {:triager {:members ["seb"]}}
        r {:reason :alternatives
           :options [[{:reason :role/unsatisfied :role :triager
                       :path [:kind] :by "rando"}]]}]
    (is (explain/actionable-by? r roles "seb"))
    (is (not (explain/actionable-by? r roles "rando"))
        "a branch only its role can take is not everyone's work")))

(deftest a-role-bound-fact-is-its-role's-work
  (let [roles {:handlers {:members ["seb"]}}
        r {:reason :fact/missing :path [:evidence] :role :handlers}]
    (is (explain/actionable-by? r roles "seb"))
    (is (not (explain/actionable-by? r roles "rando"))
        "a fact only a member's assertion counts for is not everyone's work")
    (is (explain/actionable-by? (dissoc r :role) roles "rando")
        "a fact without a role stays anyone's")))

(def ^:private choice-roles
  {:lead {:members ["lea"]} :admin {:members ["adm"]} :owner {:members ["oz" "olga"]}})

(defn- guarded-blocks
  "Explain a fresh ticket whose :done stage waits on `guard`."
  [roles guard]
  (let [t (Instant/parse "2026-07-08T10:00:00Z")]
    (explain/explain
     {:process/id :choice :process/version 1 :process/roles roles
      :process/stages
      [{:stage/id :open :stage/sticky? true}
       {:stage/id :done :after [:open]
        :guards [guard]}]}
     [(event/create-ticket {:ticket #uuid "00000000-0000-0000-0000-0000000000c1"
                            :actor "seb" :at t :title "a nested choice"
                            :process :choice})]
     t roles)))

(defn- choice-blocks
  "The blocks of a choice nested three deep, with one role-bound step at
  each depth and a step anyone may take."
  [roles]
  (guarded-blocks roles [:or [:signed-by :lead [:ok]]
                         [:or [:and [:fact [:note]] [:signed-by :admin [:ok]]]
                          [:or [:signed-by :owner [:ok]]
                           [:elapsed-since :ticket/create "P7D"]]]]))

(deftest a-role-bound-step-in-a-choice-names-its-members-at-any-depth
  (let [blocks (choice-blocks choice-roles)
        outer (-> blocks first :missing first)
        middle (get-in outer [:options 1 0])
        inner (get-in middle [:options 1 0])]
    (testing "each depth carries the members of its own role"
      (is (= [:alternatives :alternatives :alternatives]
             (map :reason [outer middle inner])))
      (is (= [:lead ["lea"]] ((juxt :role :members) (get-in outer [:options 0 0]))))
      (is (= [:admin ["adm"]] ((juxt :role :members) (get-in middle [:options 0 1]))))
      (is (= [:owner ["olga" "oz"]] ((juxt :role :members) (get-in inner [:options 0 0])))))
    (testing "a step no role binds claims no members"
      (is (not (contains? (get-in middle [:options 0 0]) :members)))
      (is (not (contains? (get-in inner [:options 1 0]) :members)))
      (is (not-any? #(contains? % :members) [outer middle inner])))
    (testing "the options stay vectors of vectors"
      (doseq [{:keys [options]} [outer middle inner]]
        (is (vector? options))
        (is (every? vector? options))))
    (testing "the text names every member"
      (let [text (explain/render blocks)]
        (doseq [who [":lead (lea)" ":admin (adm)" ":owner (olga, oz)"]]
          (is (str/includes? text who)))
        (is (not (str/includes? text "nobody holds it")))))))

(deftest only-an-empty-role-in-a-choice-is-held-by-nobody
  (let [text (explain/render (choice-blocks (assoc choice-roles :admin {:members []})))]
    (is (str/includes? text ":admin (nobody holds it)"))
    (is (str/includes? text ":lead (lea)"))
    (is (str/includes? text ":owner (olga, oz)"))))

(deftest a-hidden-choice-names-the-roles-it-waits-on
  ;; every step is role-bound or a wait, so only membership opens the choice
  (let [blocks (guarded-blocks choice-roles
                               [:or [:signed-by :lead [:ok]]
                                [:or [:signed-by :owner [:ok]]
                                 [:elapsed-since :ticket/create "P7D"]]])
        view #(first (explain/for-actor blocks choice-roles %))]
    (testing "a member of any branch's role is offered the whole choice"
      (doseq [who ["lea" "olga"]]
        (is (= (:missing (first blocks)) (:missing (view who))))
        (is (zero? (:hidden (view who))))
        (is (not (contains? (view who) :waiting-on)))))
    (testing "anyone else, a member of an unrelated role included, learns whom it waits on"
      (doseq [who ["rando" "adm"]]
        (is (= [] (:missing (view who))))
        (is (= 1 (:hidden (view who))))
        (is (= [{:role :lead :members ["lea"]} {:role :owner :members ["olga" "oz"]}]
               (:waiting-on (view who))))))))

(deftest a-role-that-is-no-keyword-is-left-out-of-waiting-on
  (doseq [odd ["admin" {:a 1}]
          [guard waiting-on] [[[:or [:signed-by :lead [:ok]] [:signed-by odd [:ok]]]
                               [{:role :lead :members ["lea"]}]]
                              [[:or [:signed-by odd [:ok]]
                                [:elapsed-since :ticket/create "P7D"]]
                               nil]]]
    (testing (pr-str guard)
      (let [[b :as blocks] (explain/for-actor (guarded-blocks choice-roles guard)
                                              choice-roles "rando")]
        (is (= 1 (:hidden b)))
        (is (= waiting-on (:waiting-on b)))
        (is (string? (explain/render blocks)))))))

(deftest a-choice-nobody-can-complete-waits-on-no-role
  (let [blocks (guarded-blocks choice-roles
                               [:or [:and [:signed-by :lead [:ok]]
                                     [:not [:stage-reached :open]]]])
        [b] (explain/for-actor blocks choice-roles "lea")]
    (is (:impossible? b))
    (is (= 1 (:hidden b)))
    (is (not (contains? b :waiting-on))
        "lea's signature would not open the stage")))
