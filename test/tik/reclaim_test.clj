;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.reclaim-test
  "The rule by which a probe takes back a fact of its role, judged over
  hand-built ticket states: which paths it covers, whose signature it
  leaves alone, and who may ask for it."
  (:require [clojure.test :refer [deftest is testing]]
            [tik.reclaim :as reclaim]
            [tik.reduce :as red])
  (:import (java.time Instant)))

(def ^:private process
  {:process/id :p :process/version 1
   :process/stages
   [{:stage/id :opened}
    {:stage/id :standing :guards [[:and [:fact [:standing]] [:signed-by :bridge [:standing]]]]}
    {:stage/id :headed :guards [[:or [:signed-by :maintainer [:head]] [:signed-by :bridge [:head]]]]}
    {:stage/id :handed :guards [[:signed-by :resolver [:handback]]]}
    {:stage/id :unheld :guards [[:not [:signed-by :bridge [:held]]]]}
    {:stage/id :apart :guards [[:signed-by :bridge [:actors]]
                               [:not [:different-person [:actors] [:verdict]]]]}]})

(def ^:private roles
  {:bridge {:members ["github" "mini"]}
   :maintainer {:members ["seb"]}
   :resolver {:members ["mini"]}})

(def ^:private t0 (Instant/parse "2026-12-28T10:00:00Z"))

(defn- state
  "The ticket state after `steps`, each [type actor path value], every one
  naming the step before it as its parent unless it says :parent."
  [& steps]
  (red/ticket-state
   (into [{:event/id "e0" :event/type :ticket/create :event/at t0
           :event/actor "seb" :event/parents #{} :event/body {}}]
         (map-indexed (fn [i [type actor path value parent]]
                        {:event/id (str "e" (inc i)) :event/type type
                         :event/at (.plusSeconds ^Instant t0 (long (inc i))) :event/actor actor
                         :event/parents #{(or parent (str "e" i))}
                         :event/body (cond-> {:fact/path path}
                                       (= :fact/assert type) (assoc :fact/value value)
                                       (not= :fact/assert type) (assoc :fact/reason "wrong"))}))
         steps)))

(defn- reclaims?
  "Does `actor`, probing for `role`, take back `path` = `value` in `st`?"
  [role actor st path value]
  (reclaim/reclaims? (reclaim/rule process roles role actor) st path value))

(deftest a_role_name_is_read_with_or_without_its_colon
  (is (= :bridge (reclaim/role-named "bridge") (reclaim/role-named ":bridge")))
  (is (= :team/bridge (reclaim/role-named "team/bridge")))
  (doseq [bad ["" " " ":" "::bridge" "the bridge" "bridge " "[:bridge]" "a/b/c" "1" true nil]]
    (is (nil? (reclaim/role-named bad)) (pr-str bad))))

(deftest an_equal_value_of_an_outsider_is_taken_back
  (let [st (state [:fact/assert "sup" [:standing] :current])]
    (is (true? (reclaims? :bridge "github" st [:standing] :current)))
    (testing "not when the value differs"
      (is (false? (reclaims? :bridge "github" st [:standing] :detached))))
    (testing "not by an actor outside the role"
      (is (nil? (reclaim/rule process roles :bridge "sup")))
      (is (nil? (reclaim/rule process roles :unknown "github")))
      (is (false? (reclaims? :bridge "sup" st [:standing] :current))))))

(deftest a_signature_the_definition_trusts_stays
  (testing "of another member of the role"
    (is (false? (reclaims? :bridge "github" (state [:fact/assert "mini" [:standing] :current])
                           [:standing] :current))))
  (testing "of a member of another role that reads the path"
    (is (false? (reclaims? :bridge "github" (state [:fact/assert "seb" [:head] "abc"]) [:head] "abc")))
    (is (true? (reclaims? :bridge "github" (state [:fact/assert "sup" [:head] "abc"]) [:head] "abc"))))
  (testing "but holding a role that does not read the path is no trust in it"
    (is (true? (reclaims? :bridge "github" (state [:fact/assert "seb" [:standing] :current])
                          [:standing] :current)))))

(deftest only_paths_read_through_the_named_role_are_covered
  (let [st (state [:fact/assert "sup" [:handback] :due] [:fact/assert "sup" [:held] true]
                  [:fact/assert "sup" [:other] 1])]
    (is (false? (reclaims? :bridge "mini" st [:handback] :due)) "read through another role")
    (is (true? (reclaims? :resolver "mini" st [:handback] :due)) "the same actor, that role named")
    (is (false? (reclaims? :bridge "github" st [:held] true)) "read only under :not")
    (is (false? (reclaims? :bridge "github" st [:other] 1)) "read by no guard")))

(deftest a_fact_that_is_not_present_is_left
  (doseq [[why st] {"absent" (state)
                    "retracted" (state [:fact/assert "sup" [:standing] :current]
                                       [:fact/retract "sup" [:standing]])
                    "disputed" (state [:fact/assert "sup" [:standing] :current]
                                      [:fact/dispute "seb" [:standing]])
                    "conflicted" (state [:fact/assert "sup" [:standing] :current "e0"]
                                        [:fact/assert "x" [:standing] :detached "e0"])}]
    (is (= why (name (:status (red/fact-status st [:standing])))) "the state is what the case says")
    (doseq [value [:current :detached nil]]
      (is (false? (reclaims? :bridge "github" st [:standing] value)) why))))

(deftest one_actor_never_comes_to_sign_both_sides_of_a_different_person_pair
  (let [actors [:fact/assert "sup" [:actors] :ready]]
    (is (false? (reclaims? :bridge "github" (state actors [:fact/assert "github" [:verdict] :ok])
                           [:actors] :ready)))
    (is (true? (reclaims? :bridge "mini" (state actors [:fact/assert "github" [:verdict] :ok])
                          [:actors] :ready))
        "another member of the role takes it back")
    (is (true? (reclaims? :bridge "github" (state actors) [:actors] :ready))
        "the other side is not signed yet")
    (testing "written the other way round"
      (let [swapped (assoc process :process/stages
                           [{:stage/id :apart :guards [[:signed-by :bridge [:actors]]
                                                       [:different-person [:verdict] [:actors]]]}])]
        (is (false? (reclaim/reclaims? (reclaim/rule swapped roles :bridge "github")
                                       (state actors [:fact/assert "github" [:verdict] :ok])
                                       [:actors] :ready)))))))

(deftest who_may_reclaim_is_judged_once_before_any_probe
  (let [unread (lazy-seq (throw (ex-info "the contexts were read" {})))
        named {:roles roles}
        other {:roles {:maintainer {:members ["seb"]}}}
        no-member "sup is no member of the role :bridge"]
    (testing "a register that names the role decides alone"
      (is (nil? (reclaim/refusal :bridge "github" roles unread)))
      (is (= no-member (reclaim/refusal :bridge "sup" roles unread)))
      (is (= no-member (reclaim/refusal :bridge "sup" roles []))))
    (doseq [register [nil {:maintainer {:members ["seb"]}}]]
      (testing "otherwise the definitions of the selected tickets do"
        (is (nil? (reclaim/refusal :bridge "github" register [other named])))
        (is (= no-member (reclaim/refusal :bridge "sup" register [other named])))
        (is (= "neither the store's role source nor the definition of a selected ticket names the role :bridge"
               (reclaim/refusal :bridge "github" register [other]))))
      (testing "and nothing is refused without a ticket"
        (is (nil? (reclaim/refusal :bridge "sup" register [])))))))
