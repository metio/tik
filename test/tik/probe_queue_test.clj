;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.probe-queue-test
  "The queue of change-driven probes: properties over generated sequences
  of events, requests and ends, and the exact times of its delays."
  (:require [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [malli.core :as m]
            [tik.probe-queue :as queue]))

(def ^:private quiet 10000)

(def ^:private gen-step
  (let [ticket (gen/elements [:a :b :c])]
    (gen/frequency
     [[4 (gen/fmap (fn [ms] [:wait ms]) (gen/choose 0 30000))]
      [1 (gen/return [:wait 700000])]
      [4 (gen/fmap (fn [t] [:change t]) ticket)]
      [3 (gen/fmap (fn [[t who]] [:request t who]) (gen/tuple ticket (gen/elements ["ann" "ben"])))]
      [5 (gen/return [:start])]
      [5 (gen/fmap (fn [a] [:end a])
                   (gen/elements [{:outcome :ran} {:outcome :failed} {:outcome :unprobeable}
                                  {:outcome :blocked} {:outcome :blocked :busy? true}]))]])))

(defn- play
  "The world after `steps`: the queue :q, the clock :now, every start as
  {:ticket :run :at}, every end as {:ticket :run :at :answer}, and every
  request as {:ticket :run :at :started}, :started being the number of
  starts before it."
  [steps]
  (reduce (fn [{:keys [q now starts] :as w} [op x who]]
            (case op
              :wait (update w :now + x)
              :change (assoc w :q (queue/changed q x now quiet))
              :request (let [[q' {:keys [run]}] (queue/requested q x who 2)]
                         (cond-> (assoc w :q q')
                           run (update :requests conj {:ticket x :run run :at now :started (count starts)})))
              :start (if-let [t (queue/next-run q now)]
                       (let [q' (queue/start q t :p)]
                         (-> (assoc w :q q')
                             (update :starts conj {:ticket t :run (:run (:running q')) :at now})))
                       w)
              :end (if-let [{:keys [ticket run]} (:running q)]
                     (-> (assoc w :q (queue/finished q now x))
                         (update :ends conj {:ticket ticket :run run :at now :answer x}))
                     w)))
          {:q (queue/fresh "e") :now 1000000 :starts [] :ends [] :requests []}
          steps))

(def ^:private gen-steps (gen/vector gen-step 0 80))

(defspec every-queue-keeps-its-shape-and-runs-one-probe-at-a-time 200
  (prop/for-all [steps gen-steps]
    (let [{:keys [q starts ends]} (play steps)]
      (and (m/validate queue/Queue q)
           (<= 0 (- (count starts) (count ends)) 1)
           (every? true? (map (fn [s e] (= (:run s) (:run e))) starts ends))
           (apply distinct? 0 (map :run starts))))))

(defspec a-request-is-served-by-a-run-that-started-after-it 200
  (prop/for-all [steps gen-steps]
    (let [{:keys [starts requests]} (play steps)]
      (every? (fn [{:keys [run ticket started]}]
                (if-let [i (first (keep-indexed (fn [i s] (when (= run (:run s)) i)) starts))]
                  (and (<= started i) (= ticket (:ticket (nth starts i))))
                  true))
              requests))))

(defspec a-ticket-rests-between-two-of-its-runs 200
  (prop/for-all [steps gen-steps]
    (let [{:keys [starts ends]} (play steps)]
      (every? (fn [{:keys [ticket at run]}]
                (every? #(<= queue/gap-ms (- at (:at %)))
                        (filter #(and (= ticket (:ticket %)) (< (:run %) run)
                                      ;; an answer that is dropped takes its time along
                                      (< (- at (:at %)) queue/keep-ended-ms))
                                ends)))
              starts))))

(defspec every-request-is-answered-once-the-queue-runs-dry 200
  (prop/for-all [steps gen-steps]
    (let [{:keys [q now requests]} (play steps)
          recent (filter #(< (- now (:at %)) 600000) requests)
          [q now] (loop [q q now now n 0]
                    (cond
                      (= 50 n) [q now]
                      (:running q) (recur (queue/finished q now {:outcome :ran}) (+ now 1000) (inc n))
                      :else (if-let [t (queue/next-run q now)]
                              (recur (queue/start q t :p) now (inc n))
                              (recur q (+ now 11000) (inc n)))))]
      (every? #(= :ended (:state (queue/request-state q (:ticket %) (:run %) now))) recent))))

(defn- ran [q now answer]
  (queue/finished (queue/start q (queue/next-run q now) :p) now answer))

(deftest a-burst-costs-one-probe-after-the-quiet-and-a-minute-at-most
  (let [q (-> (queue/fresh "e") (queue/changed :a 0 quiet) (queue/changed :a 5000 quiet))]
    (is (nil? (queue/next-run q 14999)))
    (is (= :a (queue/next-run q 15000)))
    (is (= 1 (count (:waiting q)))))
  (testing "a ticket that never gets quiet"
    (let [q (reduce #(queue/changed %1 :a %2 quiet) (queue/fresh "e") (range 0 60001 5000))]
      (is (nil? (queue/next-run q 59999)))
      (is (= :a (queue/next-run q 60000))))))

(deftest requests-go-first-and-share-a-run
  (let [q (queue/changed (queue/fresh "e") :old 0 quiet)
        [q a] (queue/requested q :b "ann" 20)
        [q b] (queue/requested q :b "ben" 20)
        [q c] (queue/requested q :a "ann" 20)]
    (is (= (:run a) (:run b)) "two requests for a waiting ticket are one run")
    (is (< (:run b) (:run c)))
    (is (= :b (queue/next-run q 20000)) "the first request, before the event that came earlier")
    (let [q (queue/start q :b :p)
          [q d] (queue/requested q :b "ben" 20)
          [q e] (queue/requested q :b "ann" 20)]
      (is (nil? (queue/next-run q 20000)) "one at a time")
      (is (= (:run d) (:run e)) "a request during the run causes exactly one more")
      (is (< (:run a) (:run d)))
      (is (= :running (:state (queue/request-state q :b (:run a) 20000))))
      (is (= :waiting (:state (queue/request-state q :b (:run d) 20000))))
      (let [q (queue/finished q 20000 {:outcome :ran})]
        (is (= :ended (:state (queue/request-state q :b (:run a) 20000))))
        (is (= :waiting (:state (queue/request-state q :b (:run d) 20000))))
        (is (= :a (queue/next-run q 20000)) ":b rests, and holds up nobody")))))

(deftest an-actor-waits-for-a-bounded-number-of-tickets
  (let [[q _] (queue/requested (queue/fresh "e") :a "ann" 2)
        [q _] (queue/requested q :b "ann" 2)]
    (is (= [q {:over 2}] (queue/requested q :c "ann" 2)))
    (is (:run (second (queue/requested q :a "ann" 2))) "an entry it already waits on costs nothing")
    (is (:run (second (queue/requested q :c "ben" 2))) "each actor has its own count")))

(deftest a-failing-ticket-waits-longer-each-time-and-holds-up-nobody
  (doseq [answer [{:outcome :failed} {:outcome :blocked :busy? true}]]
    (let [delays (loop [q (queue/changed (queue/fresh "e") :a 0 0) now 0 acc []]
                   (if (= 6 (count acc))
                     acc
                     (let [q (ran q now answer)
                           at (first (filter #(queue/next-run q %) (range now (+ now 700000) 1000)))]
                       (recur q at (conj acc (- at now))))))]
      (is (= [60000 120000 240000 480000 600000 600000] delays) (pr-str answer))))
  (let [q (-> (queue/fresh "e") (queue/changed :a 0 0) (ran 0 {:outcome :failed}))]
    (is (= 1 (get-in q [:waiting :a :failures])))
    (is (= :b (queue/next-run (queue/changed q :b 1000 0) 1000)))
    (let [[q _] (queue/requested q :a "ann" 20)]
      (is (nil? (queue/next-run q 9999)))
      (is (= :a (queue/next-run q 10000)) "a request waits for the rest, not for the delay")
      (is (= 2 (get-in (ran q 10000 {:outcome :failed}) [:waiting :a :failures]))
          "and the count of failures in a row goes on")))
  (testing "a busy clone is no failure"
    (is (zero? (get-in (ran (queue/changed (queue/fresh "e") :a 0 0) 0 {:outcome :blocked :busy? true})
                       [:waiting :a :failures]))))
  (testing "a blocked ticket waits for its next event"
    (is (empty? (:waiting (ran (queue/changed (queue/fresh "e") :a 0 0) 0 {:outcome :blocked}))))))

(deftest answers-are-kept-for-a-while-and-in-a-bounded-number
  (let [q (reduce (fn [q i] (ran (queue/changed q i i 0) i {:outcome :ran}))
                  (queue/fresh "e") (range 1100))]
    (is (= queue/most-ended (count (:ended q))))
    (is (contains? (:ended q) 1099))
    (is (not (contains? (:ended q) 0)))
    (is (some? (queue/request-state q 1099 1100 2000)))
    (is (nil? (queue/request-state q 1099 1100 (+ 1099 queue/keep-ended-ms))))))

(deftest a-dropped-entry-leaves-what-came-after-it-was-read
  (let [q (queue/changed (queue/fresh "e") :a 0 0)
        entry (get-in q [:waiting :a])]
    (is (empty? (:waiting (queue/dropped q :a entry))))
    (is (seq (:waiting (queue/dropped (queue/changed q :a 5 0) :a entry))) "a later event")
    (is (seq (:waiting (queue/dropped (first (queue/requested q :a "ann" 9)) :a entry))) "a request")))
