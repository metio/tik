;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.rank-test
  "The laws of tik.rank over generated boards: the order is total, every
  candidate is ranked or held back once with a reason that is true, begun
  work stands first, no prefix of the list exceeds a repository's limit,
  and old tickets start in order of age however much begun work arrives."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.event :as event]
            [tik.explain :as explain]
            [tik.guard :as guard]
            [tik.next :as next-lens]
            [tik.rank :as rank]
            [tik.reduce :as red]
            [tik.stage :as stage])
  (:import (java.time Duration Instant)
           (java.util Random UUID)))

(def ^:private ^Instant now (Instant/parse "2026-12-26T12:00:00Z"))
(defn- hours-ago ^Instant [h] (.minus now (Duration/ofHours h)))
(defn- id-of [n] (UUID/fromString (format "%08x-7c1a-4000-8000-000000000000" (bit-and 0xffffffff (* 0x11111111 (long n))))))

;; ------------------------------------------------------------ boards

(def ^:private stage-roles [[:conflicting :resolver] [:changes-requested :worker]])

(defn- standing
  "What a ticket whose turn is `role`'s by `source` looks like."
  [source role]
  (case source
    :declared {:current #{:todo} :waits-on #{role} :open #{}
               :acts-next {:kind :declared :steps [{:stage :todo :roles [role]}]}}
    ;; the derived answer names a role whose turn it is not
    :stage {:current #{(if (= :resolver role) :conflicting :changes-requested)} :waits-on #{} :open #{:merged}
            :acts-next {:kind :derived :steps [{:stage :merged :roles [:verifier]}]}}
    :derived {:current #{:planned} :waits-on #{} :open #{:proposed}
              :acts-next {:kind :derived :steps [{:stage :proposed :roles [role]}]}}
    :none {:current #{:planned} :waits-on #{} :open #{} :acts-next {:kind :nobody :waits-for [:time]}}))

(defn- ticket
  [n {:keys [source role begun? group hours upstreams] :or {source :declared role :worker hours 1}}]
  (let [{:keys [current acts-next] :as s} (standing source role)
        entry (select-keys s [:current :waits-on :open])]
    {:ticket (id-of n) :title (str "t" n) :current current :acts-next acts-next
     ;; the ticket was somebody else's before
     :trail [{:at (hours-ago 1000) :current #{:new} :waits-on #{:maintainer} :open #{}}
             (assoc entry :at (hours-ago hours))]
     :facts (cond-> {} begun? (assoc [:pr :url] "https://x/1") group (assoc [:repo] group))
     :blocked-by (mapv id-of upstreams)}))

(def ^:private gen-board
  "{:tickets :role :order :readings}: begun and new tickets, every source
  of a role and none, dependencies, full and free repositories, running
  and unstartable tickets, and few distinct waits, so that ties arise."
  (gen/let [specs (gen/vector
                   (gen/hash-map :source (gen/elements [:declared :declared :stage :derived :none])
                                 :role (gen/elements [:worker :worker :worker :resolver])
                                 :begun? gen/boolean
                                 :group (gen/elements ["a" "a" "b" "c" nil])
                                 :hours (gen/elements [0 1 1 5 47 48 49 90 90 200])
                                 :upstreams (gen/frequency [[5 (gen/return [])]
                                                            [1 (gen/vector (gen/choose 0 14) 1 2)]])
                                 :state (gen/frequency [[6 (gen/return nil)] [1 (gen/return :running)]
                                                        [1 (gen/return :unstartable)]]))
                   0 15)
            preset (gen/elements [:finish-first :finish-first :oldest-first])
            limit (gen/elements [nil 0 1 2 3 5])
            role (gen/elements [:worker :worker :resolver])
            open (gen/map (gen/elements ["a" "b"]) (gen/choose 0 5))
            slots (gen/choose 0 3)
            given (gen/vector gen/boolean 4)]
    (let [with (fn [state] (for [[n s] (map-indexed vector specs) :when (= state (:state s))] (id-of n)))
          keep-given (fn [m] (into {} (keep (fn [[k present?]] (when present? (find m k))))
                                   (map vector [:open :slots :running :unstartable]
                                        ;; most boards come with every reading
                                        (if (every? false? (take 2 given)) given (repeat true)))))]
      {:tickets (map-indexed ticket specs)
       :role role
       :order (cond-> {:preset preset :stage-roles stage-roles}
                limit (assoc :limit limit :holds-new [:worker] :group [:repo] :begun [:pr :url]))
       :readings (keep-given {:open open :slots slots :running (vec (with :running))
                              :unstartable (zipmap (with :unstartable) (repeat "parked"))})})))

(defn- run [{:keys [tickets role order readings]}]
  (rank/rank tickets role order readings now))

(defn- begun-ticket? [t] (contains? (:facts t) [:pr :url]))
(defn- by-ticket [tickets] (into {} (map (juxt :ticket identity)) tickets))
(defn- old-one? [ranked-ticket] (= :oldest (get-in ranked-ticket [:why :key])))

;; ------------------------------------------------------------ the laws

(defspec the-order-of-the-input-does-not-decide 300
  (prop/for-all [[board shuffled] (gen/let [b gen-board
                                            s (gen/shuffle (vec (:tickets b)))]
                                    [b (assoc b :tickets s)])]
    (= (run board) (run shuffled))))

(defn- roles-of
  "Whose turn `t` is, read off how the generator made it."
  [{:keys [current acts-next]}]
  (cond (= :declared (:kind acts-next)) (set (mapcat :roles (:steps acts-next)))
        (current :conflicting) #{:resolver}
        (current :changes-requested) #{:worker}
        :else (set (mapcat :roles (:steps acts-next)))))

(defspec every-candidate-is-ranked-or-held-back-once 300
  (prop/for-all [{:keys [tickets role order] :as board} gen-board]
    (let [{:keys [ranked held unowned]} (run board)
          marks-begun? (:begun (rank/check-order order))]
      (and (= (sort (map :ticket (filter #(contains? (roles-of %) role) tickets)))
              (sort (map :ticket (concat ranked held))))
           (= (sort (map :ticket (filter #(and marks-begun? (begun-ticket? %) (empty? (roles-of %))) tickets)))
              (sort (map :ticket unowned)))))))

(defspec begun-work-stands-before-new-work 300
  (prop/for-all [board (gen/such-that #(= :finish-first (:preset (:order %))) gen-board 100)]
    (let [rest-of (remove old-one? (:ranked (run board)))]
      (and (= rest-of (concat (filter :begun rest-of) (remove :begun rest-of)))
           (<= (count (filter old-one? (:ranked (run board)))) 1)))))

(defspec no-prefix-of-the-list-exceeds-a-limit 300
  (prop/for-all [{:keys [tickets role order readings] :as board} gen-board]
    (let [{:keys [limit]} order
          {:keys [ranked]} (run board)
          running (set (:running readings))
          busy (frequencies (for [t tickets :when (and (running (:ticket t)) (not (begun-ticket? t)))]
                              (get-in t [:facts [:repo]])))]
      (or (nil? limit) (nil? (:open readings)) (not= :worker role)
          (every? (fn [[group n]]
                    (<= (+ n (get-in readings [:open group] 0) (get busy group 0)) limit))
                  (dissoc (frequencies (map :group (remove :begun ranked))) nil))))))

(defn- wait-of
  "The start of the wait the generator gave `t`."
  [t]
  (:at (peek (:trail t))))

(defn- values-of
  "What each key compares of ticket `t`, larger first, computed from the
  board without tik.rank."
  [{:keys [tickets order readings]} t]
  (let [group (get-in t [:facts [:repo]])
        flag #(if % 1 0)]
    {:begun (flag (begun-ticket? t))
     :frees-limit (flag (and (begun-ticket? t) group (:limit order) (:open readings)
                             (>= (get-in readings [:open group] 0) (:limit order))))
     :blocks-others (count (filter #(some #{(:ticket t)} (:blocked-by %)) tickets))
     :waited (- (inst-ms (wait-of t)))}))

(defn- true-why? [board at a b]
  (let [ks (:keys (rank/check-order (:order board)))
        {:keys [key this next]} (:why a)]
    (case key
      :last (nil? b)
      :oldest (and (= (:since a) (wait-of (at (:ticket a))))
                   (not (.isAfter ^Instant (:since a) (hours-ago 48)))
                   (every? #(not (.isBefore ^Instant (:since %) (:since a))) (:ranked (run board))))
      (let [x (values-of board (at (:ticket a)))
            y (values-of board (at (:ticket b)))
            differs (first (remove #(= (x %) (y %)) ks))]
        (if (= :id key)
          (and (nil? differs) (neg? (compare this next)) (= this (str (:ticket a))) (= next (str (:ticket b))))
          (and (= key differs)
               (> (x key) (y key))
               (= [this next]
                  (case key
                    :waited [(wait-of (at (:ticket a))) (wait-of (at (:ticket b)))]
                    :blocks-others [(x key) (y key)]
                    [true false]))))))))

(defn- true-because? [{:keys [tickets role order readings]} at ranked h]
  (let [t (at (:ticket h))
        running? (set (:running readings))
        group (get-in t [:facts [:repo]])
        busy (count (filter #(and (running? (:ticket %)) (not (begun-ticket? %)) (= group (get-in % [:facts [:repo]])))
                            tickets))
        {:keys [reason ahead] :as because} (:because h)
        limited? (and (= :worker role) (:limit order) (:open readings) group (not (begun-ticket? t)))]
    (case (cond (running? (:ticket t)) :running
                (seq (:blocked-by t)) :depends-on
                (contains? (:unstartable readings) (:ticket t)) :unstartable
                limited? :limit)
      :running (= {:reason :running} because)
      :depends-on (= {:reason :depends-on :upstreams (distinct (:blocked-by t))} because)
      :unstartable (= {:reason :unstartable :note "parked"} because)
      :limit (let [open (get-in readings [:open group] 0)]
               (and (= {:reason :limit :group group :open open :running busy :ahead ahead :limit (:limit order)} because)
                    (>= (+ open busy ahead) (:limit order))
                    (<= ahead (count (filter #(and (= group (:group %)) (not (:begun %))) ranked)))))
      (do (println "held back without cause:" reason) false))))

(defspec every-reason-is-true 500
  (prop/for-all [{:keys [tickets] :as board} gen-board]
    (let [at (by-ticket tickets)
          {:keys [ranked held]} (run board)]
      (and (every? (fn [[a b]] (true-why? board at a b)) (map vector ranked (concat (rest ranked) [nil])))
           (every? #(true-because? board at ranked %) held)
           (every? #(= (:since %) (wait-of (at (:ticket %)))) (concat ranked held))))))

(deftest an-old-new-ticket-of-a-full-repository-stays-held-back
  (let [tickets [(ticket 1 {:group "a" :hours 900}) (ticket 2 {:group "b" :begun? true}) (ticket 3 {:group "b"})]
        order {:preset :finish-first :limit 2 :holds-new [:worker]}
        {:keys [ranked held]} (rank/rank tickets :worker order {:open {"a" 2} :slots 3 :running []} now)]
    (is (= [(id-of 2) (id-of 3)] (map :ticket ranked)))
    (is (= [[(id-of 1) {:reason :limit :group "a" :open 2 :running 0 :ahead 0 :limit 2}]]
           (map (juxt :ticket :because) held)))))

;; ------------------------------------------------------------ old tickets

(defn- simulate
  "The old tickets in the order they started within 100 steps of an hour,
  and the most tickets one ranking moved: 12 new tickets waiting for
  weeks, and two begun ones arriving per step, more than `slots` sessions
  of one to four steps serve."
  [{:keys [slots seed order unstartable waits]}]
  (let [rnd (Random. seed)
        old (for [n (range 12)] {:n n :spec {:hours (waits n)}})
        old? (set (map (comp id-of :n) old))]
    (loop [step 0, waiting (vec old), running {}, started [], moved 0, n 12]
      (if (= 100 step)
        {:started (filterv old? started) :moved moved}
        (let [t (.plus now (Duration/ofHours step))
              running (into {} (remove (fn [[_ {:keys [until]}]] (<= (long until) step))) running)
              arrivals (when (< (count waiting) 24)
                         (for [i (range 2)] {:n (+ n i) :spec {:begun? true :hours (- step)}}))
              waiting (into waiting arrivals)
              [waiting running started moved]
              (loop [waiting waiting, running running, started started, moved moved]
                (let [{:keys [ranked]} (rank/rank (map #(ticket (:n %) (:spec %)) (concat waiting (map :item (vals running))))
                                                  :worker order
                                                  {:slots slots :running (vec (keys running))
                                                   :unstartable (into {} (map (fn [u] [(id-of u) "archived"])) unstartable)}
                                                  t)
                      moved (max moved (count (filter old-one? ranked)))
                      id (:ticket (first ranked))]
                  (if (or (nil? id) (= slots (count running)))
                    [waiting running started moved]
                    (let [item (first (filter #(= id (id-of (:n %))) waiting))]
                      (recur (filterv #(not= item %) waiting)
                             (assoc running id {:item item :until (+ step 1 (.nextInt rnd 4))})
                             (conj started id) moved)))))]
          (recur (inc step) waiting running started moved (+ n 2)))))))

(defn- distinct-waits
  "How many hours old ticket `n` has waited: the smaller `n`, the longer."
  [n]
  (- 900 (* 10 (long n))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} old-tickets-start-in-order-of-age
  (doseq [slots [2 3]
          seed (range 3)
          [unstartable waits] [[[] distinct-waits] [[0] distinct-waits] [[4] distinct-waits] [[] (constantly 900)]]]
    (testing (str slots " slots, seed " seed ", unstartable " unstartable)
      (let [{:keys [started moved]} (simulate {:slots slots :seed seed :order {:preset :finish-first}
                                               :unstartable unstartable :waits waits})]
        (is (= (map id-of (remove (set unstartable) (range 12))) started))
        (is (= 1 moved))))))

(deftest without-the-rule-begun-work-starves-old-tickets
  (let [order (dissoc (rank/check-order {:preset :finish-first}) :oldest-after)]
    (is (> 12 (count (:started (simulate {:slots 2 :seed 0 :order order :unstartable [] :waits distinct-waits})))))))

(deftest one-old-ticket-moves-only-while-no-older-one-runs
  (let [old (ticket 1 {:hours 100})
        older (ticket 2 {:hours 200})
        begun (ticket 3 {:begun? true})
        keys-of (fn [readings & tickets]
                  (map (juxt :ticket (comp :key :why))
                       (:ranked (rank/rank tickets :worker {:preset :finish-first} readings now))))]
    (is (= [[(id-of 1) :oldest] [(id-of 3) :last]] (keys-of {:slots 2 :running []} old begun)))
    (is (= [[(id-of 3) :begun] [(id-of 1) :last]] (keys-of {:slots 2 :running [(id-of 2)]} old begun older))
        "the slot is taken while an older one runs")
    (is (= [[(id-of 2) :oldest] [(id-of 3) :last]] (keys-of {:slots 2 :running [(id-of 1)]} old begun older))
        "a younger one that runs takes no slot from it")
    (is (= [[(id-of 1) :oldest] [(id-of 3) :last]]
           (keys-of {:slots 2 :running [(id-of 2)]} old begun
                    (ticket 2 {:hours 200 :role :resolver})))
        "a running ticket that waits on another role takes none either")
    (is (= [[(id-of 3) :begun] [(id-of 1) :last]] (keys-of {:slots 1 :running []} old begun)))
    (is (= [[(id-of 3) :begun] [(id-of 4) :last]]
           (keys-of {:slots 2 :running []} (ticket 4 {:hours 47}) begun))
        "it has not waited two days")))

;; ------------------------------------------------------------ readings

(deftest a-missing-reading-switches-off-its-part-and-is-named
  (let [order {:preset :finish-first :limit 1 :holds-new [:worker]}
        tickets [(ticket 1 {:group "a" :hours 900}) (ticket 2 {:group "a" :begun? true :hours 2})
                 (ticket 3 {:group "b" :begun? true :hours 3})]
        all {:open {"a" 1} :slots 2 :running [] :unstartable {}}
        answer (fn [role readings]
                 (let [{:keys [ranked off]} (rank/rank tickets role order readings now)]
                   [(map (comp #(subs % 0 1) str :ticket) ranked) off]))]
    (is (= [["2" "3"] []] (answer :worker all)) "the full repository first, its new ticket held back")
    (is (= [["1" "3" "2"] [{:part :limit :needs [:open]} {:part :frees-limit :needs [:open]}]]
           (answer :worker (dissoc all :open))))
    (is (= [["2" "3"] [{:part :oldest :needs [:slots]}]] (answer :worker (dissoc all :slots))))
    (is (= [["2" "3"] [{:part :oldest :needs [:running]} {:part :running :needs [:running]}]]
           (answer :worker (dissoc all :running))))
    (is (= [["2" "3"] [{:part :oldest :slots 1}]] (answer :worker (assoc all :slots 1))))
    (is (= [["2" "3"] [{:part :unstartable :needs [:unstartable]}]] (answer :worker (dissoc all :unstartable))))
    (is (= [{:part :frees-limit :needs [:limit :open]} {:part :oldest :needs [:slots :running]}
            {:part :running :needs [:running]} {:part :unstartable :needs [:unstartable]}]
           (:off (rank/rank tickets :worker {:preset :finish-first} nil now))))
    (testing "a role outside :holds-new is held back by no limit and still compares by it"
      (let [tickets (for [t tickets] (assoc t :acts-next {:kind :declared :steps [{:stage :todo :roles [:resolver]}]}
                                            :trail [{:at (hours-ago 1) :current #{:todo} :waits-on #{:resolver} :open #{}}]))
            {:keys [ranked held off]} (rank/rank tickets :resolver order all now)]
        (is (= [(id-of 2) (id-of 3) (id-of 1)] (map :ticket ranked)))
        (is (= {:key :frees-limit :this true :next false} (:why (first ranked))))
        (is (= [[] []] [held off]))))))

;; ------------------------------------------------------------ refusals

(defn- refusal [f x]
  (try (f x) nil (catch clojure.lang.ExceptionInfo e [(:reason (ex-data e)) (ex-message e)])))

(deftest a-repository-has-one-name-however-the-fact-spells-it
  (let [board (into [(ticket 1 {:group :a :begun? true}) (ticket 2 {:group "b" :begun? true :hours 9})]
                    (for [[n g] [[3 :a] [4 "a"] [5 ":a"] [6 :b] [7 "b"]]] (ticket n {:group g})))
        order {:preset :finish-first :limit 5 :holds-new [:worker]}]
    (doseq [full ["a" ":a"]
            :let [{:keys [ranked held]} (rank/rank board :worker order {:open {full 5}} now)]]
      (testing full
        (is (= (map id-of [1 2 6 7]) (map :ticket ranked)))
        (is (= {:key :frees-limit :this true :next false} (:why (first ranked))))
        (is (= ["a" "b" "b" "b"] (map :group ranked)))
        (is (= (set (map id-of [3 4 5])) (set (map :ticket held))))
        (is (= #{[:limit "a"]} (set (map (comp (juxt :reason :group) :because) held))))))
    (testing "both spellings share the places of one repository"
      (is (= 2 (count (remove :begun (:ranked (rank/rank (take-last 5 board) :worker order {:open {"a" 4 "b" 4}} now)))))))
    (testing "two counts for one repository"
      (is (= [:rank/bad-readings :open]
             (try (rank/check-readings {:open {"a" 1 ":a" 2}})
                  (catch clojure.lang.ExceptionInfo e ((juxt :reason :field) (ex-data e)))))))))

(deftest many-stage-roles-cost-no-more-than-few
  (let [pairs (into (mapv #(vector (keyword (str "s" %)) :nobody) (range 40000)) stage-roles)
        board (mapv #(ticket % {:source :stage :role :resolver :hours %}) (range 1 834))
        ranking (future (rank/rank board :resolver {:preset :finish-first :stage-roles pairs} {} now))
        answer (deref ranking 20000 ::late)]
    (future-cancel ranking)
    (is (not= ::late answer))
    (is (= 833 (count (:ranked answer)))))
  (testing "the first pair whose stage is current decides"
    (is (= [:resolver :worker]
           (for [pairs [[[:b :resolver] [:a :worker] [:b :worker]] [[:a :worker] [:b :resolver]]]]
             (first (for [role [:worker :resolver]
                          :let [order {:preset :oldest-first :stage-roles pairs}
                                t (assoc (ticket 1 {:source :none}) :current #{:a :b})]
                          :when (seq (:ranked (rank/rank [t] role order {} now)))]
                      role)))))))

(deftest a-refusal-cuts-a-long-value-short
  (doseq [f [#(rank/check-order {:preset :finish-first :oldest-after (str/join (repeat 100000 "9"))})
             #(rank/check-order {(keyword (str/join (repeat 100000 "k"))) 1})
             #(rank/check-readings {:slots (vec (range 100000))})]]
    (is (> 400 (count (try (f) (catch clojure.lang.ExceptionInfo e (ex-message e))))))))

(deftest a-bad-order-is-refused-by-the-name-of-its-field
  (doseq [[order field] [[{:preset :nope} ":preset"]
                         [{:preset :finish-first :weights {}} ":weights"]
                         [{} ":keys"]
                         [{:keys []} ":keys"]
                         [{:keys [:waited :waited]} ":keys"]
                         [{:keys [:priority]} ":keys"]
                         [{:keys '(:waited)} ":keys"]
                         [{:keys [:begun]} ":begun"]
                         [{:keys [:frees-limit] :begun [:pr :url]} ":group"]
                         [{:preset :finish-first :begun :pr} ":begun"]
                         [{:preset :finish-first :group []} ":group"]
                         [{:preset :finish-first :oldest-after "2 days"} ":oldest-after"]
                         [{:preset :finish-first :oldest-after "-P2D"} ":oldest-after"]
                         [{:preset :finish-first :oldest-after nil} ":oldest-after"]
                         [{:preset :finish-first :oldest-after "P99999999999D"} ":oldest-after"]
                         [{:preset :finish-first :limit Long/MAX_VALUE} ":limit"]
                         [{:preset :finish-first :limit -1} ":limit"]
                         [{:preset :finish-first :limit "5"} ":limit"]
                         [{:preset :finish-first :holds-new [:worker]} ":limit"]
                         [{:preset :oldest-first :limit 5 :holds-new [:worker]} ":group"]
                         [{:preset :oldest-first :limit 5 :group [:repo] :holds-new [:worker]} ":begun"]
                         [{:preset :finish-first :limit 5 :holds-new :worker} ":holds-new"]
                         [{:preset :finish-first :stage-roles {:conflicting :resolver}} ":stage-roles"]
                         [{:preset :finish-first :stage-roles [[:conflicting]]} ":stage-roles"]]
          :let [[reason msg] (refusal rank/check-order order)]]
    (is (= :rank/bad-order reason) (pr-str order))
    (is (str/includes? (str msg) (str "the order's " field " ")) (pr-str order msg)))
  (is (= :rank/bad-order (first (refusal rank/check-order nil))))
  (testing "nothing is ranked then"
    (is (= :rank/bad-order (first (refusal #(rank/rank [] :worker % nil now) {}))))
    (is (= :rank/bad-readings (first (refusal #(rank/rank [] :worker {:preset :oldest-first} % now) {:slot 1})))))
  (doseq [preset (keys rank/presets)
          :let [whole (rank/check-order {:preset preset})]]
    (is (= whole (rank/check-order whole) (rank/presets preset)))))

(deftest bad-readings-are-refused-by-the-name-of-their-field
  (doseq [[readings field] [[{:slot 1} ":slot"]
                            [{:open {:tik 1}} ":open"]
                            [{:open {"tik" -1}} ":open"]
                            [{:open {"tik" Long/MAX_VALUE}} ":open"]
                            [{:slots 1.5} ":slots"]
                            [{:running ["7087c27e"]} ":running"]
                            [{:running {}} ":running"]
                            [{:unstartable [(str (id-of 1))]} ":unstartable"]
                            [{:unstartable {(str (id-of 1)) ""}} ":unstartable"]]
          :let [[reason msg] (refusal rank/check-readings readings)]]
    (is (= :rank/bad-readings reason) (pr-str readings))
    (is (str/includes? (str msg) (str "the readings' " field " ")) (pr-str readings msg)))
  (is (= {:running [(id-of 1)] :unstartable {(id-of 2) "parked"}}
         (rank/check-readings {:running [(str (id-of 1)) (id-of 1)] :unstartable {(str (id-of 2)) "parked"}}))))

;; ------------------------------------------------------------ whose turn

(def ^:private undeclared
  "A pull request process none of whose stages names a role."
  {:process/id :pulls :process/version 1
   :process/roles {:worker {:members ["w"]} :verifier {:members ["v"]}}
   :process/stages
   [{:stage/id :requested :guards []}
    {:stage/id :proposed :after [:requested] :guards [[:fact [:pr :url]]]}
    {:stage/id :conflicting :after [:proposed] :guards [[:fact= [:pr :state] :conflicting]]}
    {:stage/id :ci-failing :after [:proposed] :guards [[:fact= [:pr :state] :failing]]}
    {:stage/id :ci-diagnosed :after [:ci-failing] :guards [[:fact [:ci :cause]]]}
    {:stage/id :changes-requested :after [:proposed] :guards [[:fact= [:pr :state] :changes]]}
    {:stage/id :merged :after [:proposed] :stage/sticky? true
     :guards [[:fact [:merge :commit]] [:signed-by :verifier [:merge :commit]]]}]})

(defn- derived-ticket
  "Ticket `n` of `process` holding `facts`, as a store's record gives it."
  [process n facts]
  (let [at (hours-ago 10)
        id (id-of n)
        evs (reduce (fn [evs [path value]]
                      (conj evs (event/assert-fact {:ticket id :actor "w" :at at :parents #{(:event/id (peek evs))}
                                                    :path path :value value})))
                    [(event/create-ticket {:ticket id :actor "w" :at (hours-ago 20) :title (str n) :process :pulls})]
                    facts)
        roles (:process/roles process)
        {:keys [timeline reached]} (stage/evolve process evs roles now)
        state (red/ticket-state evs)]
    {:ticket id :title (str n) :current (stage/current-stages process reached)
     :acts-next (next-lens/acts-next process evs now roles reached state
                                     (explain/explain process evs now roles reached state))
     :trail (next-lens/trail process timeline reached)
     :facts (guard/fact-map state) :blocked-by []}))

(deftest stage-roles-give-begun-tickets-to-the-role-whose-turn-it-is
  (let [pr {[:pr :url] "https://x/1"}
        ;; nobody can move this one: only time leads on
        timed (assoc undeclared :process/stages
                     [{:stage/id :requested :guards []}
                      {:stage/id :conflicting :after [:requested] :guards [[:fact [:pr :url]]]}
                      {:stage/id :closed :after [:conflicting] :stage/sticky? true
                       :guards [[:elapsed-since :ticket/create "P90D"]]}])
        tickets [(derived-ticket undeclared 1 (assoc pr [:pr :state] :conflicting))
                 (derived-ticket undeclared 2 (assoc pr [:pr :state] :failing))
                 (derived-ticket undeclared 3 (assoc pr [:pr :state] :failing [:ci :cause] "flaky"))
                 (derived-ticket undeclared 4 (assoc pr [:pr :state] :changes))
                 (derived-ticket timed 5 pr)]
        order {:preset :finish-first
               :stage-roles [[:conflicting :resolver] [:ci-failing :resolver] [:ci-diagnosed :resolver]
                             [:changes-requested :worker]]}
        of (fn [role order]
             (let [{:keys [ranked unowned]} (rank/rank tickets role order nil now)]
               [(map (comp parse-long :title) ranked) (map (comp parse-long :title) unowned)]))]
    (is (= [[1 2 3 4] [5]] (of :verifier {:preset :finish-first}))
        "without the pairs the verifier, who signs the merge, gets them all")
    (is (= [[] [5]] (of :resolver {:preset :finish-first})))
    (is (= [[1 2 3 5] []] (of :resolver order)))
    (is (= [[4] []] (of :worker order)))
    (is (= [[] []] (of :verifier order)))
    (is (= {:by :stage :stages [:ci-diagnosed]}
           (:turn (nth (:ranked (rank/rank tickets :resolver order nil now)) 2))))
    (is (= {:kind :nobody :waits-for [:time]}
           (:acts-next (first (:unowned (rank/rank tickets :worker {:preset :finish-first} nil now))))))))

(deftest the-wait-is-read-off-the-source-of-the-turn
  (let [entry (fn [h current waits-on open] {:at (hours-ago h) :current current :waits-on waits-on :open open})
        since (fn [acts-next & trail]
                (:since (first (:ranked (rank/rank [{:ticket (id-of 1) :title "t" :current (:current (last trail))
                                                     :acts-next acts-next :trail (vec trail) :facts {} :blocked-by []}]
                                                   :resolver {:preset :oldest-first :stage-roles stage-roles} nil now)))))
        derived (fn [& stages] {:kind :derived :steps (for [s stages] {:stage s :roles [:resolver]})})]
    (is (= (hours-ago 9)
           (since (derived :merged)
                  (entry 20 #{:conflicting} #{:worker} #{})
                  (entry 9 #{:x} #{:resolver} #{})
                  (entry 5 #{:conflicting} #{} #{:merged})))
        "a pair and a declared role are one wait, and a pair counts only where no stage declares a role")
    (is (= (hours-ago 7)
           (since (derived :a :b)
                  (entry 20 #{:x} #{} #{:a})
                  (entry 8 #{:x} #{} #{})
                  (entry 7 #{:x} #{} #{:b})
                  (entry 3 #{:x} #{} #{:a :b})))
        "of several steps the one open longest counts")))
