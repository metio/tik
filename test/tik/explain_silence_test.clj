;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.explain-silence-test
  "explain is the product surface — the lens you read before asking a
  human anything — so it must never answer with nothing. Its result
  covers the frontier, and an empty frontier means either a finished
  ticket or a definition whose remaining stages can never be enabled;
  printing neither leaves the reader unable to tell which."
  (:require [briko.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.cli-core]
            [tik.harness :as h]
            [tik.inspect]))

(defn- in
  [root & argv]
  (with-redefs-fn {#'tik.cli-core/root (constantly (str root))}
    (fn [] (cli/run-argv (mapv str argv)))))

(defn- store-with-process!
  "A store whose `probe-subject` process is `stages`, holding one ticket."
  [prefix stages]
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! prefix)]
    (.mkdirs (io/file root "processes"))
    (spit (io/file root "processes" "probe-subject.edn")
          (pr-str {:process/id :probe-subject
                   :process/version 1
                   :process/stages stages}))
    (in root "new" "probe-subject" "--title" "silent explain")
    {:root root
     :id (->> (str/split (:out (in root "ls" "--all" "--edn")) #"[^0-9a-f-]")
              (filter #(= 36 (count %)))
              first)}))

(deftest a_fully_reached_ticket_says_so_instead_of_printing_nothing
  (let [{:keys [root id]} (store-with-process!
                           "tik-explain-done"
                           [{:stage/id :open :stage/sticky? true}])
        r (in root "explain" id)]
    (is (zero? (:exit r)))
    (is (re-find #"nothing is missing" (:out r)))
    (is (not (str/blank? (:out r))))))

(deftest an_unreachable_stage_names_itself_rather_than_going_quiet
  ;; A stage waiting on an id no stage carries can never join the
  ;; frontier, so explain covers nothing — forever, and silently.
  (let [{:keys [root id]} (store-with-process!
                           "tik-explain-dangling"
                           [{:stage/id :open :stage/sticky? true}
                            {:stage/id :done :after [:typoed]}])
        r (in root "explain" id)]
    (is (zero? (:exit r)))
    (is (re-find #"no stage is reachable" (:out r)))
    (is (re-find #"done waits on :typoed" (:out r))
        "the message names the stage and the id it waits on")
    (is (re-find #"tik lint" (:out r))
        "and points at the gate that would have caught it")))

(deftest a_cycle_reports_the_shape_it_cannot_enter
  (let [{:keys [root id]} (store-with-process!
                           "tik-explain-cycle"
                           [{:stage/id :open :stage/sticky? true}
                            {:stage/id :a :after [:b]}
                            {:stage/id :b :after [:a]}])
        r (in root "explain" id)]
    (is (zero? (:exit r)))
    (is (re-find #"no stage is reachable" (:out r)))
    (is (re-find #"unreached stage" (:out r)))))

(deftest an_actor_filter_still_shows_the_stage_it_narrowed
  ;; `for-actor` narrows a block's :missing and counts the remainder as
  ;; :hidden — it never drops a block. So --actor cannot empty the
  ;; frontier, and the empty case stays a statement about the ticket.
  (let [{:keys [root id]} (store-with-process!
                           "tik-explain-actor"
                           [{:stage/id :open :stage/sticky? true}
                            {:stage/id :done
                             :guards [[:signed-by :approver [:ok]]]}])
        r (in root "explain" id "--actor" "nobody")]
    (is (zero? (:exit r)))
    (is (re-find #"done" (:out r)))
    (is (not (re-find #"no stage is reachable" (:out r)))
        "an unreachable-frontier message here would misreport the cause")))

(deftest machine_readers_still_get_the_empty_vector
  ;; The prose is for a terminal; --edn must stay a clean [] so a caller
  ;; parsing explain is unaffected by the human-facing change.
  (let [{:keys [root id]} (store-with-process!
                           "tik-explain-edn"
                           [{:stage/id :open :stage/sticky? true}])
        r (in root "explain" id "--edn")]
    (is (zero? (:exit r)))
    (is (= "[]" (str/trim (:out r))))))

(deftest a_real_frontier_still_explains_itself
  (testing "the change touches only the empty case"
    (let [{:keys [root id]} (store-with-process!
                             "tik-explain-normal"
                             [{:stage/id :open :stage/sticky? true}
                              {:stage/id :done :guards [[:fact [:gate]]]}])
          r (in root "explain" id)]
      (is (zero? (:exit r)))
      (is (re-find #"done" (:out r)))
      (is (not (re-find #"no stage is reachable" (:out r)))))))

(defn- role-bound-store!
  "A store whose one stage waits on `guard`, with `roles` staffed."
  [roles guard]
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! "tik-explain-roles")]
    (.mkdirs (io/file root "processes"))
    (spit (io/file root "processes" "handled.edn")
          (pr-str {:process/id :handled :process/version 1
                   :process/roles roles
                   :process/stages [{:stage/id :open}
                                    {:stage/id :delivered :after [:open]
                                     :guards [guard]}]}))
    (in root "new" "handled" "--title" "a role-bound step")
    {:root root
     :id (->> (str/split (:out (in root "ls" "--all" "--edn")) #"[^0-9a-f-]")
              (filter #(= 36 (count %)))
              first)}))

(deftest explain_names_who_may_set_a_role_bound_fact
  (let [{:keys [root id]} (role-bound-store! {:handlers {:members ["seb"]}}
                                             [:signed-by :handlers [:evidence]])]
    (testing "without --actor the step names its role and members"
      (is (re-find #"set fact \[:evidence\] — by a member of :handlers \(seb\)"
                   (:out (in root "explain" id)))))
    (testing "a member is offered the step"
      (is (re-find #"set fact \[:evidence\] — by a member of :handlers \(seb\)"
                   (:out (in root "explain" id "--actor" "seb")))))
    (testing "anyone else is told whom the ticket waits on, never offered the step"
      (let [out (:out (in root "explain" id "--actor" "rando"))]
        (is (re-find #"1 step\(s\) waiting on :handlers \(seb\)" out))
        (is (not (re-find #"set fact \[:evidence\]" out)))))
    (testing "the EDN carries the same answer"
      (let [[b] (read-string (:out (in root "explain" id "--actor" "rando" "--edn")))]
        (is (= [] (:missing b)))
        (is (= 1 (:hidden b)))
        (is (= [{:role :handlers :members ["seb"]}] (:waiting-on b)))))))

(deftest explain_names_who_may_take_a_role_bound_step_inside_a_choice
  (let [{:keys [root id]} (role-bound-store!
                           {:lead {:members ["lea"]} :admin {:members ["adm"]}}
                           [:or [:signed-by :lead [:ok]]
                            [:or [:signed-by :admin [:ok]]
                             [:elapsed-since :ticket/create "P7D"]]])]
    (testing "the text names the members at both depths"
      (let [out (:out (in root "explain" id))]
        (is (str/includes? out "by a member of :lead (lea)"))
        (is (str/includes? out "by a member of :admin (adm)"))
        (is (not (str/includes? out "nobody holds it")))))
    (testing "the EDN carries them, in vectors"
      (let [[b] (read-string (:out (in root "explain" id "--edn")))
            [{:keys [options]}] (:missing b)]
        (is (vector? options))
        (is (= ["lea"] (get-in options [0 0 :members])))
        (is (= ["adm"] (get-in options [1 0 :options 0 0 :members])))))
    (testing "the JSON carries them"
      (let [b (json/parse-string (:out (in root "explain" id "--format" "json")))
            b (if (map? b) b (first b))
            options (get-in b ["missing" 0 "options"])]
        (is (= ["lea"] (get-in options [0 0 "members"])))
        (is (= ["adm"] (get-in options [1 0 "options" 0 0 "members"])))))
    (testing "anyone else is told whom the choice waits on"
      (is (str/includes? (:out (in root "explain" id "--actor" "rando"))
                         "waiting on :admin (adm), :lead (lea)"))
      (let [[b] (read-string (:out (in root "explain" id "--actor" "rando" "--edn")))]
        (is (= [] (:missing b)))
        (is (= [{:role :admin :members ["adm"]} {:role :lead :members ["lea"]}]
               (:waiting-on b)))))))
