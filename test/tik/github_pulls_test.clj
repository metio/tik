;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.github-pulls-test
  "The pure decisions of the pulls source of `bridge github`: which
  tickets it watches, what it asks GitHub, how it reads the answer, and
  which tickets a sweep probes. The answers are GraphQL bodies GitHub
  gave on 2026-12-01 and 2026-12-27 (github_pulls_recorded.edn) and
  variations of them."
  (:require [briko.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.github-pulls :as pulls]
            [tik.probe-record :as record]))

(def ^:private recorded
  (edn/read-string (slurp (io/file "test/tik/github_pulls_recorded.edn"))))

(defn- body
  "The recorded answer `k`, parsed as the bridge parses it."
  [k]
  (json/parse-string (get-in recorded [k :body]) {:keys :keyword}))

(def ^:private open-pr
  "metio/pasejo#531 as GitHub answered it."
  (get-in (body :open-and-missing) [:data :repository :pr531]))

(deftest a_github_pull_request_url_parses_and_nothing_else_does
  (is (= {:owner "metio" :name "tik" :number 180}
         (pulls/parse-url "https://github.com/metio/tik/pull/180")))
  (is (= {:owner "Some-Org" :name "a.b_c-d" :number 7}
         (pulls/parse-url "https://github.com/Some-Org/a.b_c-d/pull/7")))
  (doseq [url ["https://gitlab.com/metio/tik/-/merge_requests/1"
               "https://github.com/metio/tik/issues/180"
               "http://github.com/metio/tik/pull/180"
               "https://github.com.evil.example/metio/tik/pull/180"
               "https://github.com/metio/tik/pull/180/files"
               "https://github.com/metio/tik/pull/0180"
               "https://github.com/metio/../pull/1"
               "https://github.com/-metio/tik/pull/1"
               "https://github.com/metio/tik/pull/180\n"
               nil 180 :url]]
    (is (nil? (pulls/parse-url url)) (pr-str url))))

(defn- t
  "A watch-list candidate; its process declares a probe unless :probe? false."
  [id url & {:keys [probe?] :or {probe? true}}]
  {:id id :url url :probe? probe?})

(deftest the_watch_list_skips_what_it_must_not_read_and_says_why
  (let [{:keys [watch skipped over]}
        (pulls/watch-list [(t "b" "https://github.com/metio/tik/pull/2")
                           (t "a" "https://gitlab.com/metio/tik/-/merge_requests/1")
                           (t "c" "https://github.com/sebhoss/dotfiles/pull/3")
                           (t "d" "https://github.com/METIO/kajero/pull/4")
                           (t "e" "https://github.com/metio/tik/pull/5" :probe? false)]
                          ["metio"] 10)]
    (is (= ["b" "d"] (map :id watch)) "the owner compares without regard to case")
    (is (= {"a" :not-github "c" :foreign-owner "e" :no-probe}
           (into {} (map (juxt :id :reason)) skipped)))
    (is (zero? over))))

(deftest the_watch_list_is_capped_the_same_way_every_sweep
  (let [ts (for [i (range 5)] (t (str "id" i) (str "https://github.com/metio/tik/pull/" (inc i))))
        a (pulls/watch-list ts ["metio"] 3)
        b (pulls/watch-list (reverse ts) ["metio"] 3)]
    (is (= ["id0" "id1" "id2"] (map :id (:watch a))))
    (is (= 2 (:over a)))
    (is (= (:watch a) (:watch b)) "the order tickets arrive in does not change who is watched")))

(deftest batches_group_by_repository_share_a_pull_request_and_chunk
  (let [w (:watch (pulls/watch-list
                   [(t "1" "https://github.com/metio/tik/pull/3")
                    (t "2" "https://github.com/metio/tik/pull/1")
                    (t "3" "https://github.com/metio/tik/pull/2")
                    (t "4" "https://github.com/metio/tik/pull/1")
                    (t "5" "https://github.com/metio/kajero/pull/9")]
                   ["metio"] 10))]
    (is (= [{:owner "metio" :name "kajero" :numbers [9]}
            {:owner "metio" :name "tik" :numbers [1 2]}
            {:owner "metio" :name "tik" :numbers [3]}]
           (pulls/batches w 2)))))

(deftest the_query_names_each_pull_request_and_takes_the_repository_as_variables
  (let [q (pulls/query [531 99999])]
    (is (str/includes? q "pr531: pullRequest(number: 531)"))
    (is (str/includes? q "pr99999: pullRequest(number: 99999)"))
    (is (str/includes? q "repository(owner: $owner, name: $name)"))
    (is (str/includes? q " mergeable "))
    (is (str/includes? q " baseRefName "))
    (is (not (str/includes? q "mergeStateStatus")))
    (is (str/includes? q "checkRunCountsByState") "checks are read as counts, never as a list"))
  (doseq [bad [["1) { x }"] [-1] [0] [1.5]]]
    (is (thrown? clojure.lang.ExceptionInfo (pulls/query bad)) (pr-str bad))))

(deftest a_recorded_answer_reads_into_snapshots_and_unresolved_pull_requests
  (let [{:keys [snapshots unresolved]} (pulls/read-answer [531 99999] (body :open-and-missing))]
    (is (= {:state "OPEN"
            :base "main"
            :mergeable nil
            :head "be69e8be99a286b026ed119186821b1c625cd2cf"
            :merge-commit nil
            :queue nil
            :rollup "FAILURE"
            :checks 316
            :runs {"CANCELLED" 10 "FAILURE" 29 "IN_PROGRESS" 2 "SKIPPED" 13 "SUCCESS" 262}
            :statuses {}}
           (get snapshots 531)))
    (is (re-find #"Could not resolve to a PullRequest" (get unresolved 99999))))
  (testing "a merged pull request carries its merge commit"
    (let [{:keys [snapshots]} (pulls/read-answer [180] (body :merged))]
      (is (= "MERGED" (get-in snapshots [180 :state])))
      (is (= "234f6d953c83ba50e4da3fd3c42a04d047aa9fe8" (get-in snapshots [180 :merge-commit]))))))

(deftest an_answer_without_the_repository_fails_the_repository_not_each_pull_request
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Could not resolve to a Repository"
                        (pulls/read-answer [1] {:data {:repository nil}
                                                :errors [{:type "NOT_FOUND" :path ["repository"]
                                                          :message "Could not resolve to a Repository with the name 'metio/x'."}]})))
  (is (thrown? clojure.lang.ExceptionInfo (pulls/read-answer [1] {:errors [{:message "Bad credentials"}]})))
  (is (thrown? clojure.lang.ExceptionInfo (pulls/read-answer [1] {})))
  (testing "only GitHub's own NOT_FOUND on the repository makes it unreadable"
    (let [reason (fn [body]
                   (try (pulls/read-answer [1] body)
                        (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))
          not-found {:type "NOT_FOUND" :path ["repository"] :message "Could not resolve"}
          gone {:repository nil}]
      (is (= :pulls/unreadable (reason {:data gone :errors [not-found]})))
      (is (= :pulls/unreadable (reason {:data gone :errors [{:type "OTHER"} not-found]})))
      (doseq [[why body]
              [["no errors" {:data gone}]
               ["no data" {:errors [not-found]}]
               ["null data" {:data nil :errors [not-found]}]
               ["data without the repository key" {:data {} :errors [not-found]}]
               ["another type" {:data gone :errors [(assoc not-found :type "FORBIDDEN")]}]
               ["a path below the repository"
                {:data gone :errors [(assoc not-found :path ["repository" "pr1"])]}]
               ["a repository that is not a map" {:data {:repository "x"} :errors [not-found]}]]]
        (is (= :pulls/no-repository (reason body)) why)))))

(deftest a_garbled_pull_request_is_unresolved_never_unchanged
  (doseq [[why node] [["a short head" (assoc open-pr :headRefOid "be69e8b")]
                      ["an unknown state" (assoc open-pr :state "DRAFTED")]
                      ["no base branch" (dissoc open-pr :baseRefName)]
                      ["a blank base branch" (assoc open-pr :baseRefName " ")]
                      ["a base branch that is a number" (assoc open-pr :baseRefName 7)]
                      ["a malformed merge commit" (assoc open-pr :mergeCommit {:oid "nope"})]
                      ["counts that are not counts"
                       (assoc-in open-pr [:commits :nodes 0 :commit :statusCheckRollup :contexts
                                          :checkRunCountsByState] [{:state "SUCCESS" :count -1}])]
                      ["not a map" "pr"]]]
    (is (nil? (pulls/snapshot node)) why)
    (is (contains? (:unresolved (pulls/read-answer [1] {:data {:repository {:pr1 node}}})) 1) why)))

(deftest a_recorded_answer_reads_into_its_settled_mergeability
  (let [{:keys [snapshots unresolved]} (pulls/read-answer [777 778 789] (body :mergeability))]
    (is (= {777 "CONFLICTING" 778 "MERGEABLE" 789 nil} (update-vals snapshots :mergeable)))
    (is (= {} unresolved))))

(deftest only_a_settled_mergeability_is_read
  (doseq [[answered expected] [["MERGEABLE" "MERGEABLE"]
                               ["CONFLICTING" "CONFLICTING"]
                               ["UNKNOWN" nil]
                               ["REBASEABLE" nil]
                               [nil nil]
                               [{} nil]]]
    (let [snap (pulls/snapshot (assoc open-pr :mergeable answered))]
      (is (= "OPEN" (:state snap)) "an odd value does not void the snapshot")
      (is (= expected (:mergeable snap)) (pr-str answered))))
  (is (nil? (:mergeable (pulls/snapshot (dissoc open-pr :mergeable))))))

(deftest the_fingerprint_leaves_mergeability_out
  (is (= 1 (count (set (for [m ["MERGEABLE" "CONFLICTING" "UNKNOWN"]]
                         (pulls/fingerprint (pulls/snapshot (assoc open-pr :mergeable m)))))))))

(deftest a_newly_recorded_unknown_leaves_the_mergeability_unsettled
  (doseq [facts [nil [] [["pr.mergeable" :clean]] [["pr.head" "aaaaaaa"] ["pr.checks" :pending]]]]
    (is (= "MERGEABLE" (pulls/settled-mergeable "MERGEABLE" facts)) (pr-str facts)))
  (doseq [v [:unknown "unknown"]]
    (is (nil? (pulls/settled-mergeable "MERGEABLE" [["pr.head" "aaaaaaa"] ["pr.mergeable" v]]))))
  (is (nil? (pulls/settled-mergeable nil []))))

(deftest the_fingerprint_moves_with_anything_the_probe_could_read
  (let [base (pulls/snapshot open-pr)
        fp (pulls/fingerprint base)]
    (is (= fp (pulls/fingerprint (pulls/snapshot open-pr))) "the same answer, the same fingerprint")
    (doseq [[what changed] [["a new head" (assoc base :head (str/join (repeat 40 "a")))]
                            ["one check run finishing" (update base :runs #(-> %
                                                                               (update "IN_PROGRESS" dec)
                                                                               (update "SUCCESS" inc)))]
                            ["the rollup" (assoc base :rollup "SUCCESS")]
                            ["entering the merge queue" (assoc base :queue "QUEUED")]
                            ["the merge" (assoc base :state "MERGED" :merge-commit (str/join (repeat 40 "b")))]
                            ["closing" (assoc base :state "CLOSED")]]]
      (is (not= fp (pulls/fingerprint changed)) what))))

(deftest the_fingerprint_moves_with_the_base_branch
  (let [on (fn [base] (pulls/fingerprint (pulls/snapshot (assoc open-pr :baseRefName base))))]
    (is (= (on "main") (on "main")))
    (is (not= (on "feat/part-1") (on "main")))))

(deftest a_snapshot_without_checks_reads_as_none_rather_than_failing
  (let [node (assoc-in open-pr [:commits :nodes 0 :commit :statusCheckRollup] nil)
        snap (pulls/snapshot node)]
    (is (= "main" (:base snap)))
    (is (zero? (:checks snap)))
    (is (nil? (:rollup snap)))))

(defn- watched
  "The watch list of one ticket per URL, ids id0, id1, …"
  [& urls]
  (:watch (pulls/watch-list (map-indexed (fn [i u] (t (str "id" i) u)) urls) ["metio"] 10)))

(deftest the_plan_probes_what_changed_and_defers_past_the_cap
  (let [w (watched "https://github.com/metio/tik/pull/1"
                   "https://github.com/metio/tik/pull/2"
                   "https://github.com/metio/tik/pull/3"
                   "https://github.com/metio/tik/pull/4")
        snap (pulls/snapshot open-pr)
        snaps (into {} (for [n [1 2 3]] [(pulls/snapshot-key "metio" "tik" n) snap]))
        fp (pulls/fingerprint snap)
        plan (fn [cursor & {:as more}]
               (pulls/plan (merge {:watch w :snapshots snaps :cursor cursor :attempted {} :max-probes 10
                                   :events (zipmap ["id0" "id1" "id2" "id3"] (repeat "seen"))}
                                  more)))
        same (pulls/cursor-key fp "seen" nil)
        due (fn [p] (into {} (map (juxt :id :due)) (:probe p)))]
    (testing "a ticket the cursor does not know is due"
      (let [p (plan {})]
        (is (= ["id0" "id1" "id2"] (map :id (:probe p))))
        (is (every? #(= [fp "seen" #{:new}] ((juxt :fingerprint :events :due) %)) (:probe p)))))
    (testing "a ticket is unchanged only when its pull request and its events both are"
      (let [p (plan {"id0" same
                     "id1" (pulls/cursor-key "stale" "seen" nil)
                     "id2" (pulls/cursor-key fp "earlier" nil)})]
        (is (= {"id1" #{:pull} "id2" #{:events}} (due p)))
        (is (= ["id0"] (:unchanged p)))))
    (testing "both halves are named when both moved"
      (is (= #{:pull :events} (get (due (plan {"id0" (pulls/cursor-key "stale" "earlier" nil)})) "id0"))))
    (testing "an entry that holds a fingerprint alone is due"
      (is (= #{:events} (get (due (plan {"id0" fp})) "id0"))))
    (testing "a pull request that was not read is never due, whatever the ticket's events"
      (let [p (plan {"id3" (pulls/cursor-key fp "earlier" nil)})]
        (is (not-any? #{"id3"} (concat (map :id (:probe p)) (:deferred p) (:unchanged p))))))
    (testing "past :max-probes the rest waits for the next sweep"
      (let [p (plan {} :max-probes 2)]
        (is (= ["id0" "id1"] (map :id (:probe p))))
        (is (= ["id2"] (:deferred p)))))
    (testing "never attempted goes first, then the oldest attempt, then the id"
      (let [at #(java.time.Instant/parse %)
            order (fn [attempted] (map :id (:probe (plan {} :attempted attempted))))]
        (is (= ["id2" "id1" "id0"] (order {"id0" (at "2026-12-01T12:10:00Z")
                                           "id1" (at "2026-12-01T12:00:00Z")})))
        (is (= ["id2" "id0" "id1"] (order {"id0" (at "2026-12-01T12:00:00Z")
                                           "id1" (at "2026-12-01T12:00:00Z")})))
        (is (= ["id1" "id2"] (:deferred (plan {} :max-probes 1
                                              :attempted {"id1" (at "2026-12-01T12:00:00Z")
                                                          "id2" (at "2026-12-01T12:10:00Z")}))))))))

(deftest a_settled_mergeability_the_cursor_does_not_hold_is_due
  (let [w (watched "https://github.com/metio/tik/pull/1")
        fp (pulls/fingerprint (pulls/snapshot open-pr))
        plan (fn [stored answered]
               (pulls/plan {:watch w :events {"id0" "seen"} :attempted {} :max-probes 10
                            :snapshots {(pulls/snapshot-key "metio" "tik" 1)
                                        (pulls/snapshot (assoc open-pr :mergeable answered))}
                            :cursor {"id0" (pulls/cursor-key fp "seen" stored)}}))]
    (doseq [[stored answered] [["MERGEABLE" "CONFLICTING"] ["CONFLICTING" "MERGEABLE"]
                               [nil "MERGEABLE"] [nil "CONFLICTING"]]]
      (is (= [[#{:mergeable} answered]] (map (juxt :due :mergeable) (:probe (plan stored answered))))
          (pr-str stored answered)))
    (doseq [[stored answered] [["MERGEABLE" "MERGEABLE"] ["CONFLICTING" "CONFLICTING"]
                               ["MERGEABLE" "UNKNOWN"] ["CONFLICTING" "UNKNOWN"] [nil "UNKNOWN"]]]
      (is (= ["id0"] (:unchanged (plan stored answered))) (pr-str stored answered)))))

(deftest the_cursor_key_leaves_an_unsettled_mergeability_out
  (is (= "fp:seen:CONFLICTING" (pulls/cursor-key "fp" "seen" "CONFLICTING")))
  (is (= "fp:seen" (pulls/cursor-key "fp" "seen" nil))))

(deftest the_cursor_key_names_the_role_last
  (is (= "fp:seen" (pulls/cursor-key "fp" "seen" nil nil)))
  (is (= "fp:seen:MERGEABLE" (pulls/cursor-key "fp" "seen" "MERGEABLE" nil)))
  (is (= "fp:seen:MERGEABLE:bridge" (pulls/cursor-key "fp" "seen" "MERGEABLE" :bridge)))
  (is (= "fp:seen::bridge" (pulls/cursor-key "fp" "seen" nil :bridge))))

(deftest a_role_the_cursor_does_not_hold_is_due
  (let [w (watched "https://github.com/metio/tik/pull/1")
        fp (pulls/fingerprint (pulls/snapshot open-pr))
        plan (fn [answered stored role]
               (pulls/plan {:watch w :events {"id0" "seen"} :attempted {} :max-probes 10
                            :snapshots {(pulls/snapshot-key "metio" "tik" 1)
                                        (pulls/snapshot (assoc open-pr :mergeable answered))}
                            :cursor {"id0" (pulls/cursor-key fp "seen"
                                                             (when (not= "UNKNOWN" answered) answered)
                                                             stored)}
                            :reclaim role}))]
    (doseq [answered ["MERGEABLE" "UNKNOWN"]]
      (testing answered
        (doseq [[stored role] [[nil :bridge] [:resolver :bridge] [nil :team/bridge]]]
          (is (= [#{:reclaim}] (map :due (:probe (plan answered stored role)))) (pr-str stored role)))
        (doseq [[stored role] [[:bridge :bridge] [:team/bridge :team/bridge] [nil nil] [:bridge nil]]]
          (is (= ["id0"] (:unchanged (plan answered stored role))) (pr-str stored role)))))))

(deftest the_events_digest_names_a_set_of_ids
  (is (= (record/events-digest ["a" "b"]) (record/events-digest ["b" "a" "b"])))
  (is (not= (record/events-digest ["a" "b"]) (record/events-digest ["a" "b" "c"])))
  (is (not= (record/events-digest []) (record/events-digest ["a"]))))

(deftest the_cursor_keeps_only_watched_tickets_and_only_finished_probes
  (let [w (watched "https://github.com/metio/tik/pull/1" "https://github.com/metio/tik/pull/2")]
    (is (= {"id0" "new" "id1" "kept"}
           (pulls/next-cursor {"id0" "old" "id1" "kept" "settled" "gone"} w {"id0" "new"})))
    (is (= {} (pulls/next-cursor {"settled" "gone"} [] {})))
    (testing "attempts are kept the same way"
      (is (= {"id0" :now "id1" :earlier}
             (pulls/next-attempted {"id0" :earlier "id1" :earlier "settled" :earlier} w ["id0"] :now))))))

(deftest rested_reads_the_last_sweep_against_the_interval
  (let [t (java.time.Instant/parse "2026-12-01T12:00:00Z")
        m (java.time.Duration/ofMinutes 1)]
    (is (false? (pulls/rested? nil t m)) "no sweep yet")
    (is (true? (pulls/rested? (.minusSeconds t 59) t m)))
    (is (false? (pulls/rested? (.minusSeconds t 60) t m)))
    (is (false? (pulls/rested? (.plusSeconds t 3600) t m))
        "a last sweep in the future does not stop the source")))
