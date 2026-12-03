;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.commit-plan-test
  "The pure decisions of a bridge commit: the :git settings, which paths
  a commit may name, what stays pending and the message."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.commit-plan :as plan]))

(def ^:private eid (str "sha256-" (str/join (repeat 64 "a"))))
(def ^:private eid2 (str "sha256-" (str/join (repeat 64 "b"))))
(def ^:private tid "80097d00-a4be-49b6-be82-80037b5fd133")

(deftest committing_is_opt_in
  (is (nil? (plan/config {})))
  (is (nil? (plan/config {:orgs ["metio"] :actions {}}))))

(deftest a_git_block_fills_in_its_defaults
  (is (= plan/defaults (plan/config {:git {}})))
  (is (= (assoc plan/defaults :push true :lock "claude-loops.lock")
         (plan/config {:git {:push true :lock "claude-loops.lock"}}))))

(deftest a_git_block_refuses_what_could_name_another_place
  (doseq [g [[] "yes" {:push "true"} {:remote "-oProxyCommand=x"} {:remote "../evil"}
             {:branch "a..b"} {:branch ""} {:lock "../config"} {:lock "a/b"} {:lock ".."}
             {:lock-timeout 0} {:lock-timeout 601} {:max-paths 0} {:max-paths "9"}
             {:url "https://example.org/repo.git"}]]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #":git"
                          (plan/config {:git g}))
        (pr-str g))))

(deftest only_the_shapes_of_bridge_writes_are_committable
  (doseq [p [(str "tickets/" tid "/events/" eid ".edn")
             (str "tickets/" tid "/events/" eid ".sig.cdf3130b95706e7c")
             (str "tickets/" tid "/events/" eid ".pqsig.0123abcd")
             (str "tickets/" tid "/events/" eid ".witness.e8290a63")
             (str "processes/by-hash/" eid ".edn")]]
    (is (plan/committable? p) p))
  (doseq [p ["actors" "github.edn" ".git/config" "processes/change.edn"
             (str "tickets/" tid "/blobs/" eid)
             (str "tickets/../actors/events/" eid ".edn")
             (str "tickets/" tid "/events/" eid ".edn/../../../actors")
             (str "/tickets/" tid "/events/" eid ".edn")
             (str "tickets/" tid "/events/" eid ".sig.a/b")
             (str "tickets/" tid "/events/events.pack")
             nil 42]]
    (is (not (plan/committable? p)) (pr-str p))))

(deftest a_write_maps_to_its_store_path_or_to_nothing
  (is (= (str "tickets/" tid "/events/" eid ".edn") (plan/write-path [:event tid eid])))
  (is (= (str "tickets/" tid "/events/" eid ".sig.ab12") (plan/write-path [:sidecar tid (str eid ".sig.ab12")])))
  (is (= (str "processes/by-hash/" eid ".edn") (plan/write-path [:archive eid])))
  (is (nil? (plan/write-path [:event "../x" eid])))
  (is (nil? (plan/write-path [:sidecar tid "../../actors"])))
  (is (nil? (plan/write-path [:archive "not-a-hash"])))
  (is (nil? (plan/write-path [:blob tid eid]))))

(defspec every_planned_path_is_committable 200
  (prop/for-all [paths (gen/vector (gen/one-of [gen/string-ascii
                                                (gen/return (str "tickets/" tid "/events/" eid ".edn"))
                                                (gen/fmap #(str "tickets/" % "/events/" eid ".edn")
                                                          gen/string-ascii)]))
                 max (gen/choose 1 5)]
    (let [{:keys [commit later invalid]} (plan/plan paths [] max)]
      (and (every? plan/committable? (concat commit later))
           (<= (count commit) max)
           (= (set (filter plan/committable? paths)) (set (concat commit later)))
           (every? #(not (plan/committable? %)) invalid)))))

(deftest the_plan_joins_pending_and_written_and_bounds_one_commit
  (let [a (str "tickets/" tid "/events/" eid ".edn")
        b (str "tickets/" tid "/events/" eid2 ".edn")
        p (plan/plan [b "actors"] [a b] 1)]
    (is (= [a] (:commit p)))
    (is (= [b] (:later p)))
    (is (= ["actors"] (:invalid p)))
    (testing "what stays pending"
      (is (= [b] (plan/still-pending p :committed)) "a commit keeps only what it could not hold")
      (is (= [a b] (plan/still-pending p :deferred)) "a deferred commit keeps everything")
      (is (= [a b] (plan/still-pending p :failed)))
      (is (= [a b] (plan/still-pending p :nothing))))))

(deftest the_message_names_the_tickets
  (let [paths (for [i (range 5)]
                (str "tickets/" i "000000a-0000-0000-0000-000000000000/events/" eid ".edn"))
        m (plan/commit-message "github" (cons (str "processes/by-hash/" eid ".edn") paths))]
    (is (str/starts-with? m "bridge github: record 6 file(s) of 0000000a, 1000000a, 2000000a and 2 more\n\n"))
    (is (str/includes? m "- 4000000a-0000-0000-0000-000000000000"))
    (is (not (str/includes? m "Signed-off-by")) "git adds the sign-off"))
  (is (str/includes? (plan/commit-message "github" [(str "processes/by-hash/" eid ".edn")])
                     "Archived process definitions only.")))

(deftest git_output_is_read_strictly
  (is (= ["a" "b c"] (plan/nul-separated "a\u0000b c\u0000")))
  (is (= [] (plan/nul-separated "")))
  (is (= 3 (plan/ahead-count "3\n")))
  (is (nil? (plan/ahead-count "fatal: bad revision"))))
