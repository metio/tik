;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.bridge-pulls-test
  "The pulls source of `bridge github` over a real store: GitHub answers
  through a briko.http fake, the probe through a briko.process fake, and
  each sweep is checked for what it asked, what it probed, the facts that
  landed and the cursor it kept."
  (:require [briko.http.fake :as hfake]
            [briko.json :as json]
            [briko.process.fake :as pfake]
            [briko.secret :as secret]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.bridge-pulls :as bp]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.context :as context]
            [tik.event :as event]
            [tik.github :as gh]
            [tik.harness :as h]
            [tik.probe-record :as record]
            [tik.reduce :as red]
            [tik.store.protocol :as store]
            [tik.storeops :as storeops])
  (:import (java.time Duration Instant)))

(def ^:private process-def
  {:process/id :watched :process/version 1 :process/guard-vocab 1
   :lint {:runbooks :off}
   :probe "probe.sh"
   :process/roles {:bridge {:members ["github"]}}
   :process/facts {[:pr :url] [:string {:min 5}]
                   [:pr :head] [:re "^[0-9a-f]{7,40}$"]
                   [:pr :checks] [:enum :success :failure :pending :none]
                   [:pr :mergeable] [:enum :clean :conflicting :unknown]
                   [:merge :commit] [:re "^[0-9a-f]{7,40}$"]}
   :process/stages [{:stage/id :proposed :guards [[:fact [:pr :url]]]}
                    {:stage/id :conflicting :after [:proposed]
                     :guards [[:fact= [:pr :mergeable] :conflicting]]}
                    {:stage/id :proven :after [:proposed]
                     :guards [[:fact= [:pr :checks] :success]]}
                    {:stage/id :read :after [:proposed]
                     :guards [[:signed-by :bridge [:pr :head]] [:signed-by :bridge [:pr :mergeable]]]}
                    {:stage/id :merged :after [:proven] :stage/sticky? true
                     :guards [[:fact [:merge :commit]]]}]})

(defn- in
  "Run the CLI in process against the store at `root`."
  [root & argv]
  (h/with-cli-root root #(cli/run-argv (mapv str argv))))

(defn- mint!
  "A watched ticket in the store at `root` with the facts `kvs`; its id."
  [root & kvs]
  (let [out (:out (in root "new" "watched" "--title" "a change"))
        id (re-find #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" out)]
    (doseq [kv kvs] (in root "set" id kv))
    id))

(defn- store!
  "A store with the watched process, its probe file and the repository
  directory `widget` below the holder."
  []
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! "tik-pulls")]
    (.mkdirs (io/file root "processes"))
    (spit (io/file root "processes" "watched.edn") (pr-str process-def))
    (spit (io/file root "probe.sh") "exit 0\n")
    (.mkdirs (io/file root "widget"))
    root))

(def ^:private head-a (str/join (repeat 40 "a")))
(def ^:private head-b (str/join (repeat 40 "b")))

(defn- node
  "A pull request node in the shape the query asks for."
  [{:keys [n head state base mergeable rollup success running merge-commit queue]
    :or {state "OPEN" base "main" mergeable "MERGEABLE" rollup "PENDING" success 0 running 0}}]
  {:number n :state state :baseRefName base :mergeable mergeable :headRefOid head
   :mergeCommit (when merge-commit {:oid merge-commit})
   :isInMergeQueue (some? queue) :mergeQueueEntry (when queue {:state queue})
   :commits {:nodes [{:commit {:statusCheckRollup
                               {:state rollup
                                :contexts {:totalCount (+ success running)
                                           :checkRunCountsByState [{:state "SUCCESS" :count success}
                                                                   {:state "IN_PROGRESS" :count running}]
                                           :statusContextCountsByState []}}}}]}})

(defn- answer
  "A 200 GraphQL answer holding the pull request `nodes` of one repository."
  [& nodes]
  {:status 200
   :headers {"content-type" "application/json"}
   :body (json/write-string {:data {:repository (into {} (for [x nodes]
                                                           [(keyword (str "pr" (:number x))) x]))}})})

(defn- request-variables
  "The GraphQL variables of the request `req`."
  [req]
  (let [b (:body req)]
    (:variables (json/parse-string (if (bytes? b) (String. ^bytes b "UTF-8") (str b))
                                   {:keys :keyword}))))

(defn- harness
  "A sweep environment over the store at `root`: GitHub answers with
  @(:github h), or with what it returns for the request's variables when
  it is a function, and the probe with @(:probe h)."
  [root]
  (let [github (atom (answer))
        probe-out (atom {:out ""})
        transport (hfake/transport [[[:post gh/graphql-url] (fn [req]
                                                              (let [g @github]
                                                                (if (fn? g) (g (request-variables req)) g)))]])
        runner (pfake/runner [[#(= "sh" (first %)) (fn [_ _] @probe-out)]])
        clock (atom (Instant/parse "2026-12-01T12:00:00Z"))]
    {:github github :probe probe-out :transport transport :runner runner :clock clock
     :cursor (io/file root "state" "pulls.edn")}))

(defn- sweep!
  "One sweep; returns {:tally :out}."
  [root {:keys [transport runner clock cursor]} & {:as cfg}]
  (let [tally (atom {})
        out (with-out-str
              (h/with-cli-root
                root
                (fn []
                  (let [s (core/the-store)
                        holder (core/store-holder)]
                    (bp/sweep! (core/all-ticket-ctx s)
                               {:post-for (fn [_] (gh/graphql-poster gh/graphql-url "t0ken"
                                                                     {:transport transport}))
                                :probe! #(storeops/probe-recorded! s holder %1 {:actor "github"} runner %2
                                                                   {:reclaim (:reclaim cfg)})
                                :probed-digest #(record/probed-digest root "github" (:reclaim cfg) %)
                                :stranded #(storeops/stranded holder (core/all-ticket-ctx s)
                                                              {:actor "github"} (deref clock) %)
                                :now #(deref clock)
                                :cursor-file cursor
                                :bump #(swap! tally update % (fnil inc 0))
                                :report (fn [what e]
                                          (swap! tally update :error (fnil inc 0))
                                          (println (str "error " what ": " (ex-message e))))}
                               (bp/config (merge {:orgs ["metio"]} {:pulls (or cfg {})})))))))]
    ;; the next sweep starts after :min-interval, unless a test says otherwise
    (swap! clock #(.plus ^Instant % (Duration/ofMinutes 2)))
    {:tally @tally :out out}))

(defn- facts
  "The head, checks and mergeability of ticket `id`, and the actors that asserted them."
  [root id]
  (h/with-cli-root root
    #(let [s (core/the-store)
           st (red/ticket-state (store/events s id))]
       {:head (red/fact-value st [:pr :head])
        :checks (red/fact-value st [:pr :checks])
        :mergeable (red/fact-value st [:pr :mergeable])
        :actors (set (for [e (store/events s id)
                           :when (= :fact/assert (:event/type e))
                           :when (#{[:pr :head] [:pr :checks]} (get-in e [:event/body :fact/path]))]
                       (:event/actor e)))})))

(defn- probes-run
  "How many probes the fake runner was asked to run."
  [{:keys [runner]}] (count (pfake/calls runner)))

(defn- graphql-calls
  "The GraphQL requests the fake transport received."
  [{:keys [transport]}] (hfake/calls transport))

(deftest a_changed_pull_request_reruns_the_probe_and_its_facts_land_as_the_bridge
  (let [root (store!)
        id (mint! root "repo=widget" "pr.url=\"https://github.com/metio/widget/pull/7\"")
        env (harness root)]
    (reset! (:github env) (answer (node {:n 7 :head head-a :running 2})))
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\npr.checks=pending\n"})
    (let [{:keys [tally out]} (sweep! root env)]
      (is (= {:probed 1} tally) out)
      (is (= 1 (probes-run env)))
      (is (= {:head "aaaaaaa" :checks :pending :mergeable nil :actors #{"github"}} (facts root id)))
      (is (.isFile ^java.io.File (:cursor env))))
    (testing "what the bridge asked: one query, the repository as variables, bearer token"
      (let [[call] (graphql-calls env)
            b (:body call)
            sent (json/parse-string (if (bytes? b) (String. ^bytes b "UTF-8") (str b)) {:keys :keyword})
            auth (some (fn [[k v]] (when (= "authorization" (str/lower-case (name k))) v)) (:headers call))]
        (is (= {:owner "metio" :name "widget"} (:variables sent)))
        (is (str/includes? (:query sent) "pr7: pullRequest(number: 7)"))
        (is (= "Bearer t0ken" auth))))
    (testing "an unchanged pull request is not probed again"
      (let [{:keys [tally]} (sweep! root env)]
        (is (= {:unchanged 1} tally))
        (is (= 1 (probes-run env)))))
    (testing "the checks finishing re-run the probe, and the stage follows"
      (reset! (:github env) (answer (node {:n 7 :head head-a :success 2 :rollup "SUCCESS"})))
      (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\npr.checks=success\n"})
      (let [{:keys [tally out]} (sweep! root env)]
        (is (= {:probed 1} tally))
        (is (re-find #"pr.checks=:success -> proven" out) out)
        (is (= :success (:checks (facts root id))))))))

(deftest the_probes_of_a_sweep_claim_the_start_of_its_interval_window
  (let [root (store!)
        ids [(mint! root "repo=widget" "pr.url=\"https://github.com/metio/widget/pull/7\"")
             (mint! root "repo=widget" "pr.url=\"https://github.com/metio/widget/pull/8\"")]
        env (harness root)]
    (reset! (:github env) (answer (node {:n 7 :head head-a}) (node {:n 8 :head head-b})))
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\n"})
    ;; later than every event of the tickets, so the base is what is claimed
    (reset! (:clock env) (Instant/parse "2099-12-01T12:07:31Z"))
    (is (= {:probed 2} (:tally (sweep! root env :min-interval "PT5M"))))
    (is (= [(Instant/parse "2099-12-01T12:05:00Z") (Instant/parse "2099-12-01T12:05:00Z")]
           (h/with-cli-root root
             #(vec (for [id ids
                         e (store/events (core/the-store) (parse-uuid id))
                         :when (= "github" (:event/actor e))]
                     (:event/at e))))))))

(defn- append-fact!
  "Store a fact on ticket `id` with the time `at` and the create event as
  its only parent, as an event synced from another replica would arrive."
  [root id path value at]
  (h/with-cli-root root
    #(let [s (core/the-store)
           create (first (filter (comp #{:ticket/create} :event/type) (store/events s id)))]
       (core/append!* s (event/assert-fact {:ticket (:event/ticket create) :actor "tester" :at at
                                            :parents [(:event/id create)]
                                            :path path :value value})
                      {:actor "tester"}))))

(defn- watched-pr-7
  "A store with one watched ticket on pull request 7, which GitHub never
  changes, and a probe that reports its head: {:root :id :env}."
  []
  (let [root (store!)
        id (mint! root "repo=widget" "pr.url=\"https://github.com/metio/widget/pull/7\"")
        env (harness root)]
    (reset! (:github env) (answer (node {:n 7 :head head-a})))
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\npr.checks=pending\n"})
    {:root root :id id :env env}))

(deftest a_verdict_alone_makes_the_next_sweep_probe_the_ticket
  (let [{:keys [root id env]} (watched-pr-7)]
    (is (= {:probed 1} (:tally (sweep! root env))))
    (is (= {:unchanged 1} (:tally (sweep! root env))) "the probe's own facts do not make it due")
    (in root "set" id "result.verdict=accepted")
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\npr.checks=success\n"})
    (let [{:keys [tally out]} (sweep! root env)]
      (is (= {:probed 1} tally) out)
      (is (str/includes? out "(ticket events)") out)
      (is (= :success (:checks (facts root id)))))
    (is (= {:unchanged 1} (:tally (sweep! root env))))
    (is (= 2 (probes-run env)))))

(defn- digest-now
  "The digest of the log of ticket `id` as it stands."
  [root id]
  (h/with-cli-root root
    #(record/events-digest (map :event/id (store/events (core/the-store) (parse-uuid (str id)))))))

(deftest a_ticket_another_source_probed_is_probed_again_only_when_its_pull_request_moves
  (let [{:keys [root id env]} (watched-pr-7)
        probe-elsewhere! (fn []
                           (h/with-cli-root root
                             #(let [s (core/the-store)]
                                (storeops/probe-recorded! s (core/store-holder)
                                                          (first (core/all-ticket-ctx s [(parse-uuid (str id))]))
                                                          {:actor "github"} (:runner env) @(:clock env)))))]
    (sweep! root env)
    (is (= (digest-now root id) (record/probed-digest root "github" nil id))
        "a sweep's own probe leaves the record the change-driven pipelines read")
    (in root "set" id "result.verdict=accepted")
    (is (= :ran (:outcome (probe-elsewhere!))))
    (is (= {:unchanged 1} (:tally (sweep! root env))))
    (testing "a push is seen whatever the record says"
      (reset! (:github env) (answer (node {:n 7 :head head-b})))
      (is (= {:probed 1} (:tally (sweep! root env)))))
    (testing "so is the next event"
      (in root "set" id "result.verdict=rejected")
      (is (= {:probed 1} (:tally (sweep! root env)))))))

(deftest a_sweep_leaves_the_record_of_a_ticket_it_does_not_watch
  (let [{:keys [root env]} (watched-pr-7)
        other (mint! root "repo=widget")]
    (record/record! root "github" nil other "d")
    (sweep! root env)
    (is (= "d" (record/probed-digest root "github" nil other)))))

(deftest a_moved_base_alone_makes_the_next_sweep_probe_the_ticket
  (let [{:keys [root id env]} (watched-pr-7)
        on-base! (fn [base checks]
                   (reset! (:github env) (answer (node {:n 7 :head head-a :base base :success 2 :rollup "SUCCESS"})))
                   (reset! (:probe env) {:out (str "pr.head=\"aaaaaaa\"\npr.checks=" checks "\n")}))]
    (on-base! "feat/part-1" "success")
    (let [{:keys [tally out]} (sweep! root env)]
      (is (= {:probed 1} tally) out)
      (is (re-find #"-> proven" out) out))
    (is (= {:unchanged 1} (:tally (sweep! root env))))
    (on-base! "main" "pending")
    (let [{:keys [tally out]} (sweep! root env)]
      (is (= {:probed 1} tally) out)
      (is (= :pending (:checks (facts root id)))))
    (is (= {:unchanged 1} (:tally (sweep! root env))))
    (is (= 2 (probes-run env)))))

(defn- mergeable!
  "GitHub answers pull request 7 with `m`, everything else unchanged but
  for `more`, and the probe records `fact` as pr.mergeable."
  [env m fact & {:as more}]
  (reset! (:github env) (answer (node (merge {:n 7 :head head-a :mergeable m} more))))
  (reset! (:probe env) {:out (str "pr.head=\"aaaaaaa\"\npr.mergeable=" fact "\n")}))

(deftest a_pull_request_that_starts_to_conflict_is_probed_without_a_push
  (let [{:keys [root id env]} (watched-pr-7)]
    (mergeable! env "MERGEABLE" "clean")
    (is (= {:probed 1} (:tally (sweep! root env))))
    (is (= {:unchanged 1} (:tally (sweep! root env))))
    (mergeable! env "CONFLICTING" "conflicting")
    (let [{:keys [tally out]} (sweep! root env)]
      (is (= {:probed 1} tally) out)
      (is (str/includes? out "(mergeable CONFLICTING)") out)
      (is (re-find #"-> conflicting" out) out)
      (is (= :conflicting (:mergeable (facts root id)))))
    (is (= {:unchanged 1} (:tally (sweep! root env))))))

(deftest an_unsettled_mergeability_waits_for_the_answer_it_settles_on
  (testing "back to the answer the last probe ran on"
    (let [{:keys [root env]} (watched-pr-7)]
      (mergeable! env "MERGEABLE" "clean")
      (is (= {:probed 1} (:tally (sweep! root env))))
      (mergeable! env "UNKNOWN" "unknown")
      (is (= {:unchanged 1} (:tally (sweep! root env))))
      (mergeable! env "MERGEABLE" "clean")
      (is (= {:unchanged 1} (:tally (sweep! root env))))
      (is (= 1 (probes-run env)))))
  (testing "on the other answer"
    (let [{:keys [root id env]} (watched-pr-7)]
      (mergeable! env "MERGEABLE" "clean")
      (is (= {:probed 1} (:tally (sweep! root env))))
      (mergeable! env "UNKNOWN" "unknown")
      (is (= {:unchanged 1} (:tally (sweep! root env))))
      (mergeable! env "CONFLICTING" "conflicting")
      (is (= {:probed 1} (:tally (sweep! root env))))
      (is (= :conflicting (:mergeable (facts root id))))
      (is (= 2 (probes-run env)))))
  (testing "after a push GitHub has not judged yet"
    (let [{:keys [root id env]} (watched-pr-7)]
      (mergeable! env "MERGEABLE" "clean")
      (is (= {:probed 1} (:tally (sweep! root env))))
      (mergeable! env "UNKNOWN" "unknown" :head head-b)
      (is (= {:probed 1} (:tally (sweep! root env))) "the push")
      (is (= {:unchanged 1} (:tally (sweep! root env))))
      (mergeable! env "MERGEABLE" "clean" :head head-b)
      (is (= {:probed 1} (:tally (sweep! root env))) "the first settled answer")
      (is (= {:unchanged 1} (:tally (sweep! root env))))
      (is (= :clean (:mergeable (facts root id)))))))

(deftest a_pull_request_that_never_settles_is_probed_once
  (doseq [more [{:state "MERGED" :merge-commit head-b} {:state "CLOSED"} {:queue "QUEUED"}]]
    (let [{:keys [root env]} (watched-pr-7)]
      (mergeable! env "UNKNOWN" "unknown" more)
      (is (= [{:probed 1} {:unchanged 1} {:unchanged 1} {:unchanged 1}]
             (vec (repeatedly 4 #(:tally (sweep! root env)))))
          (pr-str more)))))

(deftest a_probe_that_reads_unknown_on_a_settled_pull_request_runs_once_more
  (testing "main moved between the snapshot and the probe"
    (let [{:keys [root id env]} (watched-pr-7)]
      (mergeable! env "MERGEABLE" "unknown")
      (is (= {:probed 1} (:tally (sweep! root env))))
      (mergeable! env "MERGEABLE" "clean")
      (is (= {:probed 1} (:tally (sweep! root env))))
      (is (= :clean (:mergeable (facts root id))))
      (is (= {:unchanged 1} (:tally (sweep! root env))))))
  (testing "a probe that always answers unknown does not loop"
    (let [{:keys [root env]} (watched-pr-7)]
      (mergeable! env "MERGEABLE" "unknown")
      (is (= [{:probed 1} {:probed 1} {:unchanged 1} {:unchanged 1}]
             (vec (repeatedly 4 #(:tally (sweep! root env)))))))))

(deftest a_failed_probe_on_a_flip_is_retried
  (let [{:keys [root id env]} (watched-pr-7)]
    (mergeable! env "MERGEABLE" "clean")
    (is (= {:probed 1} (:tally (sweep! root env))))
    (mergeable! env "CONFLICTING" "conflicting")
    (reset! (:probe env) {:exit 1 :err "gh: HTTP 502"})
    (is (= {:error 1} (:tally (sweep! root env))))
    (mergeable! env "CONFLICTING" "conflicting")
    (is (= {:probed 1} (:tally (sweep! root env))))
    (is (= :conflicting (:mergeable (facts root id))))))

(deftest a_cursor_entry_without_a_mergeability_costs_one_probe
  (let [{:keys [root id env]} (watched-pr-7)]
    (is (= {:probed 1} (:tally (sweep! root env))))
    (let [entry (get-in (bp/read-cursor (:cursor env)) [:tickets id])]
      (spit (:cursor env)
            (pr-str {:tik/pulls-cursor 1
                     :tickets {id (str/join ":" (take 2 (str/split entry #":")))}})))
    (is (= {:probed 1} (:tally (sweep! root env))))
    (is (= {:unchanged 1} (:tally (sweep! root env))))))

(deftest an_event_stored_while_the_probe_runs_keeps_the_ticket_due
  (let [{:keys [root id env]} (watched-pr-7)
        verdict (delay (in root "set" id "result.verdict=accepted"))
        env (assoc env :runner (pfake/runner [[#(= "sh" (first %))
                                               (fn [_ _] @verdict @(:probe env))]]))]
    (is (= {:probed 1} (:tally (sweep! root env))))
    (is (= {:probed 1} (:tally (sweep! root env))) "the verdict was not in the log the probe read")
    (is (= {:unchanged 1} (:tally (sweep! root env))))))

(deftest a_late_synced_event_with_an_older_time_makes_the_ticket_due
  (let [{:keys [root id env]} (watched-pr-7)]
    (is (= {:probed 1} (:tally (sweep! root env))))
    (is (= {:unchanged 1} (:tally (sweep! root env))))
    (append-fact! root id [:result :verdict] "accepted" (Instant/parse "2020-01-01T00:00:00Z"))
    (is (= {:probed 1} (:tally (sweep! root env))))
    (is (= {:unchanged 1} (:tally (sweep! root env))))))

(deftest an_uncredited_event_makes_the_ticket_due_once
  (let [{:keys [root id env]} (watched-pr-7)]
    (is (= {:probed 1} (:tally (sweep! root env))))
    (h/with-cli-root root
      #(let [s (core/the-store)
             create (first (filter (comp #{:ticket/create} :event/type) (store/events s id)))]
         ;; stored without a signature, so nothing derives from it
         (store/append! s (event/assert-fact {:ticket (:event/ticket create) :actor "tester"
                                              :at (Instant/parse "2026-12-01T12:00:00Z")
                                              :parents [(:event/id create)]
                                              :path [:result :verdict] :value "accepted"}))
         (is (= 1 (count (:uncredited (core/ticket-ctx s id)))))))
    (is (= {:probed 1} (:tally (sweep! root env))) "the digest covers the log, not the credited events")
    (is (= {:unchanged 1} (:tally (sweep! root env))))))

(deftest a_blocked_ticket_does_not_hold_the_probe_slot
  (let [root (store!)
        ids (sort (repeatedly 2 #(mint! root)))
        env (harness root)]
    ;; the lower id names a repository this host lacks, so its probe stays blocked
    (in root "set" (first ids) "repo=gone")
    (in root "set" (first ids) "pr.url=\"https://github.com/metio/widget/pull/1\"")
    (in root "set" (second ids) "repo=widget")
    (in root "set" (second ids) "pr.url=\"https://github.com/metio/widget/pull/2\"")
    (reset! (:github env) (answer (node {:n 1 :head head-a}) (node {:n 2 :head head-a})))
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\n"})
    (is (= {:blocked 1 :deferred 1} (:tally (sweep! root env :max-probes 1))))
    (is (= {:probed 1 :deferred 1} (:tally (sweep! root env :max-probes 1))))
    (is (= "aaaaaaa" (:head (facts root (second ids)))))))

(deftest a_ticket_with_nothing_to_probe_does_not_hold_the_probe_slot
  (let [root (store!)
        ids (sort (repeatedly 2 #(mint! root)))
        env (harness root)]
    (in root "set" (first ids) "pr.url=\"https://github.com/metio/widget/pull/1\"")
    (in root "set" (second ids) "repo=widget")
    (in root "set" (second ids) "pr.url=\"https://github.com/metio/widget/pull/2\"")
    (reset! (:github env) (answer (node {:n 1 :head head-a}) (node {:n 2 :head head-a})))
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\n"})
    (let [{:keys [tally out]} (sweep! root env :max-probes 1)]
      (is (= {:unprobeable 1 :deferred 1} tally) out)
      (is (re-find #"cannot probe \S+: no \[:repo\] fact" out) out))
    (is (= {:probed 1 :deferred 1} (:tally (sweep! root env :max-probes 1))))))

(deftest a_cursor_of_bare_fingerprints_costs_one_probe
  (let [{:keys [root id env]} (watched-pr-7)]
    (is (= {:probed 1} (:tally (sweep! root env))))
    (let [entry (get-in (bp/read-cursor (:cursor env)) [:tickets id])]
      (spit (:cursor env) (pr-str {:tik/pulls-cursor 1
                                   :tickets {id (first (str/split entry #":"))}})))
    (is (= {:probed 1} (:tally (sweep! root env))))
    (is (= {:unchanged 1} (:tally (sweep! root env))))))

(deftest malformed_attempt_times_leave_the_rest_of_the_cursor
  (let [f (io/file (h/temp-dir! "tik-pulls-cursor") "pulls.edn")]
    (doseq [[attempted expected] [[{"id0" "2026-12-01T12:00:00Z"}
                                   {"id0" (Instant/parse "2026-12-01T12:00:00Z")}]
                                  [{"id0" "yesterday"} {}]
                                  [{:id0 "2026-12-01T12:00:00Z"} {}]
                                  ["never" {}]
                                  [nil {}]]]
      (spit f (pr-str {:tik/pulls-cursor 1 :tickets {"id0" "fp:events"} :attempted attempted}))
      (is (= {:tickets {"id0" "fp:events"} :attempted expected :swept-at nil}
             (bp/read-cursor f))
          (pr-str attempted)))))

(deftest tickets_the_bridge_must_not_read_are_never_queried
  (let [root (store!)
        _ (mint! root "repo=widget" "pr.url=\"https://gitlab.com/metio/widget/-/merge_requests/1\"")
        _ (mint! root "repo=widget" "pr.url=\"https://github.com/someone-else/widget/pull/1\"")
        env (harness root)
        {:keys [tally out]} (sweep! root env)]
    (is (= {:skipped 2} tally))
    (is (re-find #"is not a github.com pull request" out))
    (is (re-find #"belongs to an account outside :pulls :owners" out))
    (is (empty? (graphql-calls env)) "no query for a foreign owner's or another forge's pull request")
    (is (zero? (probes-run env)))))

(deftest a_failing_probe_is_an_error_and_is_retried_on_the_next_sweep
  (let [root (store!)
        id (mint! root "repo=widget" "pr.url=\"https://github.com/metio/widget/pull/7\"")
        env (harness root)]
    (reset! (:github env) (answer (node {:n 7 :head head-a})))
    (reset! (:probe env) {:exit 1 :err "gh: HTTP 502"})
    (let [{:keys [tally out]} (sweep! root env)]
      (is (= {:error 1} tally))
      (is (re-find #"exited 1 — gh: HTTP 502" out))
      (is (nil? (:head (facts root id))) "a failed probe asserts nothing"))
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\n"})
    (is (= {:probed 1} (:tally (sweep! root env))) "the cursor did not advance past the failure")
    (is (= 2 (probes-run env)))))

(deftest a_failed_probe_is_reported_by_the_lines_that_name_its_cause
  (let [{:keys [root env]} (watched-pr-7)]
    (reset! (:probe env)
            {:exit 1
             :err (str "SLF4J(W): No SLF4J providers were found.\n"
                       "SLF4J(W): Defaulting to no-operation (NOP) logger implementation\n"
                       "SLF4J(W): See https://www.slf4j.org/codes.html#noProviders for further details.\n"
                       "feature.sh: no token for the metio notebook in pasejo\n")})
    (let [{:keys [tally out]} (sweep! root env)
          reported (filter #(str/includes? % "error probe of") (str/split-lines out))]
      (is (= {:error 1} tally))
      (is (= 1 (count reported)) out)
      (is (str/ends-with? (str (first reported))
                          "exited 1 — feature.sh: no token for the metio notebook in pasejo"))
      (is (not (str/includes? out "SLF4J")) out))))

(defn- not-found-answer
  "What GitHub answers for the repository `full-name` when the token cannot see it."
  [full-name]
  {:status 200
   :body (json/write-string
          {:data {:repository nil}
           :errors [{:type "NOT_FOUND" :path ["repository"]
                     :message (str "Could not resolve to a Repository with the name '" full-name "'.")}]})})

(deftest a_repository_the_token_cannot_resolve_is_skipped_as_unreadable
  (let [root (store!)
        _ (mint! root "repo=widget" "pr.url=\"https://github.com/metio/widget/pull/7\"")
        secret (mint! root "repo=widget" "pr.url=\"https://github.com/metio/secret/pull/1\"")
        env (harness root)
        line (fn [n]
               (str "unreadable https://github.com/metio/secret: GitHub cannot resolve the repository:"
                    " Could not resolve to a Repository with the name 'metio/secret'.; " n
                    " watched ticket(s) wait on it"))
        lines (fn [out] (filter #(str/starts-with? % "unreadable") (str/split-lines out)))
        entry #(get-in (bp/read-cursor (:cursor env)) [:tickets secret])
        widget (answer (node {:n 7 :head head-a}))]
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\n"})
    (reset! (:github env) #(if (= "secret" (:name %)) (answer (node {:n 1 :head head-a})) widget))
    (is (= {:probed 2} (:tally (sweep! root env))) "both repositories are readable")
    (let [seen (entry)
          late (mint! root "repo=widget" "pr.url=\"https://github.com/metio/secret/pull/2\"")]
      (is (some? seen))
      (reset! (:github env) #(if (= "secret" (:name %)) (not-found-answer "metio/secret") widget))
      (testing "the readable repository is still served, and nothing is an error"
        (let [{:keys [tally out]} (sweep! root env)]
          (is (= {:unchanged 1 :unreadable 1} tally) out)
          (is (= [(line 2)] (lines out)))))
      (testing "a repository read in several batches gets one line"
        (let [{:keys [tally out]} (sweep! root env :batch 1)]
          (is (= {:unchanged 1 :unreadable 1} tally) out)
          (is (= [(line 2)] (lines out)))))
      (is (= 2 (probes-run env)) "no probe ran for the unreadable repository")
      (is (= seen (entry)) "the cursor entry stays")
      (is (not (contains? (:tickets (bp/read-cursor (:cursor env))) late))))))

(deftest a_sweep_whose_every_repository_is_unreadable_is_an_error
  (let [{:keys [root env]} (watched-pr-7)]
    (reset! (:github env) (not-found-answer "metio/widget"))
    (let [{:keys [tally out]} (sweep! root env)]
      (is (= {:unreadable 1 :error 1} tally))
      (is (re-find #"resolved none of the 1 watched repositories" out) out)
      (is (zero? (probes-run env))))))

(deftest refused_or_odd_answers_fail_the_repository_and_probe_nothing
  (doseq [[why response pattern]
          [["403 without a rate limit" {:status 403 :body "{\"message\":\"Resource not accessible by integration\"}"}
            #"403"]
           ["304 to a POST" {:status 304} #"304"]
           ["an answer over 1 MiB" {:status 200 :body (hfake/sized-body (inc gh/graphql-max-bytes))}
            #"more than 1048576 bytes"]
           ["a body that is not JSON" {:status 200 :body "<html>"} #"non-JSON"]
           ["no repository in the answer" {:status 200 :body "{\"data\":{\"repository\":null}}"}
            #"without the repository"]
           ["errors without data"
            {:status 200 :body "{\"errors\":[{\"type\":\"NOT_FOUND\",\"path\":[\"repository\"]}]}"}
            #"without the repository"]
           ["FORBIDDEN on the repository"
            {:status 200 :body (json/write-string {:data {:repository nil}
                                                   :errors [{:type "FORBIDDEN" :path ["repository"]
                                                             :message "Resource not accessible"}]})}
            #"without the repository: Resource not accessible"]]]
    (let [root (store!)
          _ (mint! root "repo=widget" "pr.url=\"https://github.com/metio/widget/pull/7\"")
          env (harness root)]
      (reset! (:github env) response)
      (let [{:keys [tally out]} (sweep! root env)]
        (is (= {:error 1} tally) why)
        (is (re-find pattern out) (str why ": " out))
        (is (zero? (probes-run env)) why)
        (is (= {} (:tickets (bp/read-cursor (:cursor env))))
            (str why ": no ticket counts as read"))
        (is (some? (:swept-at (bp/read-cursor (:cursor env))))
            (str why ": the attempt counts against :min-interval"))))))

(deftest an_unresolvable_pull_request_is_reported_without_failing_the_sweep
  (let [root (store!)
        _ (mint! root "repo=widget" "pr.url=\"https://github.com/metio/widget/pull/7\"")
        env (harness root)]
    (reset! (:github env)
            {:status 200
             :body (json/write-string {:data {:repository {:pr7 nil}}
                                       :errors [{:type "NOT_FOUND" :path ["repository" "pr7"]
                                                 :message "Could not resolve to a PullRequest with the number of 7."}]})})
    (let [{:keys [tally out]} (sweep! root env)]
      (is (= {:unresolved 1} tally))
      (is (re-find #"unresolved https://github.com/metio/widget/pull/7: Could not resolve" out))
      (is (zero? (probes-run env))))))

(deftest a_settled_ticket_drops_out_of_the_watch_and_the_cursor
  (let [root (store!)
        id (mint! root "repo=widget" "pr.url=\"https://github.com/metio/widget/pull/7\"")
        env (harness root)]
    (reset! (:github env) (answer (node {:n 7 :head head-a})))
    (reset! (:probe env) {:out "pr.checks=success\nmerge.commit=\"bbbbbbb\"\n"})
    (is (= {:probed 1} (:tally (sweep! root env))))
    (is (str/includes? (slurp (:cursor env)) id))
    (reset! (:github env) (answer (node {:n 7 :head head-b :state "MERGED" :merge-commit head-b})))
    (let [{:keys [tally]} (sweep! root env)]
      (is (= {} tally) "a merged ticket is settled and no longer watched")
      (is (empty? (rest (graphql-calls env))) "nothing is asked about it")
      (is (not (str/includes? (slurp (:cursor env)) id))))))

(deftest a_sweep_stays_within_max_probes_and_its_budget
  (let [root (store!)
        ids (doall (for [n [1 2 3]]
                     (mint! root "repo=widget" (str "pr.url=\"https://github.com/metio/widget/pull/" n "\""))))
        env (harness root)]
    (reset! (:github env) (answer (node {:n 1 :head head-a}) (node {:n 2 :head head-a})
                                  (node {:n 3 :head head-a})))
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\n"})
    (testing ":max-probes defers the rest to the next sweep"
      (is (= {:probed 2 :deferred 1} (:tally (sweep! root env :max-probes 2))))
      (is (= {:probed 1 :unchanged 2} (:tally (sweep! root env :max-probes 2)))))
    (testing "a spent :budget starts no further probe"
      (reset! (:github env) (answer (node {:n 1 :head head-b}) (node {:n 2 :head head-b})
                                    (node {:n 3 :head head-b})))
      (let [env (assoc env :runner (pfake/runner
                                    [[#(= "sh" (first %))
                                      (fn [_ _]
                                        (swap! (:clock env) #(.plus ^Instant % (Duration/ofMinutes 6)))
                                        {:out "pr.head=\"bbbbbbb\"\n"})]]))]
        (is (= {:probed 1 :deferred 2} (:tally (sweep! root env))))))
    (is (= 3 (count ids)))))

(defn- signer
  "Who signed the current `path` of ticket `id`."
  [root id path]
  (h/with-cli-root root
    #(:by (red/fact-status (red/ticket-state (store/events (core/the-store) id)) path))))

(deftest a_role_set_after_the_sweep_covered_an_outsiders_fact_takes_it_back
  (let [{:keys [root id env]} (watched-pr-7)]
    (in root "set" id "pr.head=\"aaaaaaa\"" "--actor" "outsider")
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\n"})
    (is (= {:probed 1} (:tally (sweep! root env))) "covers the outsider's event")
    (is (= {:unchanged 1} (:tally (sweep! root env))))
    (is (= "outsider" (signer root id [:pr :head])))
    (let [{:keys [tally out]} (sweep! root env :reclaim :bridge)]
      (is (= {:probed 1} tally) out)
      (is (re-find #"\(reclaim\): pr.head=\"aaaaaaa\" \(reclaimed\)" out) out)
      (is (= "github" (signer root id [:pr :head]))))
    (is (= {:unchanged 1} (:tally (sweep! root env :reclaim :bridge))))
    (is (= {:unchanged 1} (:tally (sweep! root env))) "dropping the role makes nothing due")
    (is (= 2 (probes-run env)))))

(deftest a_first_round_of_reclaims_spreads_over_the_sweeps
  (let [root (store!)
        ids (doall (for [n [1 2]]
                     (mint! root "repo=widget" (str "pr.url=\"https://github.com/metio/widget/pull/" n "\""))))
        env (harness root)
        signers #(set (map (fn [id] (signer root id [:pr :head])) ids))]
    (doseq [id ids] (in root "set" id "pr.head=\"aaaaaaa\"" "--actor" "outsider"))
    (reset! (:github env) (answer (node {:n 1 :head head-a}) (node {:n 2 :head head-a})))
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\n"})
    (is (= {:probed 2} (:tally (sweep! root env))))
    (is (= {:probed 1 :deferred 1} (:tally (sweep! root env :reclaim :bridge :max-probes 1))))
    (is (= #{"github" "outsider"} (signers)))
    (is (= {:probed 1 :unchanged 1} (:tally (sweep! root env :reclaim :bridge :max-probes 1))))
    (is (= #{"github"} (signers)))
    (is (= {:unchanged 2} (:tally (sweep! root env :reclaim :bridge :max-probes 1))))))

(deftest a_reclaimed_unknown_causes_no_further_probe
  (let [{:keys [root id env]} (watched-pr-7)]
    (in root "set" id "pr.mergeable=unknown" "--actor" "outsider")
    (reset! (:probe env) {:out "pr.mergeable=unknown\n"})
    (is (= {:probed 1} (:tally (sweep! root env :reclaim :bridge))))
    (is (= "github" (signer root id [:pr :mergeable])))
    (is (= {:unchanged 1} (:tally (sweep! root env :reclaim :bridge))))))

(defn- bridge!
  "Run `tik bridge github` with `config` over the store at `root`, its
  requests and programs answered by `env`: {:exit :out :err :text}."
  [root env config]
  (let [cfg (io/file root "github.edn")]
    (spit cfg (pr-str config))
    (with-redefs [gh/graphql-poster
                  (let [poster gh/graphql-poster]
                    (fn [url token] (poster url token {:transport (:transport env)})))]
      (let [r (h/with-cli-root root
                #(cli/run-argv ["bridge" "github" "--config" (str cfg)] {:runner (:runner env)}))]
        (assoc r :text (str (:out r) (:err r)))))))

(deftest a_probe_of_the_bridge_receives_no_variable_its_config_names
  (let [named ["GITHUB_TOKEN" "BRIDGE_CANARY" "GH_TOKEN" "TIK_KEY"]
        given {"PATH" "/usr/bin:/bin" "GITHUB_TOKEN" "canary" "BRIDGE_CANARY" "canary"
               "GH_TOKEN" "reader" "TIK_KEY" (h/test-key)}]
    (doseq [[why config lost]
            [["the default token" {} ["GITHUB_TOKEN"]]
             [":token" {:token {:env "BRIDGE_CANARY"}} ["GITHUB_TOKEN" "BRIDGE_CANARY"]]
             [":tokens" {:tokens {"metio" {:env "BRIDGE_CANARY"}}} ["GITHUB_TOKEN" "BRIDGE_CANARY"]]
             ["GH_TOKEN named" {:token {:env "GH_TOKEN"}} ["GITHUB_TOKEN" "GH_TOKEN"]]]]
      (testing why
        (let [{:keys [root env]} (watched-pr-7)
              read-specs (atom #{})
              r (with-redefs [context/process-env (constantly given)
                              secret/resolve1 (fn [_ spec & _] (swap! read-specs conj spec) "t0ken")]
                  (bridge! root env (merge {:orgs ["metio"]
                                            :pulls {:state-dir (str (io/file root "state"))}}
                                           config)))
              [{:keys [opts argv]} :as calls] (pfake/calls (:runner env))
              got (merge (apply dissoc given (:unset-env opts)) (:extra-env opts))]
          (is (zero? (:exit r)) (:text r))
          (is (= 1 (count calls)) (:text r))
          (is (= #{(or (:token config) (get-in config [:tokens "metio"]) {:env "GITHUB_TOKEN"})} @read-specs)
              "the bridge itself still reads its token")
          (is (not (str/includes? (str (:text r) argv) "canary")))
          (is (= (apply dissoc (select-keys given named) lost) (select-keys got named))))))))

(deftest bridge_github_says_incomplete_and_fails_only_when_no_checkout_is_left
  (let [root (store!)
        url (fn [n] (str "pr.url=\"https://github.com/metio/widget/pull/" n "\""))
        config {:orgs ["metio"] :token "t0ken"
                :pulls {:state-dir (str (io/file root "state")) :min-interval "PT1M"}}
        subject-only (assoc process-def :process/id :hosted :subject :host)
        run! (fn []
               (let [env (harness root)]
                 (.delete (io/file root "state" (.getName (bp/default-cursor-file root))))
                 (reset! (:github env) (apply answer (for [n [1 2 3]] (node {:n n :head head-a}))))
                 (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\n"})
                 (bridge! root env config)))]
    (spit (io/file root "processes" "hosted.edn") (pr-str subject-only))
    (testing "a ticket with nothing to probe leaves the sweep complete"
      (mint! root (url 1))
      (let [r (run!)]
        (is (zero? (:exit r)) (:text r))
        (is (str/includes? (:out r) "github sweep complete: {:unprobeable 1}") (:out r))))
    (let [hosted (first (str/split-lines (:out (in root "new" "hosted" "--title" "a host" "--no-repo"))))]
      (in root "set" hosted "host=web-1")
      (in root "set" hosted (url 2)))
    (testing "every checkout missing fails the sweep, although a ticket without one was probed"
      (mint! root "repo=gone" (url 3))
      (let [r (run!)]
        (is (= 1 (:exit r)) (:text r))
        (is (str/includes? (:out r) "github sweep incomplete: {:blocked 1, :error 1, :probed 1, :unprobeable 1}") (:out r))
        (is (str/includes? (:err r) "the repository directory of none of the 1 open ticket(s)") (:err r))))
    (testing "one checkout anywhere in the store, watched or not, ends it"
      (mint! root "repo=widget")
      (let [r (run!)]
        (is (zero? (:exit r)) (:text r))
        (is (str/includes? (:out r) "github sweep incomplete: {:blocked 1, :probed 1, :unprobeable 1}") (:out r))))))

(deftest bridge_github_reclaims_for_the_role_its_config_names
  (let [{:keys [root id env]} (watched-pr-7)
        bridge #(bridge! root env %)
        config (fn [pulls & {:as more}]
                 (merge {:orgs ["metio"] :token "t0ken"
                         :pulls (merge {:state-dir (str (io/file root "state"))} pulls)}
                        more))]
    (in root "set" id "pr.head=\"aaaaaaa\"" "--actor" "outsider")
    (doseq [[why pattern refused]
            [["a role that is no keyword" #":reclaim must be a role keyword" (config {:reclaim "bridge"})]
             ["a role beside :pulls" #"takes :reclaim in the :pulls block" (config {} :reclaim :bridge)]
             ["an actor outside the role"
              #":pulls :reclaim refused, nothing probed: other is no member of the role :bridge"
              (config {:reclaim :bridge} :actor "other")]
             ["a role nothing names" #"names the role :gateway" (config {:reclaim :gateway})]]]
      (let [r (bridge refused)]
        (is (= 1 (:exit r)) why)
        (is (re-find pattern (:text r)) (str why ": " (:text r)))
        (is (zero? (probes-run env)) why)
        (is (empty? (graphql-calls env)) why)))
    (let [r (bridge (config {:reclaim :bridge}))]
      (is (zero? (:exit r)) (:text r))
      (is (re-find #"pr.head=\"aaaaaaa\" \(reclaimed\)" (:text r)) (:text r))
      (is (= "github" (signer root id [:pr :head]))))))

(deftest a_bad_pulls_block_is_refused
  (doseq [bad [{:max-probes 0} {:batch "50"} {:budget "five minutes"} {:owners "metio"}
               {:reclaim "bridge"} {:reclaim nil}]]
    (is (thrown? clojure.lang.ExceptionInfo (bp/config {:orgs ["metio"] :pulls bad})) (pr-str bad)))
  (is (thrown? clojure.lang.ExceptionInfo (bp/config {:orgs ["metio"] :reclaim :bridge :pulls {}})))
  (is (= ["metio" "sebhoss"] (:owners (bp/config {:orgs ["metio"]
                                                  :repos ["sebhoss/dotfiles" {:repo "metio/tik"}]
                                                  :pulls {}})))))

(deftest bridge_github_runs_a_pulls_only_config
  (let [root (store!)
        _ (mint! root "repo=widget" "pr.url=\"https://github.com/someone-else/widget/pull/1\"")
        cfg (io/file root "github.edn")]
    (spit cfg (pr-str {:orgs ["metio"] :pulls {:state-dir (str (io/file root "state"))}}))
    (let [r (in root "bridge" "github" "--config" (str cfg))]
      (is (zero? (:exit r)) (str (:out r) (:err r)))
      (is (re-find #"belongs to an account outside :pulls :owners" (:out r)))
      (is (re-find #"github sweep complete: \{:skipped 1\}" (:out r))))
    (testing "a config enabling no source names both"
      (spit cfg (pr-str {:orgs ["metio"]}))
      (let [r (in root "bridge" "github" "--config" (str cfg))]
        (is (= 1 (:exit r)))
        (is (re-find #":actions \{\}, :pulls \{\} or both" (str (:out r) (:err r))))))
    (testing "an invalid :pulls setting is refused before anything is read"
      (spit cfg (pr-str {:orgs ["metio"] :pulls {:max-probes -1}}))
      (let [r (in root "bridge" "github" "--config" (str cfg))]
        (is (= 1 (:exit r)))
        (is (re-find #":max-probes must be a positive integer" (str (:out r) (:err r))))))))

(deftest github_is_read_at_most_once_per_min_interval
  (let [root (store!)
        _ (mint! root "repo=widget" "pr.url=\"https://github.com/metio/widget/pull/7\"")
        env (harness root)]
    (reset! (:github env) (answer (node {:n 7 :head head-a})))
    (reset! (:probe env) {:out "pr.head=\"aaaaaaa\"\n"})
    (is (= {:probed 1} (:tally (sweep! root env))))
    (testing "a sweep 30 s after the last read reads nothing"
      (swap! (:clock env) #(.minus ^Instant % (Duration/ofSeconds 90)))
      (let [{:keys [tally out]} (sweep! root env)]
        (is (= {:rested 1} tally))
        (is (re-find #"within :min-interval PT1M; nothing read" out))
        (is (= 1 (count (graphql-calls env))))))
    (testing "a longer :min-interval is honoured"
      (is (= {:rested 1} (:tally (sweep! root env :min-interval "PT10M")))))
    (testing "once the interval has passed, GitHub is read again"
      (is (= {:unchanged 1} (:tally (sweep! root env))))
      (is (= 2 (count (graphql-calls env)))))))

(deftest a_min_interval_below_a_minute_is_refused
  (doseq [bad ["PT59S" "PT0S" "-PT1M"]]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"below PT1M"
                          (bp/config {:orgs ["metio"] :pulls {:min-interval bad}}))
        bad)))
