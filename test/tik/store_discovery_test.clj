;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.store-discovery-test
  "Root discovery, git-style: TIK_ROOT wins, else the nearest ancestor
  with a hidden .tik store, else the nearest with a classic tickets/
  directory, else the cwd. The tests of discovery run tik as a process
  with a REAL working directory (bb --config keeps the repo's task while
  cwd points into the scenario) and no TIK_ROOT in the environment
  (`tik-at`). The tests of rollouts, populations and probes over a hidden
  store name that store and run in this JVM (`tik-in`)."
  (:require [tik.harness :as h]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]))

(defn- tmpdir []
  (h/temp-dir! "tik-disco"))

(defn- tik-at
  "Run tik as a process with cwd `dir`, TIK_ROOT scrubbed unless
  supplied: discovery walks up from the working directory."
  [dir env & args]
  (apply h/run-tik-process! {:root nil :dir dir :actor "seb" :env env} args))

(defn- tik-in
  "Run tik on the hidden store below `top`."
  [top & args]
  (apply h/run-tik! {:root (io/file top ".tik") :actor "seb"} args))

(defn- hidden-store!
  "Make the empty hidden store below `top`, as `tik init --hidden` does."
  [top]
  (.mkdirs (io/file top ".tik" "tickets")))

(deftest hidden_store_is_found_from_any_depth
  (let [top (tmpdir)
        deep (io/file top "repos" "jaas" "src")]
    (.mkdirs deep)
    (testing "init --hidden marks the portfolio directory"
      (let [r (tik-at top nil "init" "--hidden")]
        (is (zero? (:exit r)) (:err r))
        (is (.isDirectory (io/file top ".tik" "tickets")))))
    (testing "a ticket filed from deep inside a repo lands in .tik"
      (let [r (tik-at deep nil "new" "track" "--title" "portfolio-wide idea")]
        (is (zero? (:exit r)) (:err r))
        (is (= 1 (count (.listFiles (io/file top ".tik" "tickets")))))))
    (testing "ls from anywhere beneath shows the same board"
      (is (re-find #"portfolio-wide idea"
                   (:out (tik-at deep nil "ls"))))
      (is (re-find #"portfolio-wide idea"
                   (:out (tik-at top nil "ls")))))))

(deftest classic_visible_stores_keep_working_from_subdirectories
  (let [top (tmpdir)
        sub (io/file top "docs")]
    (.mkdirs sub)
    (tik-at top nil "new" "track" "--title" "visible store")
    (is (re-find #"visible store" (:out (tik-at sub nil "ls"))))))

(deftest resolution_order_is_env_then_nearest_marker
  (let [outer (tmpdir)
        inner (io/file outer "team")
        elsewhere (tmpdir)]
    (.mkdirs inner)
    (tik-at outer nil "init" "--hidden")
    (tik-at inner nil "init" "--hidden")
    (tik-at outer nil "new" "track" "--title" "outer ticket")
    (tik-at inner nil "new" "track" "--title" "inner ticket")
    (tik-at elsewhere {"TIK_ROOT" (str elsewhere)} "new" "track"
            "--title" "env ticket")
    (testing "the NEAREST .tik wins over an outer one"
      (let [out (:out (tik-at inner nil "ls"))]
        (is (re-find #"inner ticket" out))
        (is (not (re-find #"outer ticket" out)))))
    (testing "TIK_ROOT beats any discovery"
      (let [out (:out (tik-at inner {"TIK_ROOT" (str elsewhere)} "ls"))]
        (is (re-find #"env ticket" out))
        (is (not (re-find #"inner ticket" out)))))))

(deftest a_markerless_directory_stays_a_fresh_store
  ;; temp dirs live outside $HOME with no ancestor markers: the cwd
  ;; must win, exactly as before discovery existed
  (let [lonely (tmpdir)]
    (testing "with no store reachable, ls leads with how to establish one"
      (let [out (:out (tik-at lonely nil "ls"))]
        (is (re-find #"no tik store here yet" out))
        (is (re-find #"tik init" out)
            "the guidance names tik init, not just author/new")))
    (tik-at lonely nil "new" "track" "--title" "born here")
    (is (.isDirectory (io/file lonely "tickets")))
    (testing "once a store exists, the empty-board hint drops the init lines"
      (let [top (tmpdir)]
        (tik-at top nil "init")
        (let [out (:out (tik-at top nil "ls"))]
          (is (re-find #"no tickets yet" out))
          (is (not (re-find #"tik init" out))
              "an established store must not tell you to init again"))))))

(deftest init_refuses_to_double_init
  (let [top (tmpdir)]
    (tik-at top nil "init" "--hidden")
    (let [r (tik-at top nil "init" "--hidden")]
      (is (= 1 (:exit r)))
      (is (re-find #"already a store" (:err r))))))

(deftest init-refuses-a-second-store-of-the-other-layout
  (doseq [[first-args second-args] [[["init"] ["init" "--hidden"]]
                                    [["init" "--hidden"] ["init"]]
                                    [["init" "--sqlite"] ["init" "--hidden"]]
                                    [["init" "--hidden"] ["init" "--sqlite"]]]]
    (let [top (tmpdir)]
      (apply tik-at top nil first-args)
      (tik-at top nil "new" "track" "--title" "visible")
      (let [r (apply tik-at top nil second-args)]
        (is (= 1 (:exit r)) (pr-str first-args second-args))
        (is (re-find #"already a store" (:err r)) (pr-str first-args second-args)))
      (is (str/includes? (:out (tik-at top nil "ls")) "visible")
          (str "the existing ticket stays reachable after " (pr-str second-args))))))

(deftest context_facts_make_the_repo_dimension_automatic
  (let [top (tmpdir)
        jaas (io/file top "jaas" "src")
        chart (io/file top "charts" "stageset")]
    (.mkdirs jaas)
    (.mkdirs chart)
    (.mkdirs (io/file top "jaas" ".git"))
    (tik-at top nil "init" "--hidden")
    (testing "the enclosing git repo becomes a signed repo fact, unasked"
      (let [r (tik-at jaas nil "new" "track" "--title" "renovate for jaas")
            id (str/trim (:out r))]
        (is (re-find #"context: repo=:jaas" (:err r)))
        (is (re-find #"\[:repo\] = :jaas"
                     (:out (tik-at top nil "status" id))))))
    (testing "marker files annotate everything beneath them"
      (spit (io/file top "charts" ".tik-facts.edn")
            "{:team :platform [:component :kind] :chart}")
      (let [r (tik-at chart nil "new" "track" "--title" "bump appVersion")
            id (str/trim (:out r))
            status (:out (tik-at top nil "status" id))]
        (is (re-find #"\[:team\] = :platform" status))
        (is (re-find #"\[:component :kind\] = :chart" status))))
    (testing "an explicit marker beats the automatic repo"
      (spit (io/file top "jaas" ".tik-facts.edn") "{:repo :jaas-monorepo}")
      (let [r (tik-at jaas nil "new" "track" "--title" "second jaas idea")
            id (str/trim (:out r))]
        (is (re-find #"\[:repo\] = :jaas-monorepo"
                     (:out (tik-at top nil "status" id))))))
    (testing "the portfolio view slices by the derived dimension"
      (is (re-find #"renovate for jaas"
                   (:out (tik-at top nil "ls" "--all" "--where" (str "fact:repo=" ":jaas"))))))))

(deftest rollout_builds_the_living_checklist
  (let [top (tmpdir)]
    (doseq [r ["alpha" "beta" "gamma"]]
      (.mkdirs (io/file top r ".git")))
    (.mkdirs (io/file top "not-a-repo"))
    (.mkdirs (io/file top "group" "subgroup" "delta" ".git"))
    (hidden-store! top)
    (.mkdirs (io/file top ".tik" "processes"))
    (spit (io/file top ".tik" "processes" "mig.edn")
          (pr-str {:process/id :mig :process/version 1
                   :process/guard-vocab 1
                   :lint {:runbooks :off}
                   :process/facts {[:proof] [:string {:min 2}]}
                   :process/stages [{:stage/id :started :guards []}
                                    {:stage/id :done :after [:started]
                                     :stage/sticky? true
                                     :guards [[:fact [:proof]]]}]}))
    (testing "one ticket per git repo, a parent, links rendered live"
      (let [r (tik-in top "rollout" "mig")]
        (is (zero? (:exit r)) (:err r))
        (is (re-find #"4 ticket\(s\) created, 0 already covered, 4 repo\(s\) total"
                     (:out r)))
        (is (re-find #"\(started\)\s+[0-9a-f]{8} mig: alpha" (:out r)))
        (is (re-find #"\(started\)\s+[0-9a-f]{8} mig: group/subgroup/delta"
                     (:out r))
            "GitLab-style nested repos are found; identity is the path")
        (is (not (re-find #"not-a-repo" (:out r))))))
    (testing "children carry the repo dimension"
      (is (re-find #"beta" (:out (tik-in top "ls" "--all" "--where" (str "fact:repo=" ":beta"))))))
    (testing "re-runs are idempotent and the checklist derives progress"
      (let [beta-id (-> (tik-in top "ls" "--all" "--where" (str "fact:repo=" ":beta"))
                        :out str/split-lines first (str/split #"\s+") first)]
        (tik-in top "set" beta-id "proof=\"pr-42\"")
        (let [r (tik-in top "rollout" "mig")]
          (is (re-find #"0 ticket\(s\) created, 4 already covered" (:out r)))
          (is (re-find #"\(done\)\s+[0-9a-f]{8} mig: beta" (:out r))
              "the checkmark derived itself from the child's evidence"))))))

(defn- store-fingerprint
  "Every ticket dir of a hidden store mapped to its sorted event file names:
  the whole event-id set, independent of listing order."
  [top]
  (into (sorted-map)
        (for [^java.io.File d (.listFiles (io/file top ".tik" "tickets"))
              :when (.isDirectory d)]
          [(.getName d)
           (sort (map #(.getName ^java.io.File %)
                      (.listFiles (io/file d "events"))))])))

(defn- rollout-store!
  "A hidden store over alpha, beta and group/delta with the mig process."
  []
  (let [top (tmpdir)]
    (doseq [r ["alpha" "beta"]]
      (.mkdirs (io/file top r ".git")))
    (.mkdirs (io/file top "group" "delta" ".git"))
    (hidden-store! top)
    (.mkdirs (io/file top ".tik" "processes"))
    (spit (io/file top ".tik" "processes" "mig.edn")
          (pr-str {:process/id :mig :process/version 1
                   :process/guard-vocab 1 :lint {:runbooks :off}
                   :process/stages [{:stage/id :started :guards []}]}))
    top))

(deftest rollout_mints_byte_identical_events_on_independent_stores
  ;; two backends that cannot see each other run the same scheduled
  ;; rollout: the same period and delegate must yield the same event-id
  ;; set, so a union merge keeps one parent and one child per repo
  (let [[a b c] (repeatedly 3 rollout-store!)
        run! (fn [top period]
               (tik-in top "rollout" "mig" "--period" period
                       "--actor" "tik-backend"))]
    (is (zero? (:exit (run! a "2026-W43"))))
    (is (zero? (:exit (run! b "2026-W43"))))
    (testing "same intent → identical tickets and events"
      (is (= 4 (count (store-fingerprint a))) "one parent + three children")
      (is (= (store-fingerprint a) (store-fingerprint b))))
    (testing "a re-run on a converged store writes nothing"
      (let [before (store-fingerprint a)]
        (is (re-find #"0 ticket\(s\) created, 3 already covered"
                     (:out (run! a "2026-W43"))))
        (is (= before (store-fingerprint a)))))
    (testing "a new repo lands identically on both stores"
      (doseq [top [a b]]
        (.mkdirs (io/file top "gamma" ".git"))
        (run! top "2026-W44"))
      (is (= 5 (count (store-fingerprint a))))
      (is (= (store-fingerprint a) (store-fingerprint b))))
    (testing "a different period mints different tickets, never a second
              create under one id"
      (run! c "2026-W44")
      (is (empty? (filter (set (keys (store-fingerprint a)))
                          (keys (store-fingerprint c))))))))

(deftest rollout_reasserts_a_link_after_the_retraction_it_observed
  ;; a write claims just after the latest event it saw, so a re-assert in
  ;; a period that began before the retraction still supersedes it once
  ;; and the next run is quiet
  (let [top (rollout-store!)
        run! #(tik-in top "rollout" "mig" "--period" "2026-W43")
        _ (run!)
        parent (-> (tik-in top "ls") :out str/split-lines
                   (->> (filter #(re-find #"mig rollout" %)))
                   first (str/split #"\s+") first)]
    ;; the retraction claims the wall clock, after the period began
    (is (zero? (:exit (tik-in top "retract" parent "link.alpha"))))
    (is (not (re-find #"mig: alpha" (:out (tik-in top "status" parent))))
        "the retraction took the child off the checklist")
    (run!)
    (is (re-find #"mig: alpha" (:out (tik-in top "status" parent))))
    (let [before (store-fingerprint top)]
      (run!)
      (is (= before (store-fingerprint top)) "converged: nothing re-written"))))

(defn- scoped-store!
  "A hidden store over go repos alpha and group/gamma and a non-go beta,
  with a `rule` process whose :scope selects go modules and whose probe
  observes a README. :holds is not sticky: it stands only while the
  README does."
  []
  (let [top (tmpdir)]
    (doseq [r ["alpha" "beta" "group/gamma"]]
      (.mkdirs (io/file top r ".git")))
    (doseq [r ["alpha" "group/gamma"]]
      (spit (io/file top r "go.mod") "module x\n"))
    (hidden-store! top)
    (.mkdirs (io/file top ".tik" "processes"))
    (.mkdirs (io/file top ".tik" "probes"))
    (spit (io/file top ".tik" "probes" "go-module.sh") "test -f go.mod\n")
    (spit (io/file top ".tik" "probes" "readme.sh")
          "if [ -f README.md ]; then echo readme=:present; else echo readme=:absent; fi\n")
    (spit (io/file top ".tik" "processes" "rule.edn")
          (pr-str {:process/id :rule :process/version 1
                   :process/guard-vocab 1 :lint {:runbooks :off}
                   :scope "probes/go-module.sh"
                   :probe "probes/readme.sh"
                   :process/facts {[:readme] [:enum :present :absent]}
                   :process/stages [{:stage/id :tracked :guards []}
                                    {:stage/id :holds :after [:tracked]
                                     :guards [[:fact= [:readme] :present]]}
                                    {:stage/id :retired :after [:tracked]
                                     :stage/sticky? true
                                     :guards [[:fact [:population :left]]]}]}))
    top))

(defn- child-of-repo [top repo]
  (-> (tik-in top "ls" "--all" "--where" (str "fact:repo=" repo))
      :out str/split-lines first (str/split #"\s+") first))

(deftest rollout_scope_narrows_the_population
  (let [top (scoped-store!)]
    (testing "the definition's :scope decides membership"
      (let [r (tik-in top "rollout" "rule")]
        (is (zero? (:exit r)) (:err r))
        (is (re-find #"2 ticket\(s\) created, 0 already covered, 2 repo\(s\) total, 1 outside the scope"
                     (:out r)))
        (is (re-find #"rule: alpha" (:out r)))
        (is (re-find #"rule: group/gamma" (:out r)))
        (is (not (re-find #"rule: beta" (:out r))))))
    (testing "--scope wins over the definition"
      (let [r (tik-in top "rollout" "rule" "--scope" "test \"$TIK_REPO\" = beta")]
        (is (zero? (:exit r)) (:err r))
        (is (re-find #"1 ticket\(s\) created, 0 already covered, 1 repo\(s\) total, 2 outside the scope"
                     (:out r)))))))

(deftest a_scope_script_named_from_the_working_directory_runs_in_each_repository
  ;; the script lies below this JVM's working directory and is named
  ;; relative to it, while it runs with cwd in the member's repository
  (let [top (scoped-store!)
        script (io/file "target" (str "scope-" (random-uuid) ".sh"))]
    (io/make-parents script)
    (try
      (spit script "test -f go.mod\n")
      (let [r (tik-in top "rollout" "rule" "--scope" (str script))]
        (is (zero? (:exit r)) (:err r))
        (is (re-find #"2 ticket\(s\) created, 0 already covered, 2 repo\(s\) total, 1 outside the scope"
                     (:out r))))
      (finally (io/delete-file script true)))))

(deftest rollout_scope_failures_are_reported_never_read_as_out
  (let [top (scoped-store!)]
    (testing "an exit other than 0 or 1 is unanswered: reported, left out, exit 1"
      (let [r (tik-in top "rollout" "rule" "--scope"
                      "if [ \"$TIK_REPO\" = beta ]; then exit 2; fi; test -f go.mod")]
        (is (= 1 (:exit r)))
        (is (re-find #"beta: scope exited 2" (:err r)))
        (is (re-find #"2 ticket\(s\) created.*1 unanswered" (:out r))
            "the answered repos still roll out")))
    (testing "a non-string :scope is refused"
      (spit (io/file top ".tik" "processes" "bad.edn")
            (pr-str {:process/id :bad :process/version 1
                     :process/guard-vocab 1 :lint {:runbooks :off}
                     :scope 42
                     :process/stages [{:stage/id :tracked :guards []}]}))
      (let [r (tik-in top "rollout" "bad")]
        (is (= 1 (:exit r)))
        (is (re-find #"script path or shell command" (str (:out r) (:err r))))
        (is (h/clean-output? (str (:out r) (:err r))))))))

(deftest rollout_with_an_empty_population_mints_nothing
  (let [top (scoped-store!)
        r (tik-in top "rollout" "rule" "--scope" "false")]
    (is (zero? (:exit r)) (:err r))
    (is (re-find #"0 repo\(s\) in scope, 3 outside the scope — nothing rolled out"
                 (:out r)))
    (is (empty? (.listFiles (io/file top ".tik" "tickets"))))))

(deftest a_standing_rule_follows_its_population_and_its_evidence
  ;; per-repo tickets under a scope, kept current by rollout and probe:
  ;; a new member arrives non-compliant, a compliant one regresses when
  ;; the world does, and the parent's link counts show the estate
  (let [top (scoped-store!)
        run! (fn [& args] (apply tik-in top args))]
    (spit (io/file top "alpha" "README.md") "# alpha\n")
    (run! "rollout" "rule" "--period" "2026-W43")
    (run! "probe")
    (let [parent (-> (run! "ls") :out str/split-lines
                     (->> (filter #(re-find #"rule rollout" %)))
                     first (str/split #"\s+") first)
          links #(re-find #"links:.*" (:out (run! "status" parent)))]
      (testing "alpha holds, gamma does not"
        (is (re-find #"holds" (:out (run! "status" (child-of-repo top ":alpha")))))
        (is (= "links:  (tracked 1 · holds 1)" (links))))
      (testing "a new go repo joins the population and starts non-compliant"
        (.mkdirs (io/file top "delta" ".git"))
        (spit (io/file top "delta" "go.mod") "module d\n")
        (is (re-find #"1 ticket\(s\) created, 2 already covered"
                     (:out (run! "rollout" "rule" "--period" "2026-W44"))))
        (run! "probe")
        (is (= "links:  (tracked 2 · holds 1)" (links)))
        (let [out (:out (run! "status" parent "--links" "holds"))]
          (is (re-find #"rule: alpha" out) "--links narrows to the compliant")
          (is (not (re-find #"rule: delta" out)))))
      (testing "removing the README regresses alpha by derivation"
        (.delete (io/file top "alpha" "README.md"))
        (is (re-find #"alpha: readme = :absent" (:out (run! "probe"))))
        (is (= "links:  (tracked 3)" (links)))))))

(defn- events-of [top]
  (reduce + (map count (vals (store-fingerprint top)))))

(deftest rollout_reports_a_departure_and_retires_it_only_on_request
  (let [top (scoped-store!)
        run! (fn [& args] (apply tik-in top args))]
    (run! "rollout" "rule" "--period" "2026-W43")
    (.delete (io/file top "alpha" "go.mod"))
    (testing "without --retire the departure is reported and nothing is written"
      (let [before (events-of top)
            r (run! "rollout" "rule" "--period" "2026-W43")]
        (is (zero? (:exit r)) (:err r))
        (is (re-find #"1 ticket\(s\) whose repository left the population \(pass --retire to record it\): alpha \(outside the scope\)"
                     (:out r)))
        (is (= before (events-of top)))))
    (testing "--retire records the reason as a signed fact and settles the child"
      (let [alpha (child-of-repo top ":alpha")
            r (run! "rollout" "rule" "--period" "2026-W43" "--retire")]
        (is (re-find #"alpha: outside the scope — retired" (:out r)))
        (let [st (:out (run! "status" alpha))]
          (is (re-find #"\[:population :left\] = \"outside the scope\"" st))
          (is (re-find #"retired" st)))
        (is (not (re-find #"rule: alpha" (:out (run! "ls"))))
            "a settled child leaves the open board")
        (is (not (re-find #"alpha" (:out (run! "probe"))))
            "probe sweeps skip it")))
    (testing "a retired child is retired once"
      (let [before (events-of top)]
        (is (not (re-find #"— retired"
                          (:out (run! "rollout" "rule" "--period" "2026-W43" "--retire")))))
        (is (= before (events-of top)))))
    (testing "a deleted repository is retired as absent"
      (doseq [f (reverse (file-seq (io/file top "group")))] (.delete ^java.io.File f))
      (is (re-find #"group/gamma: repository absent — retired"
                   (:out (run! "rollout" "rule" "--period" "2026-W43" "--retire")))))))

(deftest a_returning_repository_gets_a_fresh_ticket
  (let [top (scoped-store!)
        run! (fn [& args] (apply tik-in top args))]
    (run! "rollout" "rule" "--period" "2026-W43")
    (let [old (child-of-repo top ":alpha")]
      (.delete (io/file top "alpha" "go.mod"))
      (run! "rollout" "rule" "--period" "2026-W43" "--retire")
      (spit (io/file top "alpha" "go.mod") "module x\n")
      (let [r (run! "rollout" "rule" "--period" "2026-W43" "--retire")
            ids (->> (run! "ls" "--all" "--where" "fact:repo=:alpha")
                     :out str/split-lines (map #(first (str/split % #"\s+"))) set)]
        (is (re-find #"1 ticket\(s\) created, 1 already covered" (:out r))
            "the same period still mints a distinct ticket")
        (is (= 2 (count ids)) "the old ticket keeps its history beside the new one")
        (is (contains? ids old))
        (let [parent (-> (run! "ls") :out str/split-lines
                         (->> (filter #(re-find #"rule rollout" %)))
                         first (str/split #"\s+") first)
              fresh (first (disj ids old))]
          (is (re-find (re-pattern (str fresh ".*rule: alpha"))
                       (:out (run! "status" parent)))
              "the parent's link points at the fresh ticket"))
        (let [before (events-of top)]
          (run! "rollout" "rule" "--period" "2026-W43" "--retire")
          (is (= before (events-of top)) "and the store is converged"))))))

(deftest an_unanswered_scope_never_retires
  (let [top (scoped-store!)
        run! (fn [& args] (apply tik-in top args))]
    (run! "rollout" "rule" "--period" "2026-W43")
    (let [r (run! "rollout" "rule" "--period" "2026-W43" "--retire"
                  "--scope" "exit 3")]
      (is (= 1 (:exit r)))
      (is (not (re-find #"— retired" (:out r))))
      (is (re-find #"0 repo\(s\) in scope" (:out r))
          "the run itself completed, so the absence of retirement is a result"))))

(deftest retirement_is_byte_identical_on_independent_stores
  (let [[a b] (repeatedly 2 scoped-store!)]
    (doseq [top [a b]]
      (tik-in top "rollout" "rule" "--period" "2026-W43" "--actor" "tik-backend")
      (.delete (io/file top "alpha" "go.mod"))
      (tik-in top "rollout" "rule" "--period" "2026-W44" "--actor" "tik-backend"
              "--retire"))
    (is (= (store-fingerprint a) (store-fingerprint b)))))

(deftest probe_derives_facts_from_the_world
  (let [top (tmpdir)]
    (doseq [r ["alpha" "beta"]]
      (.mkdirs (io/file top r ".git")))
    (hidden-store! top)
    (.mkdirs (io/file top ".tik" "processes"))
    (spit (io/file top ".tik" "processes" "mig.edn")
          (pr-str {:process/id :mig :process/version 1
                   :process/guard-vocab 1
                   :lint {:runbooks :off}
                   :probe "probes/mig.sh"
                   :process/facts {[:proof] [:string {:min 2}]}
                   :process/stages [{:stage/id :started :guards []}
                                    {:stage/id :done :after [:started]
                                     :stage/sticky? true
                                     :guards [[:fact [:proof]]]}]}))
    (.mkdirs (io/file top ".tik" "probes"))
    (spit (io/file top ".tik" "probes" "mig.sh")
          "if [ -f marker.txt ]; then echo \"proof=\\\"$(cat marker.txt)\\\"\"; fi\n")
    (tik-in top "rollout" "mig")
    (testing "no evidence in the world, no facts asserted"
      (is (re-find #"0 fact\(s\) derived" (:out (tik-in top "probe")))))
    (testing "evidence appears; the probe records it and the stage derives"
      (spit (io/file top "alpha" "marker.txt") "pr-77")
      (let [r (tik-in top "probe")]
        (is (re-find #"alpha: proof = \"pr-77\"" (:out r)))
        (is (re-find #"alpha -> .*done" (:out r)))
        (is (re-find #"1 fact\(s\) derived" (:out r)))))
    (testing "re-probing an unchanged world asserts nothing"
      (is (re-find #"0 fact\(s\) derived" (:out (tik-in top "probe")))))))

(deftest org_authoring_rules_feed_check_and_prompt_alike
  (let [top (tmpdir)]
    (hidden-store! top)
    (spit (io/file top ".tik" "authoring-rules.edn")
          (pr-str {:rules [{:id :metio-ban-foo :on :stage-name
                            :match "^foo" :level :warning
                            :msg "violates metio house style"
                            :teach "metio house style: never name a stage foo-anything."}]}))
    (spit (io/file top "answers.edn")
          (pr-str {:name "x"
                   :stages [{:name "foo-bar" :after [] :needs []}]}))
    (testing "check applies the org rule"
      (is (re-find #"metio house style"
                   (:out (tik-in top "author" "check" (io/file top "answers.edn"))))))
    (testing "the prompt teaches the very same rule"
      (is (re-find #"metio house style: never name a stage"
                   (:out (tik-in top "author" "prompt")))))))

(deftest rollout_reruns_converge_titles
  ;; a child created under an old naming scheme gets retitled by the
  ;; next rollout run — as a superseding fact, never by editing history
  (let [top (tmpdir)]
    (.mkdirs (io/file top "alpha" ".git"))
    (hidden-store! top)
    (.mkdirs (io/file top ".tik" "processes"))
    (spit (io/file top ".tik" "processes" "mig.edn")
          (pr-str {:process/id :mig :process/version 1
                   :process/guard-vocab 1 :lint {:runbooks :off}
                   :process/stages [{:stage/id :started :guards []}]}))
    (let [old (str/trim (:out (tik-in top "new" "mig" "--title" "alpha")))]
      (tik-in top "set" old "repo=:alpha")
      (tik-in top "rollout" "mig")
      (testing "adopted, not duplicated; renamed, not rewritten"
        (let [out (:out (tik-in top "ls"))]
          (is (re-find #"mig: alpha" out))
          (is (= 1 (count (re-seq #"alpha" out))))))
      (testing "the original title survives in the log"
        (is (re-find #"create .*:(ticket/)?title \"alpha\""
                     (:out (tik-in top "log" old))))))))

(deftest link_section_orders_by_the_target_process_and_deduplicates
  (let [top (tmpdir)]
    (doseq [r ["alpha" "beta" "gamma"]]
      (.mkdirs (io/file top r ".git")))
    (hidden-store! top)
    (.mkdirs (io/file top ".tik" "processes"))
    (spit (io/file top ".tik" "processes" "mig.edn")
          (pr-str {:process/id :mig :process/version 1
                   :process/guard-vocab 1 :lint {:runbooks :off}
                   :process/facts {[:proof] [:string {:min 2}]
                                   [:ack] [:string {:min 2}]}
                   :process/stages [{:stage/id :started :guards []}
                                    {:stage/id :proven :after [:started]
                                     :guards [[:fact [:proof]]]}
                                    {:stage/id :acked :after [:proven]
                                     :stage/sticky? true
                                     :guards [[:fact [:ack]]]}]}))
    (tik-in top "rollout" "mig")
    (let [find-child (fn [r] (-> (tik-in top "ls" "--all" "--where"
                                         (str "fact:repo=:" r))
                                 :out str/split-lines first
                                 (str/split #"\s+") first))
          parent (-> (tik-in top "ls") :out str/split-lines
                     (->> (filter #(re-find #"rollout" %)))
                     first (str/split #"\s+") first)]
      (tik-in top "set" (find-child "gamma") "proof=\"pr-1\"" "ack=\"ok\"")
      (tik-in top "set" (find-child "alpha") "proof=\"pr-2\"")
      (let [links (->> (tik-in top "status" parent) :out
                       str/split-lines
                       (filter #(re-find #"^\s+\([a-z]" %))
                       vec)]
        (testing "least progressed first, per the process's own ordering"
          (is (re-find #"\(started\).*beta" (first links)) (pr-str links))
          (is (re-find #"\(proven\).*alpha" (second links)))
          (is (re-find #"\(acked\).*gamma" (nth links 2))))
        (testing "the rel is omitted when the title already says it"
          (is (not-any? #(re-find #"\[beta\]" %) links))))
      (testing "link facts stay out of the rendered facts table"
        (is (not (re-find #"\[:link"
                          (:out (tik-in top "status" parent)))))))))

(deftest link_section_summarizes_and_filters
  (let [top (tmpdir)]
    (doseq [r ["alpha" "beta" "gamma"]]
      (.mkdirs (io/file top r ".git")))
    (hidden-store! top)
    (.mkdirs (io/file top ".tik" "processes"))
    (spit (io/file top ".tik" "processes" "mig.edn")
          (pr-str {:process/id :mig :process/version 1
                   :process/guard-vocab 1 :lint {:runbooks :off}
                   :process/facts {[:proof] [:string {:min 2}]}
                   :process/stages [{:stage/id :started :guards []}
                                    {:stage/id :done :after [:started]
                                     :stage/sticky? true
                                     :guards [[:fact [:proof]]]}]}))
    (tik-in top "rollout" "mig")
    (let [child (-> (tik-in top "ls" "--all" "--where" (str "fact:repo=" ":beta"))
                    :out str/split-lines first (str/split #"\s+") first)
          parent (-> (tik-in top "ls") :out str/split-lines
                     (->> (filter #(re-find #"rollout" %)))
                     first (str/split #"\s+") first)]
      (tik-in top "set" child "proof=\"pr-9\"")
      (testing "the header counts per stage, in process order"
        (is (re-find #"links:  \(started 2 · done 1\)"
                     (:out (tik-in top "status" parent)))))
      (testing "--links narrows the rows; the header still counts all"
        (let [out (:out (tik-in top "status" parent "--links" ":done"))]
          (is (re-find #"links:  \(started 2 · done 1\)" out))
          (is (re-find #"mig: beta" out))
          (is (not (re-find #"mig: alpha" out))))))))

(deftest status_names_the_pinned_definition_after_migration
  (let [top (tmpdir)]
    (hidden-store! top)
    (.mkdirs (io/file top ".tik" "processes"))
    (spit (io/file top ".tik" "processes" "second.edn")
          (pr-str {:process/id :second :process/version 3
                   :process/guard-vocab 1 :lint {:runbooks :off}
                   :process/stages [{:stage/id :here :guards []}]}))
    (let [id (str/trim (:out (tik-in top "new" "track" "--title" "mover")))]
      (is (re-find #"rules:   :track v1" (:out (tik-in top "status" id))))
      (tik-in top "reprocess" id (io/file top ".tik" "processes" "second.edn") "--apply"
              "--reason" "moving on")
      (testing "the pinned definition names the rules, not the create label"
        (is (re-find #"rules:   :second v3"
                     (:out (tik-in top "status" id))))))))

(deftest packing_changes_layout_never_truth
  (let [top (tmpdir)]
    (hidden-store! top)
    (let [id (str/trim (:out (tik-in top "new" "track" "--title" "packable")))
          evdir (io/file top ".tik" "tickets" id "events")]
      (tik-in top "set" id "note=\"gathering\"")
      (tik-in top "set" id "outcome=\"all wrapped up\"")
      (let [before (:out (tik-in top "status" id))
            loose-before (count (.listFiles evdir))]
        (testing "pack consolidates the settled ticket"
          (let [r (tik-in top "pack")]
            (is (re-find #"1 ticket\(s\) packed" (:out r)))
            (is (some #(re-matches #"events\.[0-9a-f]{64}\.pack" (.getName ^java.io.File %))
                      (.listFiles evdir)))
            (is (< (count (.listFiles evdir)) loose-before))))
        (testing "derivation is byte-identical after packing"
          (is (= before (:out (tik-in top "status" id)))))
        (testing "verify checks every packed slice against its id"
          (let [r (tik-in top "verify" id)]
            (is (re-find #"packed slice hashes to id" (:out r)))
            (is (re-find #"verify: PASS" (:out r)))))
        (testing "appends after packing land loose and merge on read"
          (tik-in top "comment" id "postscript")
          (is (re-find #"attach .*comment/"
                       (:out (tik-in top "log" id))))
          (is (some #(str/ends-with? (.getName ^java.io.File %) ".edn")
                    (.listFiles evdir))))
        (testing "re-packing folds the loose newcomers in"
          (tik-in top "pack" id)
          (let [r (tik-in top "verify" id)]
            (is (re-find #"verify: PASS" (:out r)))))))))

(deftest rollout_retire_is_a_switch_before_the_process
  (let [top (scoped-store!)]
    (tik-in top "rollout" "rule" "--period" "2026-W43")
    (.delete (io/file top "alpha" "go.mod"))
    (let [r (tik-in top "rollout" "--retire" "rule" "--period" "2026-W43")]
      (is (zero? (:exit r)) (:err r))
      (is (re-find #"alpha: outside the scope — retired" (:out r))))))

(defn- population-store!
  "A hidden store over no git repository at all, with a plain directory
  `aro`, a `proj` process without :subject, a `patch` process whose
  :subject is [:host] and whose :population is `hosts`, and the given
  populations.edn."
  [populations]
  (let [top (tmpdir)]
    (.mkdirs (io/file top "aro"))
    (hidden-store! top)
    (.mkdirs (io/file top ".tik" "processes"))
    (spit (io/file top ".tik" "populations.edn") (pr-str populations))
    (spit (io/file top ".tik" "processes" "proj.edn")
          (pr-str {:process/id :proj :process/version 1
                   :process/guard-vocab 1 :lint {:runbooks :off}
                   :process/stages [{:stage/id :tracked :guards []}
                                    {:stage/id :retired :after [:tracked]
                                     :stage/sticky? true
                                     :guards [[:fact [:population :left]]]}]}))
    (spit (io/file top ".tik" "processes" "patch.edn")
          (pr-str {:process/id :patch :process/version 1
                   :process/guard-vocab 1 :lint {:runbooks :off}
                   :subject [:host] :population :hosts
                   :probe "echo seen=$TIK_SUBJECT; echo where=$(basename \"$PWD\")"
                   :process/facts {[:seen] [:string] [:where] [:string]}
                   :process/stages [{:stage/id :tracked :guards []}
                                    {:stage/id :seen :after [:tracked]
                                     :guards [[:fact [:seen]]]}]}))
    top))

(defn- child-titled
  "The id of the ticket titled exactly `title` — a text search would
  also match the parent, whose links carry the children's titles."
  [top title]
  (some (fn [line]
          (when (str/ends-with? (str/trim line) title)
            (first (str/split (str/trim line) #"\s+"))))
        (str/split-lines (:out (tik-in top "ls" "--all")))))

(def ^:private products
  {:products {:list ["klimpi" "Sales training" {:subject "aro" :dir "aro"}]}
   :hosts {:command "printf 'n1.example.org\\nn2.example.org\\n'"}})

(deftest a_listed_population_needs_no_git_repository
  (let [top (population-store! products)
        r (tik-in top "rollout" "proj" "--population" "products" "--period" "2026-W43")]
    (is (zero? (:exit r)) (:err r))
    (is (re-find #"3 ticket\(s\) created, 0 already covered, 3 subject\(s\) total" (:out r)))
    (testing "the subject fact defaults to [:project], strings stay strings"
      (let [id (child-titled top "proj: Sales training")
            st (:out (tik-in top "status" id))]
        (is (re-find #"\[:project\] = \"Sales training\"" st))
        (is (not (re-find #"\[:repo\]" st)) "a member without a directory has no repository")))
    (testing "a member with a directory below the holder also gets [:repo]"
      (let [id (-> (tik-in top "ls" "--where" "fact:repo=:aro") :out str/split-lines first
                   (str/split #"\s+") first)
            st (:out (tik-in top "status" id))]
        (is (re-find #"\[:project\] = \"aro\"" st))
        (is (re-find #"\[:repo\] = :aro" st))))
    (testing "a re-run writes nothing"
      (let [before (store-fingerprint top)]
        (is (re-find #"0 ticket\(s\) created, 3 already covered"
                     (:out (tik-in top "rollout" "proj" "--population" "products"
                                   "--period" "2026-W43"))))
        (is (= before (store-fingerprint top)))))))

(deftest a_command_population_feeds_the_definitions_subject
  (let [top (population-store! products)
        r (tik-in top "rollout" "patch" "--period" "2026-W43")]
    (is (zero? (:exit r)) (:err r))
    (is (re-find #"2 ticket\(s\) created, 0 already covered, 2 subject\(s\) total" (:out r)))
    (is (re-find #"patch: n1.example.org" (:out r)))
    (let [id (child-titled top "patch: n2.example.org")]
      (is (re-find #"\[:host\] = \"n2.example.org\"" (:out (tik-in top "status" id))))
      (testing "probe runs a subject ticket at the holder, told its subject"
        (let [p (tik-in top "probe" id)]
          (is (zero? (:exit p)) (:err p))
          (is (re-find #"n2.example.org: seen = \"n2.example.org\"" (:out p)))
          (is (re-find (re-pattern (str "where = \"" (.getName ^java.io.File top) "\""))
                       (:out p))))))))

(deftest a_population_question_without_an_answer_never_reads_as_empty
  (testing "a failing command dies and writes nothing"
    (let [top (population-store! {:hosts {:command "echo boom >&2; exit 3"}})
          before (store-fingerprint top)
          r (tik-in top "rollout" "patch" "--period" "2026-W43" "--retire")]
      (is (= 1 (:exit r)))
      (is (re-find #"population hosts: command exited 3 — boom" (:err r)))
      (is (= before (store-fingerprint top)))))
  (testing "a line with more fields than subject and dir is refused, naming the fix"
    (let [top (population-store! {:hosts {:command "printf 'a\\tplain\\tmain\\t/x\\n'"}})
          r (tik-in top "rollout" "patch")]
      (is (= 1 (:exit r)))
      (is (re-find #"line 1 has 4 tab-separated fields.*aro list \| cut -f1,4" (:err r)))))
  (testing "an undeclared population names the declared ones"
    (let [r (tik-in (population-store! products) "rollout" "proj" "--population" "nope")]
      (is (= 1 (:exit r)))
      (is (re-find #"population nope is not declared.*declared: hosts, products" (:err r)))))
  (testing "a declaration with both sources is refused"
    (let [r (tik-in (population-store! {:x {:list ["a"] :command "echo a"}})
                    "rollout" "proj" "--population" "x")]
      (is (= 1 (:exit r)))
      (is (re-find #"exactly one of :list or :command" (:err r)))))
  (testing "a subject listed twice with different directories is refused"
    (let [r (tik-in (population-store! {:x {:list [{:subject "a" :dir "aro"} "a"]}})
                    "rollout" "proj" "--population" "x")]
      (is (= 1 (:exit r)))
      (is (re-find #"lists a more than once with different directories" (:err r))))))

(deftest an_unusable_directory_leaves_its_member_out_and_fails_the_run
  (let [top (population-store! {:x {:list ["ok" {:subject "gone" :dir "missing"}
                                           {:subject "far" :dir "/"}]}})
        r (tik-in top "rollout" "proj" "--population" "x")]
    (is (= 1 (:exit r)))
    (is (re-find #"gone: no such directory: .*missing — left out of this run" (:err r)))
    (is (re-find #"far: / is outside .* — left out of this run" (:err r)))
    (is (re-find #"1 ticket\(s\) created, 0 already covered, 1 subject\(s\) total, 2 unanswered"
                 (:out r)))))

(deftest a_repo_subject_needs_a_directory
  (let [top (population-store! products)]
    (spit (io/file top ".tik" "processes" "repo.edn")
          (pr-str {:process/id :repo :process/version 1
                   :process/guard-vocab 1 :lint {:runbooks :off}
                   :subject :repo
                   :process/stages [{:stage/id :tracked :guards []}]}))
    (let [r (tik-in top "rollout" "repo" "--population" "products")]
      (is (= 1 (:exit r)))
      (is (re-find #"klimpi: no directory, and the subject fact is \[:repo\]" (:err r)))
      (is (re-find #"1 ticket\(s\) created.*1 subject\(s\) total" (:out r)))
      (is (re-find #"repo: aro" (:out r))))))

(deftest a_member_leaving_a_population_is_retired_on_request
  (let [top (population-store! products)]
    (tik-in top "rollout" "proj" "--population" "products" "--period" "2026-W43")
    (spit (io/file top ".tik" "populations.edn")
          (pr-str (assoc-in products [:products :list] ["klimpi" "aro"])))
    (let [r (tik-in top "rollout" "proj" "--population" "products" "--period" "2026-W43")]
      (is (re-find #"1 ticket\(s\) whose subject left the population \(pass --retire to record it\): Sales training \(no longer in population products\)"
                   (:out r))))
    (let [r (tik-in top "rollout" "proj" "--population" "products" "--period" "2026-W43"
                    "--retire")]
      (is (zero? (:exit r)) (:err r))
      (is (re-find #"Sales training: no longer in population products — retired" (:out r))))))

(deftest a_population_rollout_is_byte_identical_on_independent_stores
  (let [[a b] (repeatedly 2 #(population-store! products))]
    (doseq [top [a b]]
      (tik-in top "rollout" "patch" "--period" "2026-W43" "--actor" "tik-backend")
      (tik-in top "rollout" "proj" "--population" "products" "--period" "2026-W43"
              "--actor" "tik-backend"))
    (is (= 7 (count (store-fingerprint a))) "two parents, two hosts, three projects")
    (is (= (store-fingerprint a) (store-fingerprint b)))))

(deftest a_probe_still_skips_a_ticket_with_neither_repository_nor_subject
  (let [top (population-store! products)]
    (tik-in top "new" "patch" "--title" "loose")
    (let [r (tik-in top "probe")]
      (is (zero? (:exit r)) (:err r))
      (is (re-find #"0 probe\(s\) ran, 1 ticket\(s\) had nothing to probe" (:out r))))))

(deftest a_git_walk_mints_the_ids_it_always_minted
  ;; the ids a scheduled git-walk rollout of `mig` mints for alpha, beta
  ;; and group/delta: a replica on an older tik must keep converging with
  ;; one that knows populations
  (let [top (rollout-store!)]
    (tik-in top "rollout" "mig" "--period" "2026-W43" "--actor" "tik-backend")
    (is (= ["5b07636d-f36b-3af4-b9db-93afc81da282" "865aa3b8-9870-3686-a074-6db6c1396226"
            "96418bca-bc0d-3db2-b9ee-85e8c4bba8c9" "f40a69ae-7bf3-393f-9cfa-e17b9d6c9165"]
           (vec (keys (store-fingerprint top)))))))

(deftest one_subject_under_two_subject_facts_is_two_tickets
  ;; proj declares no :subject, so the git walk files aro under [:repo]
  ;; and the population under [:project]: the same name about different
  ;; facts must never merge into one ticket
  (let [top (population-store! products)]
    (.mkdirs (io/file top "aro" ".git"))
    (tik-in top "rollout" "proj" "--period" "2026-W43" "--parent-title" "walk")
    (tik-in top "rollout" "proj" "--population" "products" "--period" "2026-W43"
            "--parent-title" "listed")
    (let [aros (filter #(re-find #"proj: aro" %)
                       (str/split-lines (:out (tik-in top "ls" "--all"))))]
      (is (= 2 (count aros))))))

(deftest a_member_whose_directory_vanished_is_unanswered_never_retired
  (let [top (population-store! {:x {:list ["ok" {:subject "d" :dir "aro"}]}})]
    (tik-in top "rollout" "proj" "--population" "x" "--period" "2026-W43")
    (.delete (io/file top "aro"))
    (let [before (store-fingerprint top)
          r (tik-in top "rollout" "proj" "--population" "x" "--period" "2026-W43"
                    "--retire")]
      (is (= 1 (:exit r)))
      (is (re-find #"d: no such directory" (:err r)))
      (is (not (re-find #"retired" (:out r))))
      (is (= before (store-fingerprint top))))))
