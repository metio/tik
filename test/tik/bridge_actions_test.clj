;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bridge-actions-test
  "The incremental :actions sweep of `bridge github`: what it asks GitHub
  with and without a cursor, what a 304, a rate limit, a corrupt cursor
  and a deleted repository leave behind, and, over a real store, that a
  run whose conclusion changes after a sweep saw it still reaches the
  ticket."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [tik.bridge-actions :as actions]
            [tik.bridge-cursor :as cursor]
            [tik.bridge-sync :as sync]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.github-actions :as ga]
            [tik.harness :as h]
            [tik.store.protocol :as store])
  (:import (java.time Instant)))

(def ^:private ^Instant t0 (Instant/parse "2026-12-01T22:00:00Z"))
(def ^:private fp "fp")
(def ^:private acfg (ga/config {}))

(defn- targets
  "Targets watching the main branch of each of `repos`."
  [& repos]
  (mapv (fn [r] {:repo r :branches ["main"]}) repos))

(defn- listing
  "A runs listing with one run of workflow 7, its ETag derived from `v`."
  [v]
  {:modified? true :etag (str "\"" v "\"") :rate {:remaining 4000}
   :body {:workflow_runs [{:id 1 :run_number 1 :workflow_id 7 :conclusion "success"
                           :created_at "2026-12-01T21:00:00Z"
                           :run_started_at "2026-12-01T21:00:00Z"}]}})

(defn- fake-env
  "A sweep env over fakes. `answer` maps (repo, etag) to a listing answer
  or throws; `rate` is the rate every owner reports. The atom :log
  records [:read repo etag] and [:sync repo wf]; :tally the outcomes."
  [cursor-file answer & {:keys [rate now] :or {rate {:remaining 4000} now t0}}]
  (let [log (atom [])
        tally (atom {})
        clock (atom now)]
    {:log log
     :tally tally
     :clock clock
     :env {:read! (fn [_owner path _q etag]
                    (let [repo (second (re-find #"^/repos/(.+)/actions/runs$" path))]
                      (swap! log conj [:read repo etag])
                      (answer repo etag)))
           :sync! (fn [repo _branch wf]
                    (swap! log conj [:sync repo wf])
                    [])
           :rate-of (fn [_] rate)
           :now #(deref clock)
           :since (Instant/parse "2026-11-17T22:00:00Z")
           :cursor-file cursor-file
           :fingerprint fp
           :bump #(swap! tally update % (fnil inc 0))
           :report (fn [_ _] (swap! tally update :error (fnil inc 0)))
           :print-outcome (fn [_])}}))

(defn- cursor-file
  "A cursor path in a fresh temp directory."
  []
  (io/file (h/temp-dir! "tik-actions-cursor") "actions.edn"))

(defn- cursor-of
  "The cursor kept in `f`, read back."
  [f]
  (ga/from-edn (cursor/read-cursor f "test") fp))

(defn- unchanged-or
  "An answer function: 304 to the ETag of version `v`, else the listing of `v`."
  [v]
  (fn [_repo etag]
    (if (= etag (str "\"" v "\""))
      {:modified? false :etag etag :rate {:remaining 4000}}
      (listing v))))

(deftest a_first_sweep_reads_everything_and_a_quiet_second_sweep_syncs_nothing
  (let [f (cursor-file)
        {:keys [log tally env clock]} (fake-env f (unchanged-or "v1"))]
    (actions/sweep! (targets "metio/a" "metio/b") env acfg)
    (is (= [[:read "metio/a" nil] [:sync "metio/a" 7] [:read "metio/b" nil] [:sync "metio/b" 7]] @log))
    (is (= #{"metio/a@main" "metio/b@main"} (set (keys (:repos (cursor-of f))))))
    (reset! log [])
    (reset! tally {})
    (swap! clock #(.plusSeconds ^Instant % 600))
    (actions/sweep! (targets "metio/a" "metio/b") env acfg)
    (is (= [[:read "metio/a" "\"v1\""] [:read "metio/b" "\"v1\""]] @log) "both answer 304: no workflow is read")
    (is (= {:unchanged 2} @tally))))

(deftest a_sweep_within_min_interval_reads_nothing
  (let [f (cursor-file)
        {:keys [log tally env clock]} (fake-env f (unchanged-or "v1"))]
    (actions/sweep! (targets "metio/a") env acfg)
    (reset! log [])
    (swap! clock #(.plusSeconds ^Instant % 30))
    (actions/sweep! (targets "metio/a") env acfg)
    (is (= [] @log))
    (is (= 1 (:rested @tally)))))

(deftest a_corrupt_cursor_falls_back_to_reading_every_repository_in_full
  (doseq [content ["{:tik/actions-cursor 1 :config \"fp\" :repos {\"metio/a@main\" {:etag"
                   "[1 2 3]"
                   "{:tik/actions-cursor 1 :config \"fp\" :repos {\"metio/a@main\" {:etag \"\\\"v1\\\"\" :verified-at \"garbage\"}}}"]]
    (let [f (cursor-file)
          {:keys [log tally env]} (fake-env f (unchanged-or "v1"))]
      (spit f content)
      (actions/sweep! (targets "metio/a") env acfg)
      (is (= [[:read "metio/a" nil] [:sync "metio/a" 7]] @log) content)
      (is (nil? (:error @tally)))
      (is (= "\"v1\"" (get-in (cursor-of f) [:repos "metio/a@main" :etag])) "the cursor is rebuilt"))))

(deftest a_rate_limit_stops_the_owner_and_defers_its_remaining_repositories
  (let [f (cursor-file)
        first-sweep (fake-env f (unchanged-or "v1"))]
    (actions/sweep! (targets "metio/a" "metio/b" "metio/c") (:env first-sweep) acfg)
    (let [{:keys [log tally clock] e :env}
          (fake-env f (fn [repo etag]
                        (if (= repo "metio/a")
                          (throw (ex-info "GitHub API 403 for /repos/metio/a/actions/runs"
                                          {:reason :forge/http :status 403 :rate-limited? true :wait-ms 3600000}))
                          ((unchanged-or "v2") repo etag)))
                    :now (.plusSeconds t0 600))]
      (actions/sweep! (targets "metio/a" "metio/b" "metio/c") e acfg)
      (is (= [[:read "metio/a" "\"v1\""]] @log) "nothing is asked after the refusal")
      (is (= {:error 2 :deferred 2} @tally) "the refusal and the shortfall are errors")
      (let [repos (:repos (cursor-of f))]
        (is (nil? (get repos "metio/a@main")) "the refused repository is read in full next time")
        (is (= "\"v1\"" (get-in repos ["metio/b@main" :etag])) "a deferred entry stays as it was")
        (is (= "\"v1\"" (get-in repos ["metio/c@main" :etag]))))
      (testing "the next sweep reads the refused and deferred repositories again"
        (let [{:keys [log] e :env} (fake-env f (unchanged-or "v2") :now (.plusSeconds ^Instant @clock 600))]
          (actions/sweep! (targets "metio/a" "metio/b" "metio/c") e acfg)
          (is (= [[:read "metio/a" nil] [:sync "metio/a" 7]
                  [:read "metio/b" "\"v1\""] [:sync "metio/b" 7]
                  [:read "metio/c" "\"v1\""] [:sync "metio/c" 7]]
                 @log)
              "the never-checked repository first, the deferred ones with their old ETags"))))))

(deftest a_token_below_the_reserve_defers_before_asking
  (let [f (cursor-file)
        {:keys [log tally env]} (fake-env f (unchanged-or "v1") :rate {:remaining 999})]
    (actions/sweep! (targets "metio/a" "metio/b") env acfg)
    (is (= [] @log))
    (is (= {:deferred 2 :error 1} @tally))
    (is (= {} (:repos (cursor-of f))))))

(deftest a_deleted_repository_fails_alone_and_leaves_the_cursor
  (let [f (cursor-file)
        first-sweep (fake-env f (unchanged-or "v1"))]
    (actions/sweep! (targets "metio/a" "metio/gone") (:env first-sweep) acfg)
    (let [{:keys [log tally env]}
          (fake-env f (fn [repo etag]
                        (if (= repo "metio/gone")
                          (throw (ex-info "GitHub API 404" {:reason :forge/http :status 404}))
                          ((unchanged-or "v1") repo etag)))
                    :now (.plusSeconds t0 600))]
      (actions/sweep! (targets "metio/a" "metio/gone") env acfg)
      (is (= {:unchanged 1 :error 1} @tally))
      (is (= #{"metio/a@main"} (set (keys (:repos (cursor-of f))))))
      (testing "once the listing drops it, its entry is pruned"
        (reset! log [])
        (actions/sweep! (targets "metio/a") (assoc env :now (constantly (.plusSeconds t0 1200))) acfg)
        (is (= [[:read "metio/a" "\"v1\""]] @log))))))

(deftest an_unknown_streak_start_keeps_the_repository_due
  (let [f (cursor-file)
        {:keys [log env]} (fake-env f (unchanged-or "v1"))
        env (assoc env :sync! (fn [repo _ wf]
                                (swap! log conj [:sync repo wf])
                                [{:outcome :unknown-start}]))]
    (actions/sweep! (targets "metio/a") env acfg)
    (is (= {} (:repos (cursor-of f))) "no ETag is kept for a history the sweep could not place")))

(deftest a_cursor_written_under_other_settings_is_not_trusted
  (let [f (cursor-file)
        {:keys [log env clock]} (fake-env f (unchanged-or "v1"))]
    (actions/sweep! (targets "metio/a") env acfg)
    (reset! log [])
    (swap! clock #(.plusSeconds ^Instant % 600))
    (actions/sweep! (targets "metio/a") (assoc env :fingerprint "other") acfg)
    (is (= [[:read "metio/a" nil] [:sync "metio/a" 7]] @log))))

;; ---------------------------------------------------------------- over a store

(defn- run
  "A completed run of workflow 7 on metio/tik main; `n` doubles as id and number."
  ([n conclusion] (run n conclusion 1))
  ([n conclusion attempt]
   {:id (+ 1000 n) :run_number n :run_attempt attempt :conclusion conclusion :workflow_id 7
    :name "verify" :event "push" :head_sha (format "%040d" n) :head_branch "main"
    :display_title (str "commit " n) :actor {:login "dev"}
    :repository {:id 42 :full_name "metio/tik"}
    :html_url (str "https://github.com/metio/tik/actions/runs/" (+ 1000 n))
    :created_at (str (.plusSeconds t0 (* n 60)))
    :run_started_at (str (.plusSeconds t0 (+ (* n 60) (* (dec attempt) 30))))}))

(defn- github
  "read! and get-json over the runs in the atom `runs`, newest first. The
  listing's ETag hashes its body, as GitHub's does, and a request naming
  it is answered 304."
  [runs]
  (let [body #(hash-map :workflow_runs (vec (sort-by :run_number > @runs)))
        tag #(str "\"" (canonical/sha256-hex (pr-str (body))) "\"")]
    {:read! (fn [_ _ _ etag]
              (if (= etag (tag))
                {:modified? false :etag etag :rate {}}
                {:modified? true :etag (tag) :body (body) :rate {}}))
     :get-json (fn [path {:keys [page] :or {page 1}}]
                 (assert (= path "/repos/metio/tik/actions/workflows/7/runs") path)
                 (if (= 1 page) (body) {:workflow_runs []}))}))

(deftest a_run_whose_conclusion_changes_after_a_sweep_saw_it_reaches_the_ticket
  (let [{:keys [root] s :store} (h/temp-store!)
        dest (io/file root "processes" "ci-failure.edn")
        _ (io/make-parents dest)
        _ (io/copy (io/file "processes/ci-failure.edn") dest)
        runs (atom [(run 1 "success") (run 2 "failure")])
        {:keys [read! get-json]} (github runs)
        f (cursor-file)
        outcomes (atom [])
        clock (atom (.plusSeconds t0 3600))
        sweep! (fn []
                 (h/with-cli-root root
                   (fn []
                     (with-redefs [core/now (fn [] @clock)]
                       (let [ctx (sync/github-ctx {} {} {})]
                         (actions/sweep! [{:repo "metio/tik" :branches ["main"]}]
                                         {:read! read!
                                          :sync! (fn [repo branch wf]
                                                   (sync/sync-github-workflow!
                                                    s get-json {} ctx
                                                    {:repo repo :branch branch :workflow-id wf
                                                     :since t0}
                                                    {}))
                                          :rate-of (constantly {})
                                          :now #(deref clock)
                                          :since t0
                                          :cursor-file f
                                          :fingerprint fp
                                          :bump (fn [_])
                                          :report (fn [w e] (throw (ex-info (str w) {} e)))
                                          :print-outcome #(swap! outcomes conj (:outcome %))}
                                         acfg))))))]
    (sweep!)
    (is (= [:ticket] @outcomes))
    (let [events (count (mapcat #(store/events s %) (store/ticket-ids s)))]
      (reset! outcomes [])
      (swap! clock #(.plusSeconds ^Instant % 600))
      (sweep!)
      (is (= [] @outcomes) "the listing answers 304")
      (is (= events (count (mapcat #(store/events s %) (store/ticket-ids s))))))
    (testing "a re-run turns the failed run green: the listing's ETag moves"
      (swap! runs (fn [rs] (mapv #(if (= 2 (:run_number %)) (run 2 "success" 2) %) rs)))
      (swap! clock #(.plusSeconds ^Instant % 600))
      (sweep!)
      (is (= [:recovered] @outcomes)))))
