;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.probe-test
  "`tik probe` is the one verb that derives facts from OUTSIDE the log,
  so its failure modes matter more than most: a probe that could not run
  must never render as a probe that found nothing changed. Both are zero
  facts; only one of them measured the world."
  (:require [briko.exit :as exit]
            [briko.fs :as bfs]
            [briko.paths :as paths]
            [briko.process.fake :as fake]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.context :as context]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.reduce :as red]
            [tik.store.protocol :as store]
            [tik.store-registry :as registry]
            [tik.storeops :as storeops])
  (:import (java.io File)
           (java.nio.file Files LinkOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.time Instant)))

(defn- in
  [root & argv]
  (with-redefs-fn {#'tik.cli-core/root (constantly (str root))}
    (fn [] (cli/run-argv (mapv str argv)))))

(defn- sole-id
  "The one ticket's id, read back through the CLI's own listing."
  [root]
  (->> (str/split (:out (in root "ls" "--edn")) #"[^0-9a-f-]")
       (filter #(= 36 (count %)))
       first))

(defn- store-with-ticket!
  "A store holding one `track` ticket, plus the facts in `kvs`."
  [prefix & kvs]
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! prefix)]
    (in root "new" "track" "--title" "probe subject")
    (let [id (sole-id root)]
      (doseq [kv kvs] (in root "set" id kv))
      {:root root :id id})))

(deftest named_ticket_without_a_repo_fact_says_so_instead_of_reporting_zero
  ;; The reported failure: a ticket whose subject is a fact rather than a
  ;; repository fell through the [:repo] filter and left only the summary
  ;; line, which counts derived facts and so reads as a clean run.
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-norepo" "workload=opengist")
        r (in root "probe" id "--command" "echo gate=green")]
    (is (= 1 (:exit r))
        "an id that cannot be probed is an error, not a quiet zero")
    (is (re-find #"cannot probe" (str (:out r) (:err r))))
    (is (re-find #"no \[:repo\] fact" (str (:out r) (:err r)))
        "the message names the missing fact, not just the refusal")
    (is (not (re-find #"0 fact\(s\) derived" (:out r)))
        "no success-shaped summary for a probe that never ran")))

(deftest named_ticket_whose_process_declares_no_probe_says_so
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-noprobe" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        r (in root "probe" id)]
    (is (= 1 (:exit r)))
    (is (re-find #"declares no :probe" (str (:out r) (:err r))))))

(deftest named_ticket_with_a_missing_repository_directory_says_so
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-nodir" "repo=absent")
        r (in root "probe" id "--command" "echo gate=green")]
    (is (= 1 (:exit r)))
    (is (re-find #"no such directory" (str (:out r) (:err r))))))

(deftest a_named_probe_that_exits_nonzero_fails_the_command
  ;; A probe that crashed measured nothing; the sweep tolerates one bad
  ;; repo, but an explicit request must not exit 0 on it.
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-fail" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        r (in root "probe" id "--command" "echo boom >&2; exit 7")]
    (is (= 1 (:exit r)))
    (is (re-find #"probe failed" (str (:out r) (:err r))))))

(deftest stderr_cause_keeps_the_lines_that_name_the_cause
  (let [cause tik.storeops/stderr-cause
        noise (str "SLF4J(W): No SLF4J providers were found.\n"
                   "SLF4J(W): Defaulting to no-operation (NOP) logger implementation\n"
                   "SLF4J(W): See https://www.slf4j.org/codes.html#noProviders for further details.\n")
        no-token "feature.sh: no token for the metio notebook in pasejo"]
    (doseq [[why err expected]
            [["no stderr" nil nil]
             ["blank stderr" " \n\n" nil]
             ["one line" "gh: HTTP 502" "gh: HTTP 502"]
             ["SLF4J 2.x before the cause" (str noise no-token "\n") no-token]
             ["SLF4J 1.x before the cause" (str "SLF4J: Failed to load class\n" no-token) no-token]
             ["nothing but SLF4J" noise nil]
             ["a cause that mentions SLF4J" "no SLF4J: here" "no SLF4J: here"]
             ["more lines than are kept" "a\nb\n\nc\nd\ne\n" "c | d | e"]
             ["CRLF, a lone CR and a tab" "a\r\nb\rc\td\r\n" "a | b | c d"]]]
      (is (= expected (cause err)) why))
    (testing "a long line keeps its end"
      (let [c (cause (str (str/join (repeat 2000 "x")) " the end"))]
        (is (= 400 (count c)))
        (is (str/starts-with? c "…x"))
        (is (str/ends-with? c "x the end"))))
    (is (= 400 (count (cause (str/join (repeat 400 "x"))))) "the limit itself is not cut")
    (is (str/starts-with? (cause (str/join (repeat 400 "x"))) "x"))))

(deftest a_failed_probe_is_reported_on_one_line_without_slf4j_noise
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-noise" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        r (in root "probe" id "--command"
              "echo 'SLF4J(W): No SLF4J providers were found.' >&2; echo no token >&2; exit 1")
        out (str (:out r) (:err r))]
    (is (= 1 (:exit r)))
    (is (re-find #"(?m)probe failed — exited 1 — no token$" out) out)
    (is (not (str/includes? out "SLF4J")) out)))

(deftest a_failed_probe_names_the_cause_after_more_stderr_than_is_captured
  ;; 2000 lines of 60 characters are about 120 KiB, past the 64 KiB of
  ;; stderr a run captures; the cause is the last line the script writes.
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-long-stderr" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        filler (str/join (repeat 40 "x"))
        r (in root "probe" id "--command"
              (str "i=0; while [ $i -lt 2000 ]; do echo \"+ trace line $i " filler "\" >&2; i=$((i+1)); done; "
                   "echo 'feature.sh: no token' >&2; exit 1"))
        out (str (:out r) (:err r))]
    (is (= 1 (:exit r)))
    (is (re-find #"(?m)probe failed — exited 1 — .*\+ trace line 1999 x+ \| feature\.sh: no token$" out)
        (subs out (max 0 (- (count out) 600))))))

(deftest the_sweep_counts_what_it_could_not_probe_rather_than_hiding_it
  ;; Skipping quietly is right for a whole-store sweep — but the summary
  ;; must still distinguish "nothing moved" from "nothing ran".
  (let [{:keys [root]} (store-with-ticket! "tik-probe-sweep" "workload=opengist")
        r (in root "probe" "--command" "echo gate=green")]
    (is (zero? (:exit r)) "one unprobeable ticket never aborts the sweep")
    (is (re-find #"0 probe\(s\) ran" (:out r)))
    (is (re-find #"1 ticket\(s\) had nothing to probe" (:out r)))))

(deftest facts_reach_the_probe_as_environment_variables
  ;; One repository, many subjects (a package, a tenant, a workload per
  ;; ticket) is unprobeable when cwd and TIK_REPO are the whole
  ;; discriminator — every such ticket looks identical to the probe.
  (let [fact-env #'tik.storeops/fact-env
        ;; resolves through the redirected root each caller installs
        state (fn [id] (:state (tik.cli-core/load-ticket
                                (tik.cli-core/the-store) id)))]
    (testing "path shape: segments join with __, the prefix is TIK_FACT_"
      (let [{:keys [root id]} (store-with-ticket!
                               "tik-probe-env" "workload=opengist"
                               "candidate.repo=https://example.test/o/g"
                               "decision=carry")]
        (with-redefs-fn {#'tik.cli-core/root (constantly (str root))}
          (fn []
            (let [{:keys [env collisions]} (fact-env (state id))]
              (is (= "opengist" (get env "TIK_FACT_WORKLOAD")))
              (is (= "carry" (get env "TIK_FACT_DECISION"))
                  "a keyword value loses its colon — shells want the word")
              (is (= "https://example.test/o/g"
                     (get env "TIK_FACT_CANDIDATE__REPO"))
                  "[:candidate :repo] joins with __, not _")
              (is (empty? collisions)))))))
    (testing "a retracted fact leaves the environment with it"
      (let [{:keys [root id]} (store-with-ticket!
                               "tik-probe-envretract" "workload=opengist")]
        (in root "retract" id "workload")
        (with-redefs-fn {#'tik.cli-core/root (constantly (str root))}
          (fn []
            (is (nil? (get (:env (fact-env (state id))) "TIK_FACT_WORKLOAD"))
                "the environment must not answer what the log stopped answering")))))
    (testing "ambiguous names are dropped for BOTH paths, and named"
      (let [{:keys [root id]} (store-with-ticket!
                               "tik-probe-envclash" "a-b=one" "a_b=two")]
        (with-redefs-fn {#'tik.cli-core/root (constantly (str root))}
          (fn []
            (let [{:keys [env collisions]} (fact-env (state id))]
              (is (nil? (get env "TIK_FACT_A_B"))
                  "an arbitrary winner would be read as authoritative")
              (is (= 1 (count collisions)))
              (is (= "TIK_FACT_A_B" (ffirst collisions))))))))))

(deftest the_probe_sees_its_subject_end_to_end
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-e2e"
                                              "repo=widget" "workload=opengist")
        _ (.mkdirs (io/file root "widget"))
        r (in root "probe" id "--command" "echo subject=$TIK_FACT_WORKLOAD")]
    (is (zero? (:exit r)))
    (is (re-find #"subject = :opengist" (:out r))
        "the probe derived a fact it could only have learned from the environment")))

(deftest reserved_names_cannot_be_shadowed_by_a_fact
  ;; A fact named `ticket` exports as TIK_FACT_TICKET — a different name
  ;; by construction — so no fact can rewrite which ticket a probe is for.
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-reserved"
                                              "repo=widget" "ticket=impostor")
        _ (.mkdirs (io/file root "widget"))
        r (in root "probe" id "--command" "echo seen=$TIK_TICKET")]
    (is (zero? (:exit r)))
    ;; The rendered value may be a keyword or a string: a bare word parses as
    ;; a keyword, and whether a uuid reads as one depends on its first
    ;; character (a-f gives a symbol, 0-9 does not). What this case is about
    ;; is WHICH ticket the probe saw, so match the id in either form.
    (is (re-find (re-pattern (str "seen = :?\"?" id)) (:out r)))
    (is (not (re-find #"seen = :?\"?impostor" (:out r)))
        "a fact named `ticket` must not rewrite which ticket the probe is for")))

(deftest a_probe_that_runs_derives_facts_and_reports_that_it_ran
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-happy" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        r (in root "probe" id "--command" "echo gate=green")]
    (is (zero? (:exit r)))
    (is (re-find #"gate = :green" (:out r)))
    (is (re-find #"1 fact\(s\) derived" (:out r)))
    (is (re-find #"1 probe\(s\) ran" (:out r)))
    (testing "idempotent: the unchanged value asserts nothing the second time"
      (let [again (in root "probe" id "--command" "echo gate=green")]
        (is (re-find #"0 fact\(s\) derived" (:out again)))
        (is (re-find #"1 probe\(s\) ran" (:out again))
            "the probe ran — which is what separates this from the skip case")))))

(defn- probed-copy!
  "Probe the one ticket `id` in a copy of the store at `root`, with the
  wall clock set to `clock` and the probe printing `lines`; `more` are
  further arguments. The copy's root."
  [root id clock lines & more]
  (let [copy (h/temp-dir! "tik-probe-replica")]
    (h/copy-tree! root copy)
    (with-redefs [core/now (constantly (Instant/parse clock))]
      (let [r (apply in copy "probe" id "--actor" "tik-backend"
                     "--command" (str "printf '" (str/join "\\n" lines) "\\n'") more)]
        (is (zero? (:exit r)) (str (:out r) (:err r)))))
    copy))

(defn- log-in
  "The events of ticket `id` in the store at `root`, in reduction order."
  [root id]
  (h/with-cli-root root
    #(sort-by (juxt :event/at (comp str :event/id))
              (store/events (core/the-store) (parse-uuid id)))))

(defn- probed-events
  "The events the probe actor of `probed-copy!` wrote."
  [root id]
  (filter #(= "tik-backend" (:event/actor %)) (log-in root id)))

(deftest probe_mints_byte_identical_events_on_independent_stores
  ;; Two replicas that hold the same log and cannot see each other probe it
  ;; on clocks a minute apart. The shared --at, not either clock, decides
  ;; the instants, so the union of both logs holds each fact once (ADR 0021).
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-shared" "repo=widget")
        _ (.mkdirs (io/file root "widget"))]
    (doseq [at ["2026-07-14T10:00:00Z" "2099-07-14T10:00:00Z"]]
      (let [a (probed-copy! root id "2099-07-14T10:20:00Z" ["b=2" "a=1"] "--at" at)
            b (probed-copy! root id "2099-07-14T10:21:00Z" ["b=2" "a=1"] "--at" at)
            c (probed-copy! root id "2099-07-14T10:22:00Z" ["a=1" "b=2"] "--at" at)]
        (is (= 2 (count (probed-events a id))))
        (is (= (h/sole-ticket-fingerprint a) (h/sole-ticket-fingerprint b)) at)
        (is (= (h/sole-ticket-fingerprint a) (h/sole-ticket-fingerprint c))
            "the order a probe prints its keys in reaches no event")))))

(deftest a_probe_fact_claims_the_base_or_the_instant_after_the_log
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-base" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        latest ^Instant (:event/at (last (log-in root id)))
        ats (fn [& more]
              (mapv :event/at
                    (probed-events (apply probed-copy! root id "2099-07-14T10:20:00Z" ["a=1" "b=2"] more)
                                   id)))]
    (testing "a base before the latest event gives way to the log"
      (is (= [(.plusMillis latest 1) (.plusMillis latest 2)] (ats "--at" "2026-07-14T10:00:00Z"))))
    (testing "a base after it is claimed as it is"
      (is (= [(Instant/parse "2099-07-14T10:00:00Z") (Instant/parse "2099-07-14T10:00:00.001Z")]
             (ats "--at" "2099-07-14T10:00:00Z"))))
    (testing "a period is its first instant"
      (is (= (Instant/parse "2099-07-14T00:00:00Z") (first (ats "--period" "2099-07-14")))))
    (testing "without either the base is the clock of the run"
      (is (= (Instant/parse "2099-07-14T10:20:00Z") (first (ats)))))
    (testing "each fact follows the one before it"
      (let [log (log-in (probed-copy! root id "2099-07-14T10:20:00Z" ["b=2" "a=1"]
                                      "--at" "2026-07-14T10:00:00Z")
                        id)
            [e1 e2] (take-last 2 log)]
        (is (= [[:a] [:b]] (map #(get-in % [:event/body :fact/path]) [e1 e2])))
        (is (= #{(:event/id e1)} (set (:event/parents e2))))))))

(deftest a_base_finer_than_a_millisecond_never_ties_with_a_stored_fact
  ;; An event stores milliseconds. Equal instants fold by event id, which is
  ;; as good as random, so several values make a lost one all but certain.
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-submilli" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        held #(red/fact-value (red/ticket-state (log-in root id)) [:a])]
    (doseq [n (range 6)]
      (is (zero? (:exit (in root "probe" id "--actor" "tik-backend" "--command" (str "echo a=v" n)
                            "--at" "2099-07-14T10:00:00.000500Z"))))
      (is (= (keyword (str "v" n)) (held))))
    (is (= (map #(.plusMillis (Instant/parse "2099-07-14T10:00:00Z") %) (range 6))
           (map :event/at (probed-events root id))))))

(deftest a_base_that_is_no_instant_is_refused_before_any_probe_runs
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-nobase" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        before (h/sole-ticket-fingerprint root)]
    (doseq [[args message] [[["--at"] #"--at"]
                            [["--period"] #"--period"]
                            [["--at" "yesterday"] #"yesterday"]
                            [["--period" "someday"] #"someday"]]]
      (let [r (apply in root "probe" id "--command" "touch ran; echo a=1" args)]
        (is (= 1 (:exit r)) (pr-str args))
        (is (re-find message (str (:out r) (:err r))) (pr-str args))))
    (is (= before (h/sole-ticket-fingerprint root)))
    (is (not (.exists (io/file root "widget" "ran"))))))

(deftest a_probe_file_relative_to_the_working_directory_runs_from_the_repository
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-relative" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        dir (io/file "target" (str "probe-relative-" (System/nanoTime)))
        script (io/file dir "probe.sh")]
    (.mkdirs dir)
    (spit script "echo gate=green\n")
    (try
      (let [r (in root "probe" id "--command" (.getPath script))]
        (is (zero? (:exit r)) (:err r))
        (is (re-find #"gate = :green" (:out r))))
      (finally
        (io/delete-file script true)
        (io/delete-file dir true)))))

(deftest a-repo-fact-that-leaves-the-holder-is-not-probed
  (doseq [repo ["../outside" "a/../../outside" "/etc" "."]]
    (let [{:keys [root id]} (store-with-ticket! "tik-probe-escape" (str "repo=\"" repo "\""))
          holder (.getParentFile (io/file (str root)))
          _ (.mkdirs (io/file holder "outside"))
          r (in root "probe" id "--command" "echo cwd=$(pwd)")]
      (is (= 1 (:exit r)) repo)
      (is (re-find #"cannot probe" (str (:out r) (:err r))) repo)
      (is (not (re-find #"cwd" (:out r))) (str repo " ran the probe")))))

(deftest a-sweep-skips-an-escaping-repo-and-probes-the-rest
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-sweep" "repo=\"/etc\"")
        _ (in root "new" "track" "--title" "good")
        good (->> (str/split (:out (in root "ls" "--edn")) #"[^0-9a-f-]")
                  (filter #(= 36 (count %))) (remove #{id}) first)
        _ (.mkdirs (io/file (str root) "good"))
        _ (in root "set" good "repo=good")
        r (in root "probe" "--command" "echo seen=yes")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (re-find #"seen" (:out r)) "the healthy ticket was probed")))

(deftest where-selection-keeps-matching-tickets-and-names-the-ones-it-cannot-read
  (let [select #'tik.storeops/where-selection
        pred #(= :keep (:mark %))
        rows {"a" {:mark :keep} "b" {:mark :drop} "c" {:mark :keep}}
        row-of (fn [{:keys [id]}]
                 (if (= "poison" id)
                   (throw (ex-info "cannot derive" {}))
                   (rows id)))
        ctxs (for [id ["a" "b" "poison" "c"]] {:id id})
        {:keys [matched unreadable]} (select pred row-of ctxs)]
    (is (= ["a" "c"] (mapv :id matched))
        "only the tickets the selector picks are probed, in store order")
    (is (= [["poison" "cannot derive"]] unreadable)
        "a ticket whose row cannot be built is named, never silently dropped")
    (is (= {:matched [] :unreadable []}
           (select (constantly false) row-of (for [id ["a" "b"]] {:id id})))
        "an empty match is an empty result, not an error")))

(defn- two-repo-tickets!
  "A store holding two `track` tickets in the repositories `left` and
  `right`, the left one carrying the fact lane=tls."
  [prefix]
  (let [{:keys [root id]} (store-with-ticket! prefix "repo=left" "lane=tls")
        _ (in root "new" "track" "--title" "other subject")
        other (->> (str/split (:out (in root "ls" "--edn")) #"[^0-9a-f-]")
                   (filter #(= 36 (count %))) (remove #{id}) first)]
    (in root "set" other "repo=right")
    (.mkdirs (io/file (str root) "left"))
    (.mkdirs (io/file (str root) "right"))
    {:root root :left id :right other}))

(deftest probe-where-runs-only-the-probes-of-matching-tickets
  (let [{:keys [root left right]} (two-repo-tickets! "tik-probe-where")
        marker (io/file (str root) "right" "probed")
        ;; the probe leaves a file in its working directory, so a probe
        ;; that ran for the non-matching ticket shows up even if it
        ;; asserted nothing
        r (in root "probe" "--where" "fact:lane=tls"
              "--command" "touch probed; echo seen=$TIK_REPO")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (re-find (re-pattern (str (subs left 0 8) " left: seen = :left")) (:out r)))
    (is (not (re-find #"right" (:out r))) "the non-matching ticket is not reported")
    (is (.exists (io/file (str root) "left" "probed")))
    (is (not (.exists marker)) "the non-matching ticket's probe never ran")
    (is (re-find #"1 probe\(s\) ran" (:out r)))
    (is (re-find #"1 ticket\(s\) matched --where" (:out r)))
    (testing "the non-matching ticket gained no fact"
      (is (not (re-find #"seen" (:out (in root "status" right))))))))

(deftest probe-where-selects-by-process
  (let [{:keys [root]} (two-repo-tickets! "tik-probe-where-process")
        r (in root "probe" "--where" "process=track" "--command" "echo seen=yes")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (re-find #"2 probe\(s\) ran" (:out r)))))

(deftest probe-where-with-no-match-says-so-and-succeeds
  (let [{:keys [root]} (two-repo-tickets! "tik-probe-where-none")
        r (in root "probe" "--where" "process=tls-chain" "--command" "touch probed")]
    (is (zero? (:exit r)) "an empty match is not an error")
    (is (re-find #"no ticket matches --where process=tls-chain" (:out r)))
    (is (not (.exists (io/file (str root) "left" "probed"))))
    (is (not (.exists (io/file (str root) "right" "probed"))))))

(deftest probe-where-refuses-a-malformed-selector-before-probing
  (let [{:keys [root]} (two-repo-tickets! "tik-probe-where-bad")
        r (in root "probe" "--where" "bogus=1" "--command" "touch probed")]
    (is (= 1 (:exit r)))
    (is (re-find #"unknown selector term: bogus=1" (str (:out r) (:err r))))
    (is (not (.exists (io/file (str root) "left" "probed"))))
    (is (not (.exists (io/file (str root) "right" "probed"))))))

(deftest probe-where-without-a-value-is-refused
  (let [{:keys [root]} (two-repo-tickets! "tik-probe-where-bare")
        r (in root "probe" "--where")]
    (is (= 1 (:exit r)))
    (is (re-find #"--where needs a value" (str (:out r) (:err r))))))

(deftest probe-where-refuses-a-blank-selector-instead-of-sweeping-everything
  (let [{:keys [root]} (two-repo-tickets! "tik-probe-where-blank")
        r (in root "probe" "--where=" "--command" "touch probed")]
    (is (= 1 (:exit r)))
    (is (re-find #"needs a selector" (str (:out r) (:err r))))
    (is (not (.exists (io/file (str root) "left" "probed"))))))

(deftest probe-refuses-an-id-together-with-where
  (let [{:keys [root left]} (two-repo-tickets! "tik-probe-where-id")
        r (in root "probe" left "--where" "fact:lane=tls" "--command" "touch probed")]
    (is (= 1 (:exit r)))
    (is (re-find #"either a ticket id or --where" (str (:out r) (:err r))))
    (is (not (.exists (io/file (str root) "left" "probed"))))))

(def ^:private reviewed-process
  {:process/id :reviewed :process/version 1 :process/guard-vocab 2
   :lint {:runbooks :off}
   :process/roles {:bridge {:members ["github" "mini"]}
                   :resolver {:members ["mini"]}
                   :maintainer {:members ["seb"]}}
   :process/facts {[:standing] [:enum :current :detached]
                   [:head] [:string {:min 3}]
                   [:handback] [:enum :due :done]
                   [:actors] [:enum :ready :missing]
                   [:verdict] [:enum :ok :bad]}
   :process/stages [{:stage/id :opened :guards []}
                    {:stage/id :reviewed :after [:opened] :guards [[:signed-by :bridge [:standing]]]}
                    {:stage/id :headed :after [:opened]
                     :guards [[:or [:signed-by :maintainer [:head]] [:signed-by :bridge [:head]]]]}
                    {:stage/id :handed :after [:opened] :guards [[:signed-by :resolver [:handback]]]}
                    {:stage/id :published :after [:opened]
                     :guards [[:signed-by :bridge [:actors]]
                              [:different-person [:actors] [:verdict]]]}]})

(defn- reviewed-ticket!
  "A store with one ticket of `reviewed-process` in the repository `app`,
  holding each [actor fact] of `facts`: {:root :id}."
  [& facts]
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! "tik-probe-reclaim")]
    (.mkdirs (io/file root "app"))
    (.mkdirs (io/file root "processes"))
    (spit (io/file root "processes" "reviewed.edn") (pr-str reviewed-process))
    (in root "new" "reviewed" "--title" "a change")
    (let [id (sole-id root)]
      (in root "set" id "repo=app")
      (doseq [[actor kv] facts] (in root "set" id kv "--actor" actor))
      {:root root :id id})))

(defn- probe-as
  "Probe ticket `id` as `actor` with the shell command `command`; `more`
  are further arguments."
  [{:keys [root id]} actor command & more]
  (apply in root "probe" id "--actor" actor "--command" command more))

(defn- log-of
  "The events of ticket `id`."
  [{:keys [root id]}]
  (h/with-cli-root root #(store/events (core/the-store) (parse-uuid id))))

(defn- signer
  "Who signed the current value of `path`."
  [ticket path]
  (:by (red/fact-status (red/ticket-state (log-of ticket)) path)))

(deftest an-equal-value-asserts-nothing-without-reclaim
  (let [t (reviewed-ticket! ["sup" "standing=current"])
        before (count (log-of t))
        r (probe-as t "github" "echo standing=current")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (re-find #"0 fact\(s\) derived" (:out r)))
    (is (= before (count (log-of t))))
    (is (= "sup" (signer t [:standing])))))

(deftest reclaim-takes-an-outsiders-equal-value-back-once
  (let [t (reviewed-ticket! ["sup" "standing=current"])
        before (count (log-of t))
        r (probe-as t "github" "echo standing=current" "--reclaim" "bridge")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (re-find #"app: standing = :current \(reclaimed for :bridge\)" (:out r)) (:out r))
    (is (re-find #"app -> .*reviewed" (:out r)) "the stage that waited for the role is reached")
    (is (re-find #"1 fact\(s\) derived" (:out r)))
    (is (= "github" (signer t [:standing])))
    (is (= (inc before) (count (log-of t))))
    (testing "neither the next run nor another member of the role writes it again"
      (doseq [actor ["github" "mini"]]
        (is (re-find #"0 fact\(s\) derived"
                     (:out (probe-as t actor "echo standing=current" "--reclaim" ":bridge")))))
      (is (= (inc before) (count (log-of t)))))))

(deftest reclaim-leaves-the-maintainers-signature
  (let [t (reviewed-ticket! ["seb" "head=\"abcdef1\""])]
    (is (re-find #"0 fact\(s\) derived"
                 (:out (probe-as t "github" "echo head=abcdef1" "--reclaim" "bridge"))))
    (is (= "seb" (signer t [:head])))))

(deftest an-actor-of-several-roles-reclaims-for-the-one-named
  (let [t (reviewed-ticket! ["sup" "standing=current"] ["sup" "handback=due"])
        command "echo standing=current; echo handback=due"]
    (probe-as t "mini" command "--reclaim" "bridge")
    (is (= ["mini" "sup"] (map #(signer t %) [[:standing] [:handback]])))
    (probe-as t "mini" command "--reclaim" "resolver")
    (is (= ["mini" "mini"] (map #(signer t %) [[:standing] [:handback]])))))

(deftest the-role-register-decides-who-reclaims-and-whom-from
  (let [t (reviewed-ticket! ["mini" "standing=current"])]
    (spit (io/file (:root t) "roles.edn") (pr-str {:bridge {:members ["newcomer"]}}))
    (testing "a member of the definition alone is refused"
      (let [r (probe-as t "github" "echo standing=current" "--reclaim" "bridge")]
        (is (= 1 (:exit r)))
        (is (re-find #"github is no member of the role :bridge" (str (:out r) (:err r))))))
    (testing "a member of the register alone takes back what a departed one signed"
      (is (re-find #"reclaimed for :bridge"
                   (:out (probe-as t "newcomer" "echo standing=current" "--reclaim" "bridge"))))
      (is (= "newcomer" (signer t [:standing]))))))

(defn- append-ahead!
  "Store `path` = `value` signed by an outsider, dated five hours ahead of
  this host's clock."
  [{:keys [root id] :as t} path value]
  (let [log (log-of t)]
    (h/with-cli-root root
      #(core/append!* (core/the-store)
                      (event/assert-fact {:ticket (parse-uuid id) :actor "sup"
                                          :at (.plusSeconds (Instant/now) 18000)
                                          :parents (dag/heads log) :path path :value value})
                      {:actor "sup"}))))

(deftest a-value-dated-ahead-is-replaced-once-and-not-on-every-run
  (testing "an equal value is reclaimed"
    (let [t (reviewed-ticket!)]
      (append-ahead! t [:standing] :current)
      (is (re-find #"1 fact\(s\)" (:out (probe-as t "github" "echo standing=current" "--reclaim" "bridge"))))
      (is (= "github" (signer t [:standing])))
      (is (re-find #"0 fact\(s\)" (:out (probe-as t "github" "echo standing=current" "--reclaim" "bridge"))))))
  (testing "a changed value lands without the option"
    (let [t (reviewed-ticket!)]
      (append-ahead! t [:standing] :detached)
      (is (re-find #"1 fact\(s\)" (:out (probe-as t "github" "echo standing=current"))))
      (is (= "github" (signer t [:standing])))
      (is (re-find #"0 fact\(s\)" (:out (probe-as t "github" "echo standing=current")))))))

(deftest reclaim-never-gives-both-sides-of-a-different-person-pair-to-one-actor
  (let [t (reviewed-ticket! ["sup" "actors=ready"] ["sup" "verdict=bad"])
        ;; the unchanged side is printed first
        r (probe-as t "github" "echo actors=ready; echo verdict=ok" "--reclaim" "bridge")]
    (is (re-find #"verdict = :ok" (:out r)) (:out r))
    (is (not (re-find #"reclaimed" (:out r))))
    (is (= ["sup" "github"] (map #(signer t %) [[:actors] [:verdict]])))
    (testing "another member of the role takes the unchanged side back"
      (is (re-find #"reclaimed" (:out (probe-as t "mini" "echo actors=ready" "--reclaim" "bridge"))))
      (is (= "mini" (signer t [:actors]))))))

(deftest a-refused-reclaim-probes-nothing
  (let [t (reviewed-ticket! ["sup" "standing=current"])
        marker (io/file (str (:root t)) "app" "probed")
        before (count (log-of t))
        refused (fn [pattern argv]
                  (let [r (apply in (:root t) "probe" argv)
                        text (str (:out r) (:err r))]
                    (is (= 1 (:exit r)) text)
                    (is (re-find pattern text) (pr-str argv))
                    (is (not (.exists marker)) (pr-str argv))
                    (is (= before (count (log-of t))) (pr-str argv))))
        command ["--command" "touch probed; echo standing=current"]]
    (testing "for an actor outside the role, by id and in a sweep"
      (doseq [where [[(:id t)] [] ["--where" "process=reviewed"]]]
        (refused #"probe --reclaim refused, nothing probed: sup is no member of the role :bridge"
                 (concat where ["--reclaim" "bridge" "--actor" "sup"] command))))
    (testing "for a role nothing names"
      (refused #"neither the store's role source nor the definition of a selected ticket names the role :gateway"
               (into [(:id t) "--reclaim" "gateway" "--actor" "github"] command)))
    (testing "for a missing, blank or malformed name"
      (refused #"--reclaim needs a value" (concat [(:id t)] command ["--reclaim"]))
      (refused #"--reclaim needs a role name" (into [(:id t) "--reclaim="] command))
      (refused #"--reclaim needs a role name" (into [(:id t) "--reclaim" "the bridge"] command)))))

(deftest a-selector-that-matches-nothing-succeeds-for-a-member
  (let [{:keys [root]} (reviewed-ticket!)
        sweep #(in root "probe" "--where" "process=tls-chain" "--reclaim" "bridge" "--actor" %)]
    (testing "without a register nothing can be said about the role"
      (is (zero? (:exit (sweep "sup")))))
    (spit (io/file root "roles.edn") (pr-str {:bridge {:members ["github"]}}))
    (is (zero? (:exit (sweep "github"))))
    (is (= 1 (:exit (sweep "sup"))))))

;; ------------------------------------------------- the probe's environment

(defn- environment-of
  "The environment the one program of `runner` was given by a process
  whose own is `env`."
  [env runner]
  (let [calls (fake/calls runner)
        {:keys [extra-env unset-env]} (:opts (first calls))]
    (is (= 1 (count calls)) "one probe ran")
    (merge (apply dissoc env unset-env) extra-env)))

(defn- probed-in
  "Run `tik <argv>` in a process environment `env`, on a host whose
  registry is `stores` and whose working directory lies in the store
  `here`: {:exit :out :err :env :argv}, :env and :argv being what the
  probe was given."
  [{:keys [env stores here]} & argv]
  (let [env (merge {"PATH" "/usr/bin:/bin"} env)
        file (io/file (h/temp-dir! "tik-probe-registry") "stores.edn")
        runner (fake/runner [[#(= "sh" (first %)) {}]])]
    (spit file (pr-str {:stores (or stores {})}))
    (let [r (with-redefs-fn {#'context/env #(get env %)
                             #'context/process-env (constantly env)
                             #'registry/path (constantly (str file))
                             #'core/discovered-root (delay (some-> here str))}
              #(cli/run-argv (mapv str argv) {:runner runner}))]
      (cond-> r
        (seq (fake/calls runner)) (assoc :env (environment-of env runner)
                                         :argv (:argv (first (fake/calls runner))))))))

(defn- widget-store!
  "A store with one ticket in the repository `widget`: {:root :id}, :root
  canonical."
  [prefix]
  (let [{:keys [root id]} (store-with-ticket! prefix "repo=widget")]
    (.mkdirs (io/file root "widget"))
    {:root (.getCanonicalPath (io/file root)) :id id}))

(deftest a_probe_is_told_the_store_that_was_resolved
  (let [{:keys [root id]} (widget-store! "tik-probe-store")
        {other :root} (widget-store! "tik-probe-other-store")
        stores {:mine {:root root :org "o" :actor "tester"}
                :other {:root other :org "o" :actor "tester"}}
        relative (str (.relativize (.toPath (.getCanonicalFile (io/file "."))) (.toPath (io/file root))))
        probe ["probe" id "--command" "true"]]
    (doseq [[why host argv expected]
            [["TIK_ROOT" {:env {"TIK_ROOT" root}} probe {"TIK_ROOT" root}]
             ["a relative TIK_ROOT" {:env {"TIK_ROOT" relative}} probe {"TIK_ROOT" root}]
             ["TIK_ROOT beside a TIK_STORE of another store"
              {:env {"TIK_ROOT" root "TIK_STORE" "other"}} probe {"TIK_ROOT" root}]
             ["TIK_ROOT beside --store of another store"
              {:env {"TIK_ROOT" root}} (into ["--store" "other"] probe) {"TIK_ROOT" root}]
             ["--store" {} (into ["--store" "mine"] probe) {"TIK_STORE" "mine"}]
             ["--store over TIK_STORE"
              {:env {"TIK_STORE" "other"}} (into ["--store" "mine"] probe) {"TIK_STORE" "mine"}]
             ["TIK_STORE" {:env {"TIK_STORE" "mine"}} probe {"TIK_STORE" "mine"}]
             ["the working directory" {:here root} probe {"TIK_ROOT" root}]]]
      (testing why
        (let [r (apply probed-in (assoc host :stores stores) argv)]
          (is (zero? (:exit r)) (str (:out r) (:err r)))
          (is (= expected (select-keys (:env r) ["TIK_ROOT" "TIK_STORE"])))
          (is (= id (get-in r [:env "TIK_TICKET"]))))))
    (testing "a URL in TIK_ROOT stays as it is"
      (with-redefs [context/env {"TIK_ROOT" "https://tik.example.org/s/t"}]
        (is (= {:set {"TIK_ROOT" "https://tik.example.org/s/t"} :unset #{"TIK_STORE"}}
               (core/store-variables-of-probe)))))))

(deftest a_bare_tik_in_a_repository_that_is_a_store_reads_the_store_of_the_probe
  ;; the child is babashka, because the subject is what a program started
  ;; in the repository resolves from its environment and directory
  (let [{:keys [root id]} (widget-store! "tik-probe-nested")
        other (->> (str/split (:out (in root "new" "track" "--title" "another" "--no-repo")) #"\s+")
                   (filter #(= 36 (count %))) first)
        config (h/temp-dir! "tik-probe-config")
        file (io/file (doto (io/file config "tik") (.mkdirs)) "stores.edn")
        tik (str (str/join " " (map #(str "'" % "'")
                                    (h/bb-command "--config" (.getCanonicalPath (io/file "bb.edn")) "tik" "status")))
                 " ")
        script (str tik "\"$TIK_TICKET\" >/dev/null && echo own=found; "
                    tik other " >/dev/null && echo another=found")
        outer h/subprocess-env]
    (.mkdirs (io/file root "widget" "tickets"))
    (spit file (pr-str {:stores {:mine {:root root :org "o" :actor "tester"}}}))
    (with-redefs [registry/path (constantly (str file))
                  h/subprocess-env #(assoc (outer) "XDG_CONFIG_HOME" (str config))]
      (let [r (h/run-tik! {:root root :actor "tester" :env {"TIK_ROOT" nil "TIK_STORE" "mine"}}
                          "probe" id "--command" script)]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (re-find #"own = :found" (:out r)) (:out r))
        (is (re-find #"another = :found" (:out r)) (:out r))))))

(deftest a_probe_never_receives_a_bridges_secret
  (let [{:keys [root id]} (widget-store! "tik-probe-token")
        key-file (h/test-key)
        secrets (zipmap context/bridge-secret-variables (repeat "canary"))
        r (probed-in {:env (merge secrets {"TIK_ROOT" root "GH_TOKEN" "reader" "TIK_KEY" key-file
                                           "TIK_ACTOR" "tester"})}
                     "probe" id "--command" "true")]
    (is (= 5 (count secrets)))
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (not-any? #{"canary"} (vals (:env r))))
    (is (not (str/includes? (str (:argv r) (:out r) (:err r)) "canary")))
    (is (= {"GH_TOKEN" "reader" "TIK_KEY" key-file "TIK_ACTOR" "tester"}
           (select-keys (:env r) ["GH_TOKEN" "TIK_KEY" "TIK_ACTOR"]))
        "everything else the caller exported arrives")))

(deftest a_bridges_token_reaches_no_output_or_event_of_a_probe
  (let [{:keys [root id]} (widget-store! "tik-probe-canary")
        outer h/subprocess-env]
    (with-redefs [h/subprocess-env #(assoc (outer) "GITHUB_TOKEN" "canary-5f1d")]
      (let [r (h/run-tik! {:root root :actor "tester"}
                          "probe" id "--command" "echo token=${GITHUB_TOKEN:-none}")]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (re-find #"token = :none" (:out r)) (:out r))
        (is (not (str/includes? (str (:out r) (:err r)) "canary")))
        (is (not (str/includes? (pr-str (log-of {:root root :id id})) "canary")))))))

;; ------------------------------------------------- what could not be probed

(defn- mint!
  "A further ticket of process `proc` in the store at `root` with the
  facts `kvs`; its id."
  [root proc & kvs]
  (let [id (first (str/split-lines (:out (in root "new" proc "--title" proc "--no-repo"))))]
    (doseq [kv kvs] (in root "set" id kv))
    id))

(def ^:private hosted-process
  "A process whose tickets name a host instead of a repository."
  {:process/id :hosted :process/version 1 :process/guard-vocab 1
   :lint {:runbooks :off} :subject :host :probe "echo seen=yes"
   :process/facts {[:host] :string}
   :process/stages [{:stage/id :opened :guards []}]})

(defn- define!
  "Write the definition `proc` to processes/ of the store at `root`."
  [root proc]
  (let [f (io/file root "processes" (str (name (:process/id proc)) ".edn"))]
    (io/make-parents f)
    (spit f (pr-str proc))))

(defn- short-id [id] (subs id 0 8))

(deftest a_sweep_names_what_it_could_not_probe_and_why
  (let [{:keys [root id]} (widget-store! "tik-probe-causes")
        loose (mint! root "track")
        escaping (mint! root "track" "repo=\"../x\"")
        gone (sort [(mint! root "track" "repo=gone") (mint! root "track" "repo=gone")])
        lost (mint! root "track" "repo=lost")
        r (in root "probe" "--command" "echo seen=yes")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (re-find (re-pattern (str "(?m)^cannot probe " (short-id escaping) ": ../x is outside ")) (:out r)))
    (let [[_ n ids] (re-find #"(?m)^cannot probe (\d+) ticket\(s\): no such directory: \S+/gone: (.*)$" (:out r))]
      (is (= "2" n))
      (is (= (map short-id gone) (sort (str/split (str ids) #", ")))))
    (is (re-find (re-pattern (str "cannot probe 1 ticket\\(s\\): no such directory: \\S+/lost: " (short-id lost))) (:out r)))
    (is (not (str/includes? (:out r) (short-id loose))) "a ticket with nothing to probe is only counted")
    (is (str/includes? (:out r) "(1 probe(s) ran, 4 ticket(s) blocked, 1 ticket(s) had nothing to probe)") (:out r))
    (is (str/includes? (:out r) (short-id id)))))

(deftest a_line_about_one_cause_names_at_most_twenty_tickets
  (let [line (fn [n]
               (with-out-str (#'tik.storeops/print-causes!
                              (for [i (range n)] {:id (format "%08d" i) :reason "no such directory: /x"}))))]
    (is (str/ends-with? (line 20) ", 00000019\n"))
    (is (str/starts-with? (line 23) "cannot probe 23 ticket(s): no such directory: /x: 00000000, "))
    (is (str/ends-with? (line 23) ", 00000019 and 3 more\n"))))

(deftest a_failed_probe_is_counted_apart_and_does_not_fail_a_sweep
  (let [{:keys [root]} (widget-store! "tik-probe-sweep-failed")
        r (in root "probe" "--command" "exit 3")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (str/includes? (:out r) "(0 probe(s) ran, 1 failed)") (:out r))))

(deftest one_blocked_ticket_does_not_fail_a_sweep
  (let [{:keys [root]} (widget-store! "tik-probe-one-blocked")
        _ (mint! root "track" "repo=gone" "lane=tls")]
    (doseq [argv [[] ["--where" "fact:lane=tls"]]]
      (let [r (apply in root "probe" "--command" "echo seen=yes" argv)]
        (is (zero? (:exit r)) (str argv (:out r) (:err r)))
        (is (str/includes? (:out r) "1 ticket(s) blocked") (:out r))))))

(deftest a_sweep_fails_when_every_checkout_is_missing
  ;; the ticket about a host runs in the holder, so it stays probeable and
  ;; says nothing about the clones
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-no-clones" "repo=gone")
        _ (define! root hosted-process)
        hosted (mint! root "hosted" "host=web-1")
        r (in root "probe" "--command" "echo seen=yes")]
    (is (= 1 (:exit r)) (str (:out r) (:err r)))
    (is (re-find (re-pattern (str (short-id hosted) " .*seen = :yes")) (:out r)) (:out r))
    (is (str/includes? (:err r) "the repository directory of none of the 1 open ticket(s)") (:err r))
    (testing "a selector that leaves those tickets out blocks nothing"
      (is (zero? (:exit (in root "probe" "--where" "process=hosted")))))
    (testing "the first checkout ends it"
      (mint! root "track" "repo=widget")
      (.mkdirs (io/file root "widget"))
      (let [r (in root "probe" "--where" "fact:repo=gone" "--command" "true")]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (:out r) (short-id id)))))))

;; ------------------------------------------------- :probe-cwd :scratch

(def ^:private scratch-process
  "A process whose probe needs no checkout."
  {:process/id :light :process/version 1 :process/guard-vocab 1
   :lint {:runbooks :off} :probe "echo seen=yes" :probe-cwd :scratch
   :process/stages [{:stage/id :opened :guards []}]})

(defn- scratch-probe
  "Run `tik <argv>` over the store at `root` with an empty state home and
  a probe that answers what `during`, called with its working directory
  and its variables, returns: {:exit :out :err :parent :dirs}, :dirs being
  the working directories in the order they were used."
  [root during & argv]
  (let [state (h/temp-dir! "tik-probe-state")
        dirs (atom [])
        runner (fake/runner [[(constantly true)
                              (fn [_ {:keys [dir extra-env]}]
                                (swap! dirs conj dir)
                                (or (during dir extra-env) {}))]])
        r (with-redefs [paths/state-home (constantly (str state))]
            (h/with-cli-root root #(cli/run-argv (mapv str argv) {:runner runner})))]
    (assoc r :parent (io/file state "tik" "probe") :dirs @dirs)))

(defn- light-store!
  "A store with the definition `proc` (scratch-process unless given) and
  one ticket of it in the repository `gone`, which has no directory: {:root :id}."
  ([] (light-store! scratch-process))
  ([proc]
   (System/setProperty "user.name" "tester")
   (let [root (h/temp-dir! "tik-probe-light")]
     (define! root proc)
     {:root root :id (mint! root (name (:process/id proc)) "repo=gone")})))

(deftest a_scratch_probe_runs_without_a_checkout_in_a_directory_of_its_own
  (let [{:keys [root id]} (light-store!)
        other (mint! root "light" "repo=gone-too")
        seen (atom [])
        r (scratch-probe root
                         (fn [dir env]
                           (swap! seen conj {:mode (PosixFilePermissions/toString
                                                    (Files/getPosixFilePermissions
                                                     (.toPath (io/file dir)) (make-array LinkOption 0)))
                                             :tmpdir (get env "TMPDIR")
                                             :repo (get env "TIK_REPO")
                                             :registered (exit/registered)})
                           {:out "seen=yes\n"})
                         "probe")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (str/includes? (:out r) "(2 probe(s) ran)") (:out r))
    (is (= 2 (count (distinct (:dirs r)))))
    (is (= #{(subs id 0 8) (subs other 0 8)} (set (map #(subs (.getName (io/file %)) 0 8) (:dirs r)))))
    (is (every? #(= (str (:parent r)) (.getParent (io/file %))) (:dirs r)))
    (is (= ["rwx------" "rwx------"] (map :mode @seen)))
    (is (= (:dirs r) (map :tmpdir @seen)))
    (is (= #{"gone" "gone-too"} (set (map :repo @seen))))
    (testing "the removal is registered for an exit while the probe runs, and not afterwards"
      (doseq [[dir {:keys [registered]}] (map vector (:dirs r) @seen)]
        (is (some #{(str "remove " dir)} registered))
        (is (not-any? #{(str "remove " dir)} (exit/registered)))))
    (is (empty? (.list ^File (:parent r))) "nothing is left")))

(deftest a_scratch_directory_is_gone_however_the_probe_ends
  (doseq [[why answer code] [["success" {:out "seen=yes\n"} 0]
                             ["failure" {:exit 3} 1]
                             ["timeout" (fake/timed-out) 1]]]
    (testing why
      (let [{:keys [root id]} (light-store!)
            outside (io/file (h/temp-dir! "tik-probe-outside") "kept")
            _ (spit outside "kept")
            r (scratch-probe root
                             (fn [dir _]
                               (spit (io/file (doto (io/file dir "sub") (.mkdirs)) "f") "x")
                               (Files/createSymbolicLink (.toPath (io/file dir "file-link")) (.toPath outside)
                                                         (make-array FileAttribute 0))
                               (Files/createSymbolicLink (.toPath (io/file dir "dir-link"))
                                                         (.toPath (.getParentFile outside))
                                                         (make-array FileAttribute 0))
                               answer)
                             "probe" id)]
        (is (= code (:exit r)) (str (:out r) (:err r)))
        (is (= 1 (count (:dirs r))))
        (is (empty? (.list ^File (:parent r))))
        (is (= "kept" (slurp outside)))))))

(deftest a_scratch_directory_that_stays_behind_is_named_and_the_facts_are_kept
  (let [{:keys [root id]} (light-store!)
        real bfs/with-private-temp-dir
        r (with-redefs [bfs/with-private-temp-dir
                        (fn [opts f]
                          (let [answer (real opts f)]
                            (if (= "check-" (:prefix opts))
                              answer
                              (throw (ex-info "cannot be removed" {})))))]
            (scratch-probe root (constantly {:out "seen=yes\n"}) "probe" id))]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (re-find #"seen = :yes" (:out r)))
    (is (str/includes? (:err r) (str "warning: the scratch directory of " (subs id 0 8)
                                     " could not be removed: " (first (:dirs r)))) (:err r))))

(deftest the_current_definition_decides_where_a_probe_runs
  (let [bare (dissoc scratch-process :probe-cwd)
        no-answer (constantly {})]
    (testing "without the key, a missing directory blocks"
      (let [{:keys [root id]} (light-store! bare)
            r (scratch-probe root no-answer "probe" id)]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "no such directory"))
        (is (empty? (:dirs r)))
        (testing "and a ticket pinned to that version runs in scratch once the current file declares it"
          (define! root (assoc scratch-process :process/version 2))
          (let [r (scratch-probe root no-answer "probe" id)]
            (is (zero? (:exit r)) (str (:out r) (:err r)))
            (is (= 1 (count (:dirs r))))))))
    (testing "a ticket pinned to a version with the key needs its checkout when the current file has none"
      (let [{:keys [root id]} (light-store!)]
        (define! root (assoc bare :process/version 2))
        (is (= 1 (:exit (scratch-probe root no-answer "probe" id))))))
    (testing ":repo is the default spelled out"
      (let [{:keys [root id]} (light-store! (assoc scratch-process :probe-cwd :repo))]
        (is (= 1 (:exit (scratch-probe root no-answer "probe" id))))
        (.mkdirs (io/file root "gone"))
        (is (= [(.getCanonicalPath (io/file root "gone"))]
               (:dirs (scratch-probe root no-answer "probe" id))))))
    (testing "--command ignores the key, sound or not"
      (doseq [proc [scratch-process (assoc scratch-process :probe-cwd :tmp)]
              :let [{:keys [root id]} (light-store! proc)]]
        (is (str/includes? (:err (scratch-probe root no-answer "probe" id "--command" "true"))
                           "no such directory"))))
    (testing "another value runs nothing"
      (let [{:keys [root id]} (light-store! (assoc scratch-process :probe-cwd :tmp))
            named (scratch-probe root no-answer "probe" id)
            swept (scratch-probe root no-answer "probe")]
        (is (= [1 1] (map :exit [named swept])))
        (is (empty? (concat (:dirs named) (:dirs swept))))
        (is (str/includes? (:err named) "process light says :probe-cwd :tmp, which is none of :repo, :scratch"))
        (is (str/includes? (:out swept) (str "none of :repo, :scratch: " (subs id 0 8))) (:out swept))
        (is (str/includes? (:err swept) "holds a value tik knows") (:err swept))))))

(deftest a_repo_value_that_leaves_the_holder_is_refused_in_scratch_too
  (doseq [proc [scratch-process (dissoc scratch-process :probe-cwd)]
          repo ["../x" "/etc" "."]]
    (let [{:keys [root]} (light-store! proc)
          id (mint! root "light" (str "repo=\"" repo "\""))
          r (scratch-probe root (constantly {}) "probe" id)]
      (is (= 1 (:exit r)) repo)
      (is (empty? (:dirs r)) repo))))

(deftest a_subject_without_a_repository_runs_where_its_process_says
  (let [root (h/temp-dir! "tik-probe-hosted")
        _ (define! root hosted-process)
        id (mint! root "hosted" "host=web-1")
        dirs #(:dirs (scratch-probe root (constantly {}) "probe" id))]
    (is (= [(.getCanonicalPath (io/file root))] (map #(.getCanonicalPath (io/file %)) (dirs))) "the holder")
    (define! root (assoc hosted-process :probe-cwd :scratch))
    (is (str/starts-with? (.getName (io/file (first (dirs)))) (subs id 0 8)))))

(deftest a_host_without_scratch_directories_fails_the_sweep
  (let [{:keys [root id]} (light-store!)
        state (h/temp-file! "tik-probe-state" "")
        _ (define! root (-> scratch-process (dissoc :probe-cwd) (assoc :process/id :heavy)))
        _ (mint! root "heavy" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        r (with-redefs [paths/state-home (constantly (str state))]
            (in root "probe"))]
    (is (str/includes? (:out r) "(1 probe(s) ran, 1 ticket(s) blocked)") (:out r))
    (is (= 1 (:exit r)) (str (:out r) (:err r)))
    (is (re-find (re-pattern (str "cannot probe 1 ticket\\(s\\): no scratch directory: .*: " (subs id 0 8))) (:out r))
        (:out r))
    (is (str/includes? (:err r) "a scratch directory for none of the 1 open ticket(s)") (:err r))))

;; ------------------------------------------------- one probe per clone

(defn- held-clone-probe
  "Probe `id` in the store at `root` while another thread runs a probe of
  `busy`, which ends once `release` is delivered; the probe waits `wait-s`
  seconds for its clone. {:result :other}, both as the CLI answers."
  [root busy id wait-s release & argv]
  (let [state (str (h/temp-dir! "tik-probe-state"))
        entered (promise)
        slow (fake/runner [[(constantly true) (fn [_ _] (deliver entered true) (deref release 20000 nil) {:out "seen=slow\n"})]])
        fast (fake/runner [[(constantly true) (fn [_ _] {:out "seen=fast\n"})]])]
    ;; both threads run below one redefinition of the root: two would undo each other
    (with-redefs [paths/state-home (constantly state)]
      (h/with-cli-root root
        #(let [other (future (cli/run-argv ["probe" busy "--command" "x"] {:runner slow}))]
           (is (deref entered 20000 false))
           (let [result (binding [storeops/*clone-wait-s* wait-s]
                          (cli/run-argv (into ["probe" id "--command" "x"] argv) {:runner fast}))]
             (deliver release true)
             {:result result :other (deref other 30000 nil)}))))))

(deftest a_probe_waits_for_another_one_in_its_clone_and_for_no_other_clone
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-lock" "repo=widget")
        same (mint! root "track" "repo=widget")
        apart (mint! root "track" "repo=gadget")]
    (doseq [d ["widget" "gadget"]] (.mkdirs (io/file root d)))
    (testing "another clone is free"
      (let [{:keys [result other]} (held-clone-probe root id apart 1 (promise))]
        (is (zero? (:exit result)) (str (:out result) (:err result)))
        (is (zero? (:exit other)))))
    (testing "the same clone is taken for longer than the probe waits"
      (let [{:keys [result]} (held-clone-probe root id same 1 (promise) "--edn")
            answer (edn/read-string (:out result))]
        (is (= 1 (:exit result)))
        (is (= [:blocked true nil] ((juxt :outcome :busy? :need) answer)) (pr-str answer))))
    (testing "it runs once the other one ends"
      (let [release (promise)
            _ (future (Thread/sleep 1500) (deliver release true))
            {:keys [result]} (held-clone-probe root id same 20 release)]
        (is (zero? (:exit result)) (str (:out result) (:err result)))
        (is (str/includes? (:out result) "seen = :fast"))))))

(deftest a_host_that_cannot_take_the_lock_of_a_clone_still_probes
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-nolock" "repo=widget")
        probe (fn [state]
                (with-redefs [paths/state-home (constantly (str state))]
                  (h/with-cli-root root #(cli/run-argv ["probe" id "--command" "echo seen=yes" "--edn"]))))
        check (fn [r]
                (is (zero? (:exit r)) (str (:out r) (:err r)))
                (is (= [:ran nil] ((juxt :outcome :busy?) (edn/read-string (:out r)))))
                (is (str/includes? (:err r) "nothing keeps another probe out of")))]
    (.mkdirs (io/file root "widget"))
    (testing "the lock directory cannot be created"
      (let [state (h/temp-dir! "tik-probe-state")]
        (.mkdirs (io/file state "tik"))
        (spit (io/file state "tik" "clone-locks") "")
        (check (probe state))))
    (testing "the lock directory cannot be written to"
      (let [state (h/temp-dir! "tik-probe-state")
            dir (io/file state "tik" "clone-locks")]
        (.mkdirs dir)
        (.setWritable dir false)
        (try
          ;; root writes anywhere
          (when-not (.canWrite dir) (check (probe state)))
          (finally (.setWritable dir true)))))))

;; ------------------------------------------------- the answer as data

(deftest one_ticket_is_answered_as_one_map
  (let [{:keys [root id]} (store-with-ticket! "tik-probe-edn" "repo=widget")
        ask (fn [& argv]
              (let [r (apply in root "probe" id "--edn" argv)]
                (is (= 1 (count (str/split-lines (:out r)))) (:out r))
                (assoc (edn/read-string (:out r)) :exit (:exit r))))]
    (testing "blocked: the host has no checkout"
      (is (= {:ticket (parse-uuid id) :outcome :blocked :need :checkout :exit 1}
             (dissoc (ask "--command" "true") :reason))))
    (.mkdirs (io/file root "widget"))
    (is (= {:ticket (parse-uuid id) :outcome :ran :facts [["seen" :yes]] :reclaimed [] :gained [] :exit 0}
           (ask "--command" "echo seen=yes")))
    (let [failed (ask "--command" "exit 3")]
      (is (= [:failed 1] ((juxt :outcome :exit) failed)))
      (is (string? (:problem failed))))
    (is (= [:unprobeable 1] ((juxt :outcome :exit) (ask))) "track declares no :probe")
    (testing "json carries the same"
      (is (str/includes? (:out (in root "probe" id "--format" "json" "--command" "true")) "\"outcome\":\"ran\"")))
    (testing "a sweep has no such answer, and runs nothing"
      (doseq [argv [["--edn"] ["--format" "json"] ["--where" "process=track" "--edn"]]]
        (let [r (apply in root "probe" "--command" "echo swept=yes" argv)]
          (is (= 1 (:exit r)))
          (is (str/includes? (str (:out r) (:err r)) "name its id"))))
      (is (not (str/includes? (:out (in root "status" id)) "swept"))))
    (testing "--server needs a store in direct mode"
      (let [r (in root "probe" id "--server")]
        (is (= 1 (:exit r)))
        (is (str/includes? (str (:out r) (:err r)) "direct mode"))))))
