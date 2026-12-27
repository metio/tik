;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.probe-test
  "`tik probe` is the one verb that derives facts from OUTSIDE the log,
  so its failure modes matter more than most: a probe that could not run
  must never render as a probe that found nothing changed. Both are zero
  facts; only one of them measured the world."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.bridge-sync :as bridge-sync]
            [tik.cli :as cli]
            [tik.cli-core]
            [tik.harness :as h]
            [tik.storeops :as storeops]))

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

;; ------------------------------------------------- taking a fact back

(def ^:private reserved
  "A definition that reserves [:gate] for the bridge, reads [:head]
  through the owner's signature and the bridge's, and reads [:note]
  through nobody's."
  {:process/id :reserved
   :process/version 1
   :process/guard-vocab 2
   :process/roles {:bridge {:members ["bot"]} :owner {:members ["seb"]}}
   :process/facts {[:repo] :string [:gate] :boolean [:head] :string [:note] :string}
   :process/stages [{:stage/id :open}
                    {:stage/id :checked :after [:open] :guards [[:signed-by :bridge [:gate]]]}
                    {:stage/id :approved :after [:open] :guards [[:signed-by :owner [:head]]]}
                    {:stage/id :seen :after [:open] :guards [[:signed-by :bridge [:head]]]}
                    {:stage/id :noted :after [:open] :guards [[:fact [:note]]]}]})

(defn- reserved-ticket!
  "A store with one ticket of `reserved` in the repository widget, plus
  the facts `sets` gives as [actor kv] pairs."
  [prefix & sets]
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! prefix)
        f (io/file root "processes" "reserved.edn")]
    (io/make-parents f)
    (spit f (pr-str reserved))
    (.mkdirs (io/file root "widget"))
    (in root "new" "reserved" "--title" "reserved facts")
    (let [id (sole-id root)]
      (in root "set" id "repo=\"widget\"")
      (doseq [[who kv] sets] (in root "set" id kv "--actor" who))
      {:root root :id id})))

(defn- reached? [root id stage]
  (boolean (re-find (re-pattern (str "stage:[^\n]*\\b" stage "\\b")) (:out (in root "status" id)))))

(deftest reclaims-only-a-path-its-role-reads-from-a-signer-no-reading-role-holds
  (let [roles {:bridge {:members ["bot"]} :owner {:members ["seb"]}}
        yes? (fn [role who path by] (storeops/reclaims? reserved roles role who path by))]
    (is (yes? :bridge "bot" [:gate] "sup") "an outsider's value of a bridge path is taken back")
    (is (not (yes? :bridge "bot" [:gate] "bot")) "the bridge's own value stays")
    (is (not (yes? :bridge "sup" [:gate] "sup")) "an actor outside the role takes nothing")
    (is (not (yes? :bridge "bot" [:head] "seb")) "the owner's signature on a path both roles read stays")
    (is (yes? :bridge "bot" [:head] "sup"))
    (is (not (yes? :bridge "bot" [:note] "sup")) "a path no signature is asked for is nobody's to take")
    (is (not (yes? :owner "seb" [:gate] "sup")) "a role that does not read the path takes nothing")
    (is (not (storeops/reclaims?
              (assoc reserved :process/stages [{:stage/id :open}
                                               {:stage/id :unsigned :after [:open]
                                                :guards [[:not [:signed-by :bridge [:gate]]]]}])
              roles :bridge "bot" [:gate] "sup"))
        "a negated signature reserves nothing")))

(deftest a-probe-takes-back-an-equal-value-an-outsider-signed
  (let [{:keys [root id]} (reserved-ticket! "tik-probe-reclaim" ["sup" "gate=true"])]
    (is (not (reached? root id "checked")) "the outsider's value counts for no stage")
    (testing "without the option an equal value asserts nothing"
      (let [r (in root "probe" id "--command" "echo gate=true" "--actor" "bot")]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (re-find #"0 fact\(s\) derived" (:out r)))
        (is (not (reached? root id "checked")))))
    (testing "with it the member's probe signs the value once"
      (let [r (in root "probe" id "--command" "echo gate=true" "--actor" "bot" "--reclaim" "bridge")]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (re-find #"gate = true" (:out r)))
        (is (re-find #"1 fact\(s\) derived" (:out r)))
        (is (reached? root id "checked"))))
    (testing "and the next run writes nothing"
      (let [r (in root "probe" id "--command" "echo gate=true" "--actor" "bot" "--reclaim" ":bridge")]
        (is (re-find #"0 fact\(s\) derived" (:out r)))
        (is (re-find #"1 probe\(s\) ran" (:out r)))))))

(deftest a-probe-leaves-what-is-not-its-role-s-to-take
  (let [{:keys [root id]} (reserved-ticket! "tik-probe-reclaim-keeps"
                                            ["seb" "head=\"abc1234\""] ["sup" "note=\"seen\""])
        r (in root "probe" id "--command" "echo 'head=\"abc1234\"'; echo 'note=\"seen\"'"
              "--actor" "bot" "--reclaim" "bridge")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (re-find #"0 fact\(s\) derived" (:out r))
        "the owner's signature on the head and a fact no signature is asked for both stay")
    (is (reached? root id "approved") "the owner's signature still counts")))

(deftest an-actor-outside-the-role-is-refused-before-any-probe-runs
  (let [{:keys [root id]} (reserved-ticket! "tik-probe-reclaim-refused" ["sup" "gate=true"])
        r (in root "probe" id "--command" "touch probed; echo gate=true" "--actor" "sup" "--reclaim" "bridge")]
    (is (pos? (:exit r)))
    (is (re-find #"sup is no member of :bridge" (str (:out r) (:err r))))
    (is (not (.exists (io/file root "widget" "probed"))) "no probe ran")))

(deftest the-bridge-s-probes-carry-the-role-its-config-names
  (is (= {:actor "github-mini" :reclaim :bridge :key "k"}
         (bridge-sync/pulls-probe-opts {:command "echo x" :key "k"} {:actor "github-mini" :reclaim :bridge})))
  (is (not (contains? (bridge-sync/pulls-probe-opts {} {:actor "github-mini"}) :reclaim))
      "a config that names no role reclaims nothing"))
