;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.runner-test
  "Every program a command starts runs through the briko.process Runner
  the CLI hands it, so these tests script the programs with
  briko.process.fake: none of them needs ots, tar, sendmail or a password
  manager installed, and each sees the argv, options and stdin a command
  passed."
  (:require [briko.json :as json]
            [briko.process.fake :as fake]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.bridge :as bridge]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.harness :as h]
            [tik.notifier :as notifier]
            [tik.reporter :as reporter]
            [tik.storeops :as storeops]))

(defn- run
  "One in-process CLI invocation of `argv` against the store at `root`,
  every program it starts run through `runner`."
  [root runner & argv]
  (h/with-cli-root root #(cli/run-argv (mapv str argv) {:runner runner})))

(defn- new-ticket!
  "The id of a new `track` ticket titled `title` in the store at `root`."
  [root title]
  (re-find #"[0-9a-f]{8}-[0-9a-f-]{27}" (:out (run root nil "new" "track" "--title" title))))

(defn- store-with-ticket!
  "A store holding one `track` ticket carrying the facts in `kvs`."
  [prefix & kvs]
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! prefix)
        id (new-ticket! root "runner subject")]
    (doseq [kv kvs] (run root nil "set" id kv))
    {:root root :id id}))

(defn- output
  "stdout and stderr of a CLI result as one string."
  [r]
  (str (:out r) (:err r)))

;; ------------------------------------------------------------ probe

(deftest a-probe-runs-through-the-runner-with-its-ticket-and-directory
  (let [{:keys [root id]} (store-with-ticket! "tik-runner-probe" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        runner (fake/runner [[["sh" "-c" "measure"] {:out "gate=green\n"}]])
        r (run root runner "probe" id "--command" "measure")
        [call & more] (fake/calls runner)]
    (is (zero? (:exit r)) (output r))
    (is (re-find #"gate = " (:out r)) "the printed fact was asserted")
    (is (empty? more) "one probe, one program")
    (is (= id (get-in call [:opts :extra-env "TIK_TICKET"])))
    (is (= "widget" (get-in call [:opts :extra-env "TIK_REPO"])))
    (is (= (.getCanonicalPath (io/file root "widget"))
           (.getCanonicalPath (io/file (get-in call [:opts :dir])))))))

(deftest a-probe-that-overruns-its-deadline-measured-nothing
  (let [{:keys [root id]} (store-with-ticket! "tik-runner-probe-slow" "repo=widget")
        _ (.mkdirs (io/file root "widget"))
        runner (fake/runner [[["sh" "-c" "measure"] (fake/timed-out {:out "gate=green\n"})]])
        r (run root runner "probe" id "--command" "measure")]
    (is (= 1 (:exit r)))
    (is (re-find #"probe failed — ran longer than" (output r)))
    (is (not (re-find #"gate = " (:out r))) "partial output asserts no fact")))

;; ------------------------------------------------------------ rollout

(defn- population-store!
  "A store with a `proj` process and a population `hosts` its
  populations.edn lists by running `list-hosts`."
  [prefix]
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! prefix)]
    (.mkdirs (io/file root "processes"))
    (spit (io/file root "populations.edn") (pr-str {:hosts {:command "list-hosts"}}))
    (spit (io/file root "processes" "proj.edn")
          (pr-str {:process/id :proj :process/version 1
                   :process/guard-vocab 1 :lint {:runbooks :off}
                   :process/stages [{:stage/id :tracked :guards []}]}))
    root))

(deftest a-population-command-and-a-scope-run-through-the-runner
  (let [root (population-store! "tik-runner-rollout")
        runner (fake/runner [[["sh" "-c" "list-hosts"] {:out "alpha\nbeta\n"}]
                             [["sh" "-c" "in-scope"]
                              (fn [_ opts]
                                {:exit (if (= "alpha" (get-in opts [:extra-env "TIK_SUBJECT"])) 0 1)})]])
        r (run root runner "rollout" "proj" "--population" "hosts" "--scope" "in-scope"
               "--period" "2026-W43")
        calls (fake/calls runner)]
    (is (zero? (:exit r)) (output r))
    (is (= [["sh" "-c" "list-hosts"] ["sh" "-c" "in-scope"] ["sh" "-c" "in-scope"]]
           (mapv :argv calls)))
    (is (str/includes? (:out r) "alpha"))
    (is (not (str/includes? (:out r) "beta")) "the scope left beta out")))

(deftest a-failing-population-command-is-never-an-empty-population
  (let [root (population-store! "tik-runner-rollout-fail")
        runner (fake/runner [[["sh" "-c" "list-hosts"] {:exit 3 :err "inventory down"}]])
        r (run root runner "rollout" "proj" "--population" "hosts" "--period" "2026-W43")]
    (is (= 1 (:exit r)))
    (is (re-find #"population hosts: command exited 3 — inventory down" (output r)))))

(deftest a-served-population-command-is-a-served-script-with-plain-arguments
  (let [root (population-store! "tik-runner-served")
        script (io/file root "probes" "members.sh")
        argv (fn [command] (h/with-cli-root root #(#'storeops/population-argv command)))]
    (.mkdirs (.getParentFile script))
    (spit script "echo alpha\n")
    (testing "outside direct mode a shell reads it"
      (is (= ["sh" "-c" "probes/members.sh | sort"] (argv "probes/members.sh | sort"))))
    (binding [storeops/*served-probes* true]
      (doseq [[command args] {"probes/members.sh" []
                              "./probes/members.sh" []
                              "sh probes/members.sh" []
                              "sh .tik/probes/members.sh a:1 b.example:443" ["a:1" "b.example:443"]
                              "  sh\t./.tik/probes/members.sh  x=1,2 --flag @f %+_/ " ["x=1,2" "--flag" "@f" "%+_/"]}]
        (is (= (into ["sh" (.getAbsolutePath script)] args) (argv command)) command))
      (doseq [command ["probes/members.sh | sort" "probes/members.sh $(id)" "probes/members.sh `id`"
                       "probes/members.sh; id" "probes/members.sh *" "probes/members.sh 'a b'"
                       "probes/members.sh a\nid" "probes/members.sh ~" "probes/members.sh > x"
                       "probes/../members.sh" "probes/../probes/members.sh" "probes/absent.sh" "probes/"
                       "/probes/members.sh" "bash probes/members.sh" "sh -c probes/members.sh"
                       "sh" "" "members.sh" "sh sh probes/members.sh"]]
        (is (string? (:blocked (argv command))) (pr-str command))))))

;; ------------------------------------------------------------ effects

(defn- effects!
  "Run `effects run` against the store at `root` with `sinks` configured."
  [root runner sinks]
  (let [cfg (io/file root "effects.edn")]
    (spit cfg (pr-str {:sinks sinks}))
    (run root runner "effects" "run" "--config" (str cfg))))

(deftest a-command-sink-hands-the-webhook-json-to-the-runner
  (let [{:keys [root id]} (store-with-ticket! "tik-runner-fx")
        runner (fake/runner [[["deliver"] {}]])
        r (effects! root runner [{:type :command :command ["deliver"]}])
        [call] (fake/calls runner)
        msg (json/parse-string (get-in call [:opts :in]))]
    (is (zero? (:exit r)) (output r))
    (is (= id (get msg "ticket")))
    (is (= 60000 (get-in call [:opts :timeout-ms])))))

(deftest a-failing-sink-program-is-one-failed-delivery
  (let [{:keys [root]} (store-with-ticket! "tik-runner-fx-fail")
        runner (fake/runner [[["deliver"] {:exit 2 :err "queue full"}]])
        r (effects! root runner [{:type :command :command ["deliver"]}])]
    (is (= 1 (:exit r)))
    (is (re-find #"command sink failed: exit 2 queue full" (:err r)))
    (is (re-find #"1 delivery failure" (:out r)))))

(deftest an-email-sink-resolves-its-secret-and-runs-sendmail-through-the-runner
  (let [{:keys [root]} (store-with-ticket! "tik-runner-fx-mail")
        runner (fake/runner [[["pass" "show" "ops-mail"] {:out "ops@example.org\n"}]
                             [["sendmail" "-t"] {}]])
        r (effects! root runner [{:type :email :to {:command ["pass" "show" "ops-mail"]}
                                  :from "tik@example.org"}])
        [secret-call mail-call] (fake/calls runner)]
    (is (zero? (:exit r)) (output r))
    (is (= ["pass" "show" "ops-mail"] (:argv secret-call)))
    (is (str/starts-with? (get-in mail-call [:opts :in]) "To: ops@example.org\r\n"))))

;; ------------------------------------------------------------ audit

(deftest a-bundle-whose-tar-fails-is-refused
  (let [{:keys [root id]} (store-with-ticket! "tik-runner-bundle")
        out (io/file root "out.tgz")
        runner (fake/runner [[#(= "tar" (first %)) {:exit 2 :err "disk full"}]])
        r (run root runner "bundle" id "--out" (str out))
        [call] (fake/calls runner)]
    (is (= 1 (:exit r)))
    (is (re-find #"tar failed: disk full" (output r)))
    (is (= ["tar" "czf" (str (.getAbsoluteFile out))] (subvec (:argv call) 0 3)))
    (is (= :none (get-in call [:opts :timeout-ms])) "packing a local directory has no deadline")))

(deftest anchoring-without-ots-says-the-tool-is-optional
  (let [{:keys [root]} (store-with-ticket! "tik-runner-anchor")
        runner (fake/runner [[["sh" "-c" "command -v ots"] {:exit 1}]])
        r (run root runner "root" "--anchor")]
    (is (= 1 (:exit r)))
    (is (re-find #"--anchor needs the external `ots` tool" (output r)))))

(deftest an-anchor-that-ots-could-not-stamp-reports-the-calendars
  (let [{:keys [root]} (store-with-ticket! "tik-runner-anchor-fail")
        runner (fake/runner [[["sh" "-c" "command -v ots"] {:out "/usr/bin/ots\n"}]
                             [#(= ["ots" "stamp"] (subvec % 0 2)) {:exit 1 :err "no calendar answered"}]])
        r (run root runner "root" "--anchor")]
    (is (re-find #"anchor failed \(calendars unreachable\?\): no calendar answered" (:out r)))
    (is (= 300000 (get-in (second (fake/calls runner)) [:opts :timeout-ms])))))

;; ------------------------------------------------------------ git

(deftest git-tracked-asks-git-through-the-runner
  (let [answer (fn [response]
                 (core/git-tracked? "/some/store" (fake/runner [[#(= "git" (first %)) response]])))]
    (is (true? (answer {:out "true\n"})))
    (is (false? (answer {:out "false\n"})) "inside .git is no work tree")
    (is (false? (answer {:exit 128 :err "fatal: not a git repository (or any of the parent directories): .git\n"})))
    (is (false? (answer {:exit 128 :err "fatal: detected dubious ownership in repository\n"}))
        "a git that refuses to answer promises no recovery")
    (is (false? (answer (fake/not-launched))) "no git answers false"))
  (let [runner (fake/runner [[#(= "git" (first %)) {:out "true\n"}]])]
    (core/git-tracked? "/some/store" runner)
    (is (= ["git" "-C" "/some/store" "rev-parse" "--is-inside-work-tree"]
           (:argv (first (fake/calls runner)))))
    (is (= "0" (get-in (first (fake/calls runner)) [:opts :extra-env "GIT_OPTIONAL_LOCKS"]))
        "the query never takes git's index lock")))

;; ------------------------------------------------------------ notifier

(deftest a-notifier-command-sink-runs-through-its-runner
  (let [runner (fake/runner [[#(= "notify-send" (first %)) {}]])
        sink (notifier/->CommandSink ["notify-send" "{title}" "{ticket}"] runner)]
    (is (true? (notifier/deliver! sink {:store "s" :ticket "t-1" :title "$(touch pwned)"
                                        :from [] :to ["open"] :actor "seb"})))
    (is (= [["notify-send" "$(touch pwned)" "t-1"]] (mapv :argv (fake/calls runner))))
    (is (zero? (get-in (first (fake/calls runner)) [:opts :max-out-bytes])) "output is dropped")))

;; ------------------------------------------------------------ secrets

(deftest secret-commands-of-the-bridges-run-through-the-runner
  (testing "the OIDC password"
    (let [runner (fake/runner [[["pass" "show" "idp"] {:out "hunter2\n"}]])]
      (is (= "hunter2" (bridge/resolve-oidc-password {:password-command ["pass" "show" "idp"]} runner)))))
  (testing "the reporter key"
    (let [k (str/join (repeat 64 "a"))
          runner (fake/runner [[["pass" "show" "reporter"] {:out (str k "\n")}]])]
      (is (= k (String. ^bytes (reporter/resolve-key {:command ["pass" "show" "reporter"]} runner)
                        "UTF-8")))))
  (testing "a password manager that is not there is a refusal, never an empty secret"
    (let [runner (fake/runner [[["pass" "show" "idp"] (fake/not-launched)]])]
      (is (thrown? clojure.lang.ExceptionInfo
                   (bridge/resolve-oidc-password {:password-command ["pass" "show" "idp"]} runner))))))
