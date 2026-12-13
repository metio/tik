;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bridge-commit-test
  "A bridge committing what it wrote, against real git repositories: a
  store clone with a bare remote. Each test checks what the commit holds,
  what it leaves alone, what stays pending, and how a failed push is
  retried."
  (:require [briko.git :as bgit]
            [briko.process :as proc]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.bridge-commit :as bc]
            [tik.bridge-sync :as sync]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.commit-plan :as plan]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.time Instant)))

(def ^:private isolated
  "briko.git options that keep the host's git config out of the tests:
  no global or system config, so no commit signing and no hooks path."
  {:extra-env {"GIT_CONFIG_GLOBAL" "/dev/null" "GIT_CONFIG_NOSYSTEM" "1"}})

(defn- git!
  "Run git in `dir` and return stdout; fails the test on a non-zero exit."
  [dir & args]
  (bgit/git! (into ["-C" (str dir)] args) isolated))

(defn- id-of
  "A ticket id for test number `n`."
  [n]
  (format "%08d-0000-4000-8000-000000000000" n))

(defn- eid-of
  "An event-shaped id derived from `s`."
  [s]
  (str "sha256-" (canonical/sha256-hex (str s))))

(defn- repos!
  "A bare remote and a store clone of it on main with one commit; the
  clone's root holds an untracked-file-free tree. Returns {:remote :root}."
  []
  (let [base (h/temp-dir! "tik-commit")
        remote (io/file base "remote.git")
        root (io/file base "store")]
    (git! base "init" "--quiet" "--bare" "-b" "main" (str remote))
    (git! base "init" "--quiet" "-b" "main" (str root))
    (git! root "config" "user.name" "bridge")
    (git! root "config" "user.email" "bridge@example.org")
    (spit (io/file root "actors") "seb ssh-ed25519 AAAA\n")
    (git! root "add" "actors")
    (git! root "commit" "--quiet" "-m" "init")
    (git! root "remote" "add" "origin" (str remote))
    (git! root "push" "--quiet" "-u" "origin" "main")
    {:remote remote :root root :base base}))

(defn- write-event!
  "Write a stand-in event file and its signature for ticket `tid` below
  `root`; returns the writes a recording store would have noted."
  [root tid eid]
  (let [dir (io/file root "tickets" tid "events")]
    (.mkdirs dir)
    (spit (io/file dir (str eid ".edn")) (str "{:event " (pr-str eid) "}"))
    (spit (io/file dir (str eid ".sig.ab12")) "sig")
    [[:event tid eid] [:sidecar tid (str eid ".sig.ab12")]]))

(defn- free-lock
  "A lock that is always free."
  [thunk]
  (thunk))
(defn- busy-lock
  "A lock somebody else always holds."
  [_]
  (throw (ex-info "busy" {::bc/unavailable "somebody holds it"})))

(defn- env
  "The publish! environment for `root` with `writes` and `lock`."
  [root writes lock]
  {:writes writes
   :git (bc/git-runner root isolated)
   :lock lock
   :pending-file (io/file root ".." "pending.edn")})

(defn- committed-paths
  "The paths the newest commit of `root` touched."
  [root]
  (set (str/split-lines (str/trim (git! root "show" "--name-only" "--format=" "HEAD")))))

(defn- status
  "`git status --porcelain` of `root`, one entry per line."
  [root]
  (set (str/split-lines (git! root "status" "--porcelain" "--untracked-files=all"))))

(defn- with-out-str-tally
  "The tally `f` returns, its printing swallowed."
  [f]
  (let [r (atom nil)]
    (binding [*err* (java.io.StringWriter.)]
      (with-out-str (reset! r (f))))
    @r))

(deftest a_commit_names_exactly_the_files_the_bridge_wrote
  (let [{:keys [root]} (repos!)
        cfg (plan/config {:git {}})
        tid (id-of 1)
        writes (write-event! root tid (eid-of "a"))
        ;; another agent's event, untracked, and its staged edit of a tracked file
        _ (write-event! root (id-of 2) (eid-of "b"))
        _ (spit (io/file root "actors") "seb ssh-ed25519 BBBB\n")
        _ (git! root "add" "actors")
        r (bc/publish! root "github" cfg (env root writes free-lock))]
    (is (= {:outcome :committed :files 2} r))
    (is (= #{(str "tickets/" tid "/events/" (eid-of "a") ".edn")
             (str "tickets/" tid "/events/" (eid-of "a") ".sig.ab12")}
           (committed-paths root)))
    (testing "everything that is not the bridge's stays as it was"
      (is (contains? (status root) "M  actors") "the staged edit is still staged, and not committed")
      (is (contains? (status root) (str "?? tickets/" (id-of 2) "/events/" (eid-of "b") ".edn"))))
    (testing "the message names the ticket and git signs it off"
      (let [msg (git! root "log" "-1" "--format=%B")]
        (is (str/starts-with? msg "bridge github: record 2 file(s) of 00000001"))
        (is (str/includes? msg tid))
        (is (str/includes? msg "Signed-off-by: bridge <bridge@example.org>"))))
    (testing "a second run with nothing new commits nothing and runs no git"
      (let [calls (atom 0)
            e (assoc (env root [] free-lock) :git (fn [_] (swap! calls inc) {:exit 1}))]
        (is (= {:outcome :nothing :files 0} (bc/publish! root "github" cfg e)))
        (is (zero? @calls))))))

(deftest a_file_somebody_else_already_committed_is_not_committed_again
  (let [{:keys [root]} (repos!)
        writes (write-event! root (id-of 3) (eid-of "c"))]
    (git! root "add" "tickets")
    (git! root "commit" "--quiet" "-m" "an agent committed everything")
    (let [head (git! root "rev-parse" "HEAD")]
      (is (= {:outcome :committed :files 0}
             (bc/publish! root "github" (plan/config {:git {}}) (env root writes free-lock))))
      (is (= head (git! root "rev-parse" "HEAD"))))))

(deftest a_busy_lock_defers_and_the_next_run_commits_the_pending_files
  (let [{:keys [root]} (repos!)
        cfg (plan/config {:git {}})
        writes (write-event! root (id-of 4) (eid-of "d"))
        e (env root writes busy-lock)
        r (bc/publish! root "github" cfg e)]
    (is (= :deferred (:outcome r)))
    (is (str/includes? (:why r) "somebody holds it"))
    (is (= 2 (count (bc/read-pending (:pending-file e)))))
    (is (= {:git-deferred 1} (with-out-str-tally #(bc/report "github" r))))
    (let [r2 (bc/publish! root "github" cfg (assoc e :writes [] :lock free-lock))]
      (is (= {:outcome :committed :files 2} r2) "nothing this run wrote, but the pending files")
      (is (empty? (bc/read-pending (:pending-file e))))
      (is (not (.exists ^java.io.File (:pending-file e)))))))

(deftest a_tampered_pending_list_cannot_name_other_files
  (let [{:keys [root]} (repos!)
        cfg (plan/config {:git {}})
        e (env root [] free-lock)]
    (spit (io/file root "secret.txt") "not the bridge's")
    (bc/write-pending! (:pending-file e) ["secret.txt" "../outside" ".git/config"])
    (let [r (bc/publish! root "github" cfg e)]
      (is (= :nothing (:outcome r)))
      (is (= ["secret.txt" "../outside" ".git/config"] (:invalid r)))
      (is (contains? (status root) "?? secret.txt")))))

(deftest another_branch_defers_the_commit
  (let [{:keys [root]} (repos!)
        _ (git! root "switch" "--quiet" "-c" "feature")
        writes (write-event! root (id-of 5) (eid-of "e"))
        e (env root writes free-lock)
        r (bc/publish! root "github" (plan/config {:git {}}) e)]
    (is (= :deferred (:outcome r)))
    (is (str/includes? (:why r) "on feature, not on main"))
    (is (= 2 (count (bc/read-pending (:pending-file e)))))))

(deftest push_brings_the_commit_to_the_remote_after_a_rebase
  (let [{:keys [root remote base]} (repos!)
        other (io/file base "other")
        cfg (plan/config {:git {:push true}})]
    ;; another clone pushes first, so the store must rebase
    (git! base "clone" "--quiet" (str remote) (str other))
    (git! other "config" "user.name" "agent")
    (git! other "config" "user.email" "agent@example.org")
    (write-event! other (id-of 6) (eid-of "f"))
    (git! other "add" "tickets")
    (git! other "commit" "--quiet" "-m" "agent")
    (git! other "push" "--quiet" "origin" "main")
    (let [writes (write-event! root (id-of 7) (eid-of "g"))
          r (bc/publish! root "github" cfg (env root writes free-lock))]
      (is (= {:outcome :committed :files 2 :push :pushed} r))
      (is (= (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main")))
      (is (str/includes? (git! remote "log" "--format=%s" "main") "agent")))))

(deftest a_failed_push_loses_nothing_and_the_next_run_pushes
  (let [{:keys [root remote]} (repos!)
        cfg (plan/config {:git {:push true}})
        gone (io/file (str remote ".away"))
        writes (write-event! root (id-of 8) (eid-of "h"))]
    (.renameTo ^java.io.File remote gone)
    (let [r (bc/publish! root "github" cfg (env root writes free-lock))]
      (is (= :committed (:outcome r)))
      (is (= :failed (:push r)))
      (is (= 1 (:error (with-out-str-tally #(bc/report "github" r)))))
      (is (empty? (bc/read-pending (:pending-file (env root [] free-lock))))
          "the commit holds the files; the branch holds the commit"))
    (.renameTo gone remote)
    (testing "the next run, even one that wrote nothing, pushes the waiting commit"
      (let [r (bc/publish! root "github" cfg (env root [] free-lock))]
        (is (= {:outcome :nothing :files 0 :push :pushed} r))
        (is (= (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main")))))
    (testing "and once the remote has it, a quiet run pushes nothing"
      (is (= {:outcome :nothing :files 0 :push :none}
             (bc/publish! root "github" cfg (env root [] free-lock)))))))

(deftest tracked_changes_of_somebody_else_defer_the_push_not_the_commit
  (let [{:keys [root remote]} (repos!)
        cfg (plan/config {:git {:push true}})
        writes (write-event! root (id-of 9) (eid-of "i"))]
    (spit (io/file root "actors") "an agent's edit in progress\n")
    (let [r (bc/publish! root "github" cfg (env root writes free-lock))]
      (is (= :committed (:outcome r)))
      (is (= :deferred (:push r)))
      (is (= "an agent's edit in progress\n" (slurp (io/file root "actors"))))
      (is (not= (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main"))))))

(deftest a_store_outside_git_reports_instead_of_failing_the_sweep
  (let [root (h/temp-dir! "tik-nogit")
        git (bc/git-runner root (assoc-in isolated [:extra-env "GIT_CEILING_DIRECTORIES"]
                                          (str (.getParentFile (io/file root)))))]
    (is (nil? (bc/lock-file git (plan/config {:git {}}))))))

(deftest the_recording_store_notes_events_sidecars_and_pinned_definitions
  (let [root (h/temp-dir! "tik-rec")
        [s writes] (bc/recording-store (fstore/file-store (str root)))
        t (random-uuid)
        hash (eid-of "p")
        e (event/create-ticket {:ticket t :actor "github" :at (Instant/parse "2026-12-03T10:00:00Z")
                                :title "a streak" :process :ci-failure :process-hash hash})]
    (store/append! s e)
    (store/put-sidecar! s (str t) (str (:event/id e) ".sig.ab12") (.getBytes "sig"))
    (is (= [(str "tickets/" t "/events/" (:event/id e) ".edn")
            (str "processes/by-hash/" hash ".edn")
            (str "tickets/" t "/events/" (:event/id e) ".sig.ab12")]
           (bc/written-paths @writes)))
    (is (= 1 (count (store/events s (str t)))) "reads pass through")))

(deftest the_flock_lock_excludes_a_shell_holding_the_same_lock
  ;; flock(1) is util-linux; a host without it has nothing to exclude
  (when (zero? (long (:exit (proc/run ["sh" "-c" "command -v flock"] {:timeout-ms 5000}))))
    (let [dir (h/temp-dir! "tik-lock")
          lf (io/file dir "claude-loops.lock")
          holder (proc/start ["flock" (str lf) "sh" "-c" "echo held && exec sleep 30"])]
      (try
        (proc/wait-ready holder {:pattern #"held" :timeout-ms 10000 :settle-ms 0})
        (let [r (try ((bc/flock-lock lf 1 nil) (constantly :ran))
                     (catch clojure.lang.ExceptionInfo e (ex-data e)))]
          (is (str/includes? (str (::bc/unavailable r)) "not free within 1 s")))
        (proc/close holder)
        (is (= :ran ((bc/flock-lock lf 5 nil) (constantly :ran))) "a free lock runs the thunk")
        (finally (proc/close holder))))))

(deftest a_bridge_without_git_writes_through_the_plain_store
  (let [{:keys [root]} (h/temp-store!)]
    (h/with-cli-root root
      (fn []
        (let [[s commit!] (sync/bridge-store {:orgs ["metio"]} nil)]
          (is (instance? tik.store.file.FileStore s))
          (is (= {:unchanged 3} (commit! "github" {:unchanged 3}))))))))

(deftest a_bridge_with_git_records_and_commits_through_its_store
  (let [{:keys [root]} (repos!)]
    (h/with-cli-root root
      (fn []
        (let [[s commit!] (sync/bridge-store {:git {}} nil)
              t (random-uuid)
              e (event/create-ticket {:ticket t :actor "github"
                                      :at (Instant/parse "2026-12-03T10:00:00Z")
                                      :title "a streak" :process :ci-failure})
              ;; the host's git config must not decide how the test commits
              _ (git! root "config" "commit.gpgsign" "false")
              _ (store/append! s e)
              tally (binding [*out* (java.io.StringWriter.)] (commit! "github" {:unchanged 1}))]
          (is (= {:unchanged 1 :git-committed 1} tally))
          (is (= #{(str "tickets/" t "/events/" (:event/id e) ".edn")} (committed-paths root))))))))

(deftest a_git_block_that_cannot_be_read_stops_the_bridge_before_it_writes
  (let [{:keys [root]} (h/temp-store!)]
    (h/with-cli-root root
      (fn []
        (binding [core/*exit-fn* (fn [code] (throw (ex-info "exit" {:code code})))
                  *err* (java.io.StringWriter.)]
          (is (= 1 (:code (try (sync/bridge-store {:git {:remote "-x"}} nil) nil
                               (catch clojure.lang.ExceptionInfo e (ex-data e)))))))))))

;; ------------------------------------------------------------ git calls

(defn- hook!
  "Install the shell script `body` as the pre-commit hook of `root`."
  [root body]
  (let [f (io/file root ".git" "hooks" "pre-commit")]
    (io/make-parents f)
    (spit f (str "#!/bin/sh\n" body "\n"))
    (.setExecutable f true)))

(deftest every_git_call_gets_a_stop_grace
  (is (pos? (long (:stop-grace-ms bc/git-options 0))))
  (is (= 120000 (:timeout-ms bc/git-options))))

(deftest a_git_call_stopped_at_its_deadline_leaves_no_index_lock
  (let [{:keys [root]} (repos!)
        writes (write-event! root (id-of 20) (eid-of "lock"))
        _ (hook! root "sleep 30")
        slow (assoc (env root writes free-lock) :git (bc/git-runner root (assoc isolated :timeout-ms 1000)))
        r (bc/publish! root "github" (plan/config {:git {}}) slow)]
    (is (= :failed (:outcome r)) (pr-str r))
    (is (not (.exists (io/file root ".git" "index.lock")))
        "git got SIGTERM and removed its lock")
    (testing "the next run commits"
      (hook! root "exit 0")
      (is (= :committed (:outcome (bc/publish! root "github" (plan/config {:git {}})
                                               (env root writes free-lock))))))))

(deftest a_failed_git_call_names_gits_own_reason
  (let [{:keys [root remote]} (repos!)
        writes (write-event! root (id-of 21) (eid-of "why"))]
    (.renameTo ^java.io.File remote (io/file (str remote ".away")))
    (let [r (bc/publish! root "github" (plan/config {:git {:push true}}) (env root writes free-lock))]
      (is (= :failed (:push r)) (pr-str r))
      (is (re-find #"failed with exit \d+: \S" (str (:why r))) (:why r)))))

(deftest a_reason_is_the_last_line_git_printed
  (is (= "git push failed with exit 128: fatal: no remote"
         (bc/git-failure "push" {:exit 128 :err "hint: x\nfatal: no remote\n\n" :out ""})))
  (is (= "git push failed with exit 1: done"
         (bc/git-failure "push" {:exit 1 :err "  \n" :out "done\n"})))
  (is (= "git push failed with exit 1: no output"
         (bc/git-failure "push" {:exit 1 :err nil :out nil}))))
