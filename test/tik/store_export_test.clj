;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.store-export-test
  "The git export job against real repositories: a served store's
  checkout, a bare remote, and a second clone that pushes behind the
  server's back. Each test checks what the remote ends up holding, what
  the served store holds, and what the job refuses."
  (:require [briko.git :as bgit]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.bridge-commit :as bc]
            [tik.cli]
            [tik.canonical :as canonical]
            [tik.export-plan :as plan]
            [tik.harness :as h]
            [tik.store-export :as ex]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)))

(def ^:private isolated
  "briko.git options that keep the host's git config out of the tests:
  no global or system config, so no commit signing and no hooks path."
  {:extra-env {"GIT_CONFIG_GLOBAL" "/dev/null" "GIT_CONFIG_NOSYSTEM" "1"}})

(defn- git!
  "Run git in `dir` and return its trimmed stdout; throws on failure."
  [dir & args]
  (str/trim (bgit/git! (into ["-C" (str dir)] args) isolated)))

(defn- tik!
  "Run tik against the store at `root` as seb; throws on failure."
  [root & args]
  (apply h/tik! {:root (str root) :actor "seb"} args))

(defn- new-ticket!
  "Create a ticket in the store at `root`; its id."
  [root title]
  (-> (tik! root "new" "track" "--title" title) :out str/split-lines first str/trim))

(defn- fixture!
  "A bare remote, the server's checkout of it holding a store with one
  committed ticket, and a second clone of the remote. Returns {:remote
  :root :other :base}."
  []
  (let [base (h/temp-dir! "tik-export")
        remote (io/file base "remote.git")
        root (io/file base "server")
        other (io/file base "other")]
    (git! base "init" "--quiet" "--bare" "-b" "main" (str remote))
    (git! base "init" "--quiet" "-b" "main" (str root))
    (spit (io/file root "README.md") "a store\n")
    (spit (io/file root ".gitignore") ".derived-cache.json\n.derived-cache.edn\n.verdict-cache\n.verify-cache\n")
    (spit (io/file root "actors") (str (h/composite-actors-line "seb") "\n"))
    (h/signs-no-definitions! root)
    (new-ticket! root "seeded")
    (git! root "add" "-A")
    (git! root "-c" "user.name=seb" "-c" "user.email=seb@example.org" "commit" "--quiet" "-m" "init")
    (git! root "remote" "add" "origin" (str remote))
    (git! root "push" "--quiet" "-u" "origin" "main")
    (git! base "clone" "--quiet" (str remote) (str other))
    {:remote remote :root root :other other :base base}))

(def ^:private cfg
  (plan/settings {} "tik-server"))

(defn- free-lock [thunk] (thunk))

(defn- env
  "The run-once! environment of the checkout `root`: its imports run
  `tik import --verify` against it."
  [root]
  {:git (ex/git-runner root isolated)
   :lock free-lock
   :import! (fn [dir] (h/run-tik! {:root (str root) :actor "seb"} "import" "--verify" (str dir)))})

(defn- export! [root] (ex/run-once! root cfg (env root)))

(defn- push-other!
  "Commit everything in the clone `other` and push it."
  [other msg]
  (git! other "add" "-A")
  (git! other "-c" "user.name=agent" "-c" "user.email=agent@example.org" "commit" "--quiet" "-m" msg)
  (git! other "push" "--quiet" "origin" "main"))

(defn- tree-files
  "The paths the commit `rev` of `repo` holds below tickets/."
  [repo rev]
  (set (str/split-lines (git! repo "ls-tree" "-r" "--name-only" rev "--" "tickets"))))

(defn- store-files
  "Every file below tickets/ of `root` with the address of its bytes."
  [root]
  (let [t (io/file root "tickets")]
    (into {}
          (for [^File f (file-seq t) :when (.isFile f)]
            [(str (.relativize (.toPath (io/file root)) (.toPath f)))
             (canonical/address-of-bytes (Files/readAllBytes (.toPath f)))]))))

(defn- commits [repo] (parse-long (git! repo "rev-list" "--count" "HEAD")))

;; ------------------------------------------------------------ commits

(deftest each-batch-is-one-commit-by-the-servers-actor-naming-its-tickets
  (let [{:keys [root remote]} (fixture!)
        before (commits root)
        a (new-ticket! root "first")
        r (export! root)]
    (is (= :committed (:outcome r)) (pr-str r))
    (is (= :pushed (:push r)) (pr-str r))
    (is (= 1 (:events r)))
    (is (= (inc before) (commits root)))
    (is (= "tik-server <tik-server@tik.invalid>" (git! root "log" "-1" "--format=%an <%ae>")))
    (let [msg (git! root "log" "-1" "--format=%B")]
      (is (str/starts-with? msg "tik export: 1 event(s) on 1 ticket(s)") msg)
      (is (str/includes? msg (str "- " a ": 1 event(s)")) msg))
    (is (= (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main")))
    (testing "the next batch is the next commit"
      (let [b (new-ticket! root "second")
            _ (tik! root "set" b "x=1")
            r (export! root)]
        (is (= [:committed 2 :pushed] [(:outcome r) (:events r) (:push r)]) (pr-str r))
        (is (= (+ 2 before) (commits root)))
        (is (str/includes? (git! root "log" "-1" "--format=%B") (str "- " b ": 2 event(s)")))))))

(deftest nothing-new-makes-no-commit-and-no-push
  (let [{:keys [root remote]} (fixture!)
        head (git! root "rev-parse" "HEAD")
        r (export! root)]
    (is (= {:outcome :nothing :push :none} (select-keys r [:outcome :push])) (pr-str r))
    (is (= head (git! root "rev-parse" "HEAD")))
    (is (= head (git! remote "rev-parse" "main")))))

(deftest only-new-ticket-files-are-staged
  (let [{:keys [root]} (fixture!)
        _ (new-ticket! root "first")
        _ (spit (io/file root "README.md") "edited\n")
        _ (spit (io/file root "notes.txt") "stray\n")
        _ (spit (io/file root "tickets" "stray.txt") "stray\n")
        r (export! root)
        committed (set (str/split-lines (git! root "show" "--name-only" "--format=" "HEAD")))]
    (is (= :pushed (:push r)) (pr-str r))
    (is (every? plan/exportable? committed) (pr-str committed))
    (is (some #(= "tickets/stray.txt" (:path %)) (:ignored r)) (pr-str (:ignored r)))
    (is (str/includes? (git! root "status" "--porcelain") "README.md"))))

;; ------------------------------------------------------------ a remote that moved

(deftest a-remote-that-moved-is-merged-without-losing-an-event
  (let [{:keys [root remote other]} (fixture!)
        theirs (new-ticket! other "written behind the server's back")
        _ (push-other! other "agent commit")
        ours (new-ticket! root "written through the server")
        r (export! root)]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (is (= 2 (:taken r)) "the remote's event and its signature")
    (testing "the served store holds both tickets, the remote's admitted"
      (is (.isDirectory (h/events-dir root theirs)))
      (is (.isDirectory (h/events-dir root ours)))
      (is (str/includes? (:out (tik! root "status" theirs)) "written behind")))
    (testing "the remote holds every event of both, and a merge of its old tip"
      (let [files (tree-files remote "main")]
        (is (every? files (keys (store-files root))) (pr-str files))
        (is (= (git! other "rev-parse" "HEAD")
               (git! remote "rev-parse" "main^2")))))
    (testing "the checkout's index and HEAD agree on the merged files"
      (is (str/blank? (git! root "status" "--porcelain" "--" "tickets"))))))

(deftest an-event-the-gate-refuses-is-never-merged-or-pushed
  (let [{:keys [root remote other]} (fixture!)
        theirs (new-ticket! other "tampered")
        evs (.listFiles (h/events-dir other theirs))
        ^File ev (first (filter #(str/ends-with? (.getName ^File %) ".edn") evs))
        ;; a parent nobody supplies: well-formed bytes the gate refuses at step 2
        orphan (-> (canonical/parse (slurp ev))
                   (assoc :event/parents #{(str "sha256-" (str/join (repeat 64 "0")))}
                          :event/type :fact/assert
                          :event/body {:fact/path [:x] :fact/value 1}))
        bs (.getBytes ^String (canonical/emit (dissoc orphan :event/id)) "UTF-8")
        id (canonical/address-of-bytes bs)
        _ (Files/write (.toPath (io/file (h/events-dir other theirs) (str id ".edn"))) bs
                       ^"[Ljava.nio.file.OpenOption;" (make-array java.nio.file.OpenOption 0))
        _ (push-other! other "agent commit with an orphan")
        remote-tip (git! remote "rev-parse" "main")
        _ (new-ticket! root "ours")
        r (export! root)]
    (is (= :refused (:push r)) (pr-str r))
    (is (str/includes? (:why r) "admission gate") (:why r))
    (is (= remote-tip (git! remote "rev-parse" "main")))
    (is (not (.exists (io/file (h/events-dir root theirs) (str id ".edn")))))
    (is (= 2 (count (str/split (git! root "rev-list" "--parents" "-1" "HEAD") #" ")))
        "HEAD is the batch's own commit, not a merge")))

(deftest a-symlink-from-the-remote-brings-no-file-of-the-host-into-the-store
  (let [{:keys [root remote other base]} (fixture!)
        secret (doto (io/file base "secret") (spit "a file of the server's host\n"))
        definition "{:a :definition}\n"
        id (canonical/address-of-bytes (.getBytes definition "UTF-8"))
        by-hash (doto (io/file other "processes" "by-hash") (.mkdirs))
        link (str id ".sig.evil")
        _ (spit (io/file by-hash (str id ".edn")) definition)
        _ (Files/createSymbolicLink (.toPath (io/file by-hash link)) (.toPath ^File secret)
                                    (make-array FileAttribute 0))
        _ (new-ticket! other "beside the symlink")
        _ (push-other! other "a definition with a symlink for a signature")
        tip (git! remote "rev-parse" "main")
        _ (new-ticket! root "ours")
        r (export! root)]
    (is (= :refused (:push r)) (pr-str r))
    (is (str/includes? (str (:why r)) (str "processes/by-hash/" link " is not a regular file")) (:why r))
    (is (not (.exists (io/file root "processes" "by-hash" link))))
    (is (= tip (git! remote "rev-parse" "main")))))

(deftest a-remote-trust-file-commit-is-merged-and-never-reaches-the-store
  (let [{:keys [root remote other]} (fixture!)
        _ (spit (io/file other "actors") "mallory ssh-ed25519 AAAA\n")
        _ (spit (io/file other "roles.edn") "{:maintainer {:members [\"mallory\"]}}\n")
        _ (spit (io/file other "README.md") "step 5: register the actor\n")
        _ (push-other! other "a trust change")
        tip (git! remote "rev-parse" "main")
        ours (new-ticket! root "ours")
        r (export! root)]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (testing "the store's own files stay as the store has them"
      (is (not (str/includes? (slurp (io/file root "actors")) "mallory")))
      (is (not (.exists (io/file root "roles.edn"))))
      (is (= "a store\n" (slurp (io/file root "README.md")))))
    (testing "the remote keeps its trust change and gains the store's ticket"
      (is (zero? (long (:exit (bgit/git ["-C" (str remote) "merge-base" "--is-ancestor" tip "main"] isolated)))))
      (is (= "mallory ssh-ed25519 AAAA" (git! remote "show" "main:actors")))
      (is (some #(str/starts-with? % (str "tickets/" ours "/")) (tree-files remote "main"))))
    (testing "the next run has nothing to do and is not refused"
      (let [r (export! root)]
        (is (= [:nothing :none] [(:outcome r) (:push r)]) (pr-str r))))))

(deftest a-remote-changing-a-ticket-file-is-refused
  (let [{:keys [root remote other]} (fixture!)
        ^File ev (first (filter #(str/ends-with? (.getName ^File %) ".edn")
                                (file-seq (io/file other "tickets"))))
        _ (.delete ev)
        _ (push-other! other "a deleted event")
        tip (git! remote "rev-parse" "main")
        _ (new-ticket! root "ours")
        r (export! root)]
    (is (= :refused (:push r)) (pr-str r))
    (is (str/includes? (:why r) "D tickets/") (:why r))
    (is (= tip (git! remote "rev-parse" "main")))))

(deftest a-rewritten-remote-is-refused-loudly
  (let [{:keys [root remote other]} (fixture!)
        _ (new-ticket! root "pushed once")
        _ (export! root)
        ;; somebody force-pushes a history without the server's commit
        _ (git! other "fetch" "--quiet")
        _ (git! other "reset" "--quiet" "--hard" "HEAD")
        _ (new-ticket! other "rewritten")
        _ (git! other "add" "-A")
        _ (git! other "-c" "user.name=agent" "-c" "user.email=agent@example.org" "commit" "--quiet" "-m" "rewrite")
        _ (git! other "push" "--quiet" "--force" "origin" "HEAD:main")
        tip (git! remote "rev-parse" "main")
        _ (new-ticket! root "after the rewrite")
        r (export! root)
        out (with-out-str (binding [*err* *out*] (ex/report! "[metio/export]" r)))]
    (is (= :refused (:push r)) (pr-str r))
    (is (str/includes? (:why r) "rewritten") (:why r))
    (is (str/includes? out "EXPORT refused") out)
    (is (= tip (git! remote "rev-parse" "main")))
    (testing "and stays refused on the next run"
      (is (= :refused (:push (export! root)))))))

(deftest a-plain-fetch-in-the-checkout-does-not-stop-the-export
  (let [{:keys [root remote other]} (fixture!)
        _ (new-ticket! root "pushed once")
        _ (export! root)
        _ (git! other "pull" "--quiet" "--ff-only" "origin" "main")
        theirs (new-ticket! other "written behind the server's back")
        _ (push-other! other "agent commit")
        ;; somebody, or a job keeping clones current, fetches the checkout
        _ (git! root "fetch" "--quiet" "origin")
        ours (new-ticket! root "written through the server")
        r (export! root)]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (is (= 2 (:taken r)) "the remote's event and its signature")
    (is (.isDirectory (h/events-dir root theirs)))
    (is (.isDirectory (h/events-dir root ours)))
    (is (= (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main")))
    (testing "a fetch after a rewrite does not make the rewritten remote look like the one the store pushed to"
      (git! other "reset" "--quiet" "--hard" "HEAD~1")
      (new-ticket! other "rewritten")
      (git! other "add" "-A")
      (git! other "-c" "user.name=agent" "-c" "user.email=agent@example.org" "commit" "--quiet" "-m" "rewrite")
      (git! other "push" "--quiet" "--force" "origin" "HEAD:main")
      (let [tip (git! remote "rev-parse" "main")]
        (git! root "fetch" "--quiet" "origin")
        (new-ticket! root "after the rewrite")
        (let [r (export! root)]
          (is (= :refused (:push r)) (pr-str r))
          (is (str/includes? (str (:why r)) "rewritten") (:why r))
          (is (= tip (git! remote "rev-parse" "main"))))))))

;; ------------------------------------------------------------ nothing to push

(defn- counting
  "The run environment `e` with each call that reaches the remote or
  writes a commit counted by its subcommand in the atom `calls`."
  [e calls]
  (update e :git (fn [git]
                   (fn [args & more]
                     (when-let [c (some #{"fetch" "push" "ls-remote" "commit-tree"} args)]
                       (swap! calls update c (fnil inc 0)))
                     (apply git args more)))))

(deftest an-idle-server-takes-in-what-the-remote-gained
  (let [{:keys [root remote other]} (fixture!)
        theirs (new-ticket! other "written behind the server's back")
        _ (push-other! other "agent commit")
        tip (git! other "rev-parse" "HEAD")
        r (export! root)]
    (is (= [:nothing :none 2] [(:outcome r) (:push r) (:taken r)]) (pr-str r))
    (is (str/includes? (:out (tik! root "status" theirs)) "written behind"))
    (is (= tip (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main"))
        "HEAD is the remote's tip, without a merge commit")
    (is (str/blank? (git! root "status" "--porcelain" "--" "tickets")))))

(deftest a-run-costs-one-round-trip-while-the-remote-stands-still
  (let [{:keys [root]} (fixture!)
        run! (fn [] (let [calls (atom {})
                          r (ex/run-once! root cfg (counting (env root) calls))]
                      [r @calls]))]
    (testing "nothing to push: one fetch"
      (let [[r calls] (run!)]
        (is (= [:nothing :none 0] [(:outcome r) (:push r) (:taken r)]) (pr-str r))
        (is (= {"fetch" 1} calls))))
    (testing "something to push: one push"
      (new-ticket! root "ours")
      (let [[r calls] (run!)]
        (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
        (is (= {"push" 1} calls))))))

(deftest two-exporting-servers-come-to-rest
  (let [{:keys [root remote other]} (fixture!)
        a (new-ticket! root "written through one server")
        b (new-ticket! other "written through the other")
        _ (export! root)
        _ (export! other)
        n (commits remote)]
    (dotimes [_ 3]
      (is (= [:nothing :none] ((juxt :outcome :push) (export! root))))
      (is (= [:nothing :none] ((juxt :outcome :push) (export! other)))))
    (is (= n (commits remote)) "idle servers add no commit")
    (is (= (store-files root) (store-files other)))
    (is (= (set (keys (store-files root))) (tree-files remote "main")))
    (doseq [t [a b]]
      (is (.isDirectory (h/events-dir root t))))))

(deftest an-unreachable-remote-fails-an-idle-run-until-it-answers
  (let [{:keys [root remote base]} (fixture!)
        _ (git! root "remote" "set-url" "origin" (str (io/file base "gone.git")))
        r (export! root)]
    (is (= [:nothing :failed] [(:outcome r) (:push r)]) (pr-str r))
    (is (str/includes? (str (:why r)) "git fetch failed") (:why r))
    (git! root "remote" "set-url" "origin" (str remote))
    (is (= [:nothing :none] ((juxt :outcome :push) (export! root))))))

(deftest a-rewritten-remote-is-refused-on-an-idle-run
  (let [{:keys [root other]} (fixture!)
        _ (new-ticket! root "pushed once")
        _ (export! root)
        head (git! root "rev-parse" "HEAD")
        ;; the clone never saw the server's commit, so its push drops it
        _ (new-ticket! other "rewritten")
        _ (git! other "add" "-A")
        _ (git! other "-c" "user.name=agent" "-c" "user.email=agent@example.org" "commit" "--quiet" "-m" "rewrite")
        _ (git! other "push" "--quiet" "--force" "origin" "HEAD:main")
        r (export! root)]
    (is (= [:nothing :refused] [(:outcome r) (:push r)]) (pr-str r))
    (is (str/includes? (str (:why r)) "rewritten") (:why r))
    (is (= head (git! root "rev-parse" "HEAD")))))

(deftest a-run-that-died-before-the-branch-moved-is-repeated
  (let [{:keys [root other]} (fixture!)
        _ (spit (io/file other "README.md") "changed by the maintainer\n")
        theirs (new-ticket! other "written behind the server's back")
        _ (push-other! other "agent commit")
        before (git! root "rev-parse" "HEAD")
        _ (is (= :none (:push (export! root))))
        ;; the record holds the tip and the branch does not
        _ (git! root "update-ref" "refs/heads/main" before)
        runs (vec (repeatedly 3 #(export! root)))]
    (is (not-any? #{:refused :failed} (map :push runs)) (pr-str runs))
    (is (= [:nothing :none] ((juxt :outcome :push) (peek runs))) (pr-str runs))
    (is (.isDirectory (h/events-dir root theirs)))
    (is (= "changed by the maintainer" (git! root "show" "HEAD:README.md")))))

;; ------------------------------------------------------------ an empty remote

(defn- empty-remote-fixture!
  "A bare remote created empty and the server's checkout of a store,
  which names the remote but has never pushed to it. Returns {:remote
  :root}."
  []
  (let [base (h/temp-dir! "tik-export")
        remote (io/file base "remote.git")
        root (io/file base "server")]
    (git! base "init" "--quiet" "--bare" "-b" "main" (str remote))
    (git! base "init" "--quiet" "-b" "main" (str root))
    (git! root "remote" "add" "origin" (str remote))
    {:remote remote :root root}))

(deftest the-first-push-to-an-empty-remote-creates-its-branch
  (let [{:keys [root remote]} (empty-remote-fixture!)
        t (new-ticket! root "the first ticket")
        r (export! root)]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (is (= (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main")))
    (is (= (set (keys (store-files root))) (tree-files remote "main")))
    (is (some #(str/includes? % t) (tree-files remote "main")))
    (testing "the next run finds the remote's branch and pushes onto it"
      (is (= [:nothing :none] ((juxt :outcome :push) (export! root))))
      (new-ticket! root "the second ticket")
      (let [r (export! root)]
        (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
        (is (= (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main")))))))

(deftest the-first-push-to-an-empty-remote-holds-only-ticket-files
  (let [{:keys [root remote]} (empty-remote-fixture!)
        _ (spit (io/file root "README.md") "a store\n")
        _ (git! root "add" "README.md")
        _ (git! root "-c" "user.name=seb" "-c" "user.email=seb@example.org" "commit" "--quiet" "-m" "init")
        _ (new-ticket! root "the first ticket")
        r (export! root)]
    (is (= [:committed :refused] [(:outcome r) (:push r)]) (pr-str r))
    (is (str/includes? (str (:why r)) "A README.md") (:why r))
    (is (str/blank? (git! remote "for-each-ref")) "the remote stays empty")))

;; ------------------------------------------------------------ failures

(deftest a-failing-push-leaves-the-served-store-untouched
  (let [{:keys [root remote base]} (fixture!)
        _ (new-ticket! root "first")
        files (store-files root)
        _ (git! root "remote" "set-url" "origin" (str (io/file base "gone.git")))
        r (export! root)]
    (is (= [:committed :failed] [(:outcome r) (:push r)]) (pr-str r))
    (is (= files (store-files root)))
    (testing "the commit waits and the next run pushes it"
      (git! root "remote" "set-url" "origin" (str remote))
      (let [r (export! root)]
        (is (= [:nothing :pushed] [(:outcome r) (:push r)]) (pr-str r))
        (is (= (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main")))))))

(deftest a-local-commit-outside-ticket-files-is-never-pushed
  (let [{:keys [root remote]} (fixture!)
        tip (git! remote "rev-parse" "main")
        _ (spit (io/file root "actors") "mallory ssh-ed25519 AAAA\n")
        _ (git! root "add" "actors")
        _ (git! root "-c" "user.name=x" "-c" "user.email=x@example.org" "commit" "--quiet" "-m" "trust")
        r (export! root)]
    (is (= :refused (:push r)) (pr-str r))
    (is (= tip (git! remote "rev-parse" "main")))))

(deftest a-busy-lock-or-another-branch-defers
  (let [{:keys [root]} (fixture!)]
    (is (= :deferred (:outcome (ex/run-once! root cfg (assoc (env root) :lock
                                                             (fn [_] (throw (ex-info "busy" {::bc/unavailable "held"}))))))))
    (git! root "checkout" "--quiet" "-b" "elsewhere")
    (is (= :deferred (:outcome (export! root))))))

;; ------------------------------------------------------------ the schedule

(deftest a-nudge-runs-the-job-before-its-interval
  (let [root (h/temp-dir! "tik-export-nudge")
        runs (atom 0)
        stop (atom false)
        t (ex/start! root 600000 #(swap! runs inc) :stop? #(deref stop) :settle 10)]
    (try
      (loop [n 0] (when (and (zero? @runs) (< n 200)) (Thread/sleep 10) (recur (inc n))))
      (is (= 1 @runs) "it runs once at start")
      (ex/nudge! root)
      (loop [n 0] (when (and (= 1 @runs) (< n 200)) (Thread/sleep 10) (recur (inc n))))
      (is (= 2 @runs) "and again after a nudge")
      (ex/nudge! (h/temp-dir! "tik-export-other"))
      (finally
        (reset! stop true)
        (ex/nudge! root)
        (.join ^Thread t 5000)))))

;; ------------------------------------------------------------ opening

(deftest a-store-exported-to-git-is-the-top-of-its-checkout
  (let [{:keys [root]} (fixture!)
        sub (doto (io/file root "nested") (.mkdirs))
        plain (h/temp-dir! "tik-export-plain")
        open (fn [r x]
               ((requiring-resolve 'tik.backend-stores/open-exports)
                {:export {:metio x}}
                {"metio" {:ctx {:name "metio" :root (str r) :actor "tik-server"}}}
                (h/temp-dir! "tik-export-keys")))]
    (is (= 1 (count (:jobs (open root {})))))
    (is (some #(str/includes? % "not the top") (:problems (open sub {}))))
    (is (some #(str/includes? % "not in a git checkout") (:problems (open plain {}))))
    (let [k (io/file (h/temp-dir! "tik-export-k") "deploy")]
      (h/keygen! k)
      (is (= (str k) (:ssh-key (first (:jobs (open root {:key (str k)})))))))
    (let [bad (doto (io/file plain "not-a-key") (spit "hello\n"))]
      (is (some #(str/includes? % "not an OpenSSH private key") (:problems (open root {:key (str bad)})))))))

(deftest the-deploy-key-reaches-ssh-quoted
  (is (= "ssh -i '/a b/it'\\''s' -o IdentitiesOnly=yes -o BatchMode=yes"
         (ex/ssh-command "/a b/it's"))))

;; ------------------------------------------------------------ a store of another backend

(defn- copy-store!
  "Copy every file of the store at `from` except its git directory to `to`."
  [^File from ^File to]
  (doseq [^File f (file-seq from)
          :let [rel (.relativize (.toPath from) (.toPath f))]
          :when (and (.isFile f) (not= ".git" (str (.getName rel 0))))]
    (let [dest (io/file to (str rel))]
      (io/make-parents dest)
      (io/copy f dest))))

(defn- served!
  "Run the CLI in this JVM against the store at `root`; throws on failure."
  [root & args]
  (let [r (h/with-cli-root root #(tik.cli/run-argv (mapv str args)))]
    (when-not (zero? (long (:exit r)))
      (throw (ex-info (str "tik " (first args) " failed") {:args args :r r})))
    r))

(defn- served-ticket!
  "Create a ticket in the served store at `root` as seb; its id."
  [root title]
  (-> (served! root "new" "track" "--title" title "--actor" "seb") :out str/split-lines first str/trim))

(defn- sqlite-fixture!
  "The fixture with the server's store moved out of its checkout: a copy
  of the checkout's store migrated to SQLite beside it. Returns {:remote
  :checkout :served :other}."
  []
  (let [{:keys [root remote other base]} (fixture!)
        served (io/file base "served")]
    (copy-store! root served)
    (served! served "store" "migrate" "--to" "sqlite")
    (assert (.isFile (io/file served "tik.db")))
    {:remote remote :checkout root :served served :other other}))

(defn- served-env
  "The run-once! environment exporting the SQLite store at `served` into
  `checkout`: imports run in this JVM against the served store."
  [checkout served]
  {:git (ex/git-runner checkout isolated)
   :lock free-lock
   :source (ex/source-of served)
   :import! (fn [dir] (h/with-cli-root served
                        #(tik.cli/run-argv ["import" "--verify" "--actor" "seb" (str dir)])))})

(defn- export-served! [checkout served]
  (ex/run-once! checkout cfg (served-env checkout served)))

(deftest an-event-written-to-a-sqlite-store-reaches-the-checkout-and-its-commit
  (let [{:keys [checkout served remote]} (sqlite-fixture!)
        before (commits checkout)
        a (served-ticket! served "written through the server")
        r (export-served! checkout served)]
    (is (= [:committed :pushed 1] [(:outcome r) (:push r) (:events r)]) (pr-str r))
    (is (= (inc before) (commits checkout)))
    (is (.isDirectory (h/events-dir checkout a)) "the checkout holds the ticket's files")
    (is (some #(str/starts-with? % (str "tickets/" a "/events/")) (tree-files remote "main"))
        "and the remote's commit holds them")
    (is (str/includes? (git! checkout "log" "-1" "--format=%B") (str "- " a ": 1 event(s)")))
    (is (not (.exists (io/file served "tickets"))) "the served store keeps its shape")
    (testing "a second run with nothing new makes no commit"
      (let [head (git! checkout "rev-parse" "HEAD")
            r (export-served! checkout served)]
        (is (= {:outcome :nothing :push :none} (select-keys r [:outcome :push])) (pr-str r))
        (is (= head (git! checkout "rev-parse" "HEAD")))))))

(deftest the-exported-tree-verifies-and-equals-tik-export
  (let [{:keys [checkout served]} (sqlite-fixture!)
        a (served-ticket! served "first")
        _ (served! served "set" a "x=1" "--actor" "seb")
        _ (served! served "comment" a "a comment is a blob" "--actor" "seb")
        b (served-ticket! served "second")
        r (export-served! checkout served)
        exported (h/temp-dir! "tik-export-cli")]
    (is (= :pushed (:push r)) (pr-str r))
    (served! served "export" (str exported))
    (testing "tik verify passes on the checkout"
      (let [v (h/run-tik! {:root (str checkout) :actor "seb"} "verify")]
        (is (zero? (:exit v)) (str (:out v) (:err v)))))
    (testing "the event and sidecar files equal tik export's by sha256"
      (let [no-blobs #(into {} (remove (fn [[p]] (str/includes? p "/blobs/"))) %)]
        (is (= (store-files exported) (no-blobs (store-files checkout))))))
    (testing "the blobs equal the served store's"
      (let [blob (first (.listFiles (io/file served "blobs" a)))]
        (is (some? blob))
        (is (= (canonical/address-of-bytes (Files/readAllBytes (.toPath ^File blob)))
               (get (store-files checkout) (str "tickets/" a "/blobs/" (.getName ^File blob)))))))
    (is (.isDirectory (h/events-dir checkout b)))))

(deftest a-checkout-holding-foreign-changes-is-left-alone
  (let [{:keys [checkout served remote]} (sqlite-fixture!)
        ;; a ticket written into the checkout, which the served store never admitted
        stray (new-ticket! checkout "written into the checkout")
        _ (spit (io/file checkout "README.md") "edited\n")
        ours (served-ticket! served "written through the server")
        r (export-served! checkout served)
        committed (set (str/split-lines (git! checkout "show" "--name-only" "--format=" "HEAD")))]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (is (some #(str/starts-with? % (str "tickets/" ours "/")) committed) (pr-str committed))
    (is (not-any? #(str/starts-with? % (str "tickets/" stray "/")) committed) (pr-str committed))
    (is (not-any? #(str/starts-with? % (str "tickets/" stray "/")) (tree-files remote "main")))
    (is (some #(str/starts-with? (:path %) (str "tickets/" stray "/")) (:ignored r)) (pr-str (:ignored r)))
    (testing "the foreign files stay as they were"
      (is (.isDirectory (h/events-dir checkout stray)))
      (is (= "edited\n" (slurp (io/file checkout "README.md"))))
      (is (str/includes? (git! checkout "status" "--porcelain") "README.md")))))

(deftest a-remote-that-moved-is-taken-into-the-sqlite-store
  (let [{:keys [checkout served remote other]} (sqlite-fixture!)
        theirs (new-ticket! other "written behind the server's back")
        _ (push-other! other "agent commit")
        ours (served-ticket! served "written through the server")
        r (export-served! checkout served)]
    (is (= [:committed :pushed 2] [(:outcome r) (:push r) (:taken r)]) (pr-str r))
    (is (str/includes? (:out (served! served "status" theirs)) "written behind")
        "the served store admitted the remote's ticket")
    (is (not (.exists (io/file served "tickets"))))
    (let [files (tree-files remote "main")]
      (is (some #(str/starts-with? % (str "tickets/" theirs "/")) files))
      (is (some #(str/starts-with? % (str "tickets/" ours "/")) files)))
    (is (str/blank? (git! checkout "status" "--porcelain" "--" "tickets")))))

(deftest an-idle-sqlite-store-takes-in-what-the-remote-gained
  (let [{:keys [checkout served remote other]} (sqlite-fixture!)
        actors (slurp (io/file checkout "actors"))
        theirs (new-ticket! other "written behind the server's back")
        _ (spit (io/file other "actors") (str actors "mallory ssh-ed25519 AAAA\n"))
        _ (push-other! other "a ticket and a trust change")
        tip (git! remote "rev-parse" "main")
        r (export-served! checkout served)]
    (is (= [:nothing :none 2] [(:outcome r) (:push r) (:taken r)]) (pr-str r))
    (is (str/includes? (:out (served! served "status" theirs)) "written behind"))
    (is (= tip (git! checkout "rev-parse" "HEAD")))
    (is (= actors (slurp (io/file checkout "actors"))))
    (testing "the next run takes in nothing"
      (let [r (export-served! checkout served)]
        (is (= [:nothing :none 0] [(:outcome r) (:push r) (:taken r)]) (pr-str r))))
    (testing "a later write is pushed"
      (served-ticket! served "written through the server")
      (let [r (export-served! checkout served)]
        (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
        (is (= (git! checkout "rev-parse" "HEAD") (git! remote "rev-parse" "main")))))))

(deftest a-store-of-any-backend-exports-into-the-checkout-it-names
  (let [{:keys [checkout served]} (sqlite-fixture!)
        open (fn [r x]
               ((requiring-resolve 'tik.backend-stores/open-exports)
                {:export {:metio x}}
                {"metio" {:ctx {:name "metio" :root (str r) :actor "tik-server"}}}
                (h/temp-dir! "tik-export-keys")))]
    (is (some #(str/includes? % ":checkout") (:problems (open served {})))
        "a SQLite store without a :checkout has no files of its own to commit")
    (let [[job :as jobs] (:jobs (open served {:checkout (str checkout)}))]
      (is (= 1 (count jobs)))
      (is (= (str (.getCanonicalFile ^File checkout)) (:checkout job))))
    (is (some #(str/includes? % "not the top")
              (:problems (open served {:checkout (str (doto (io/file checkout "nested") (.mkdirs)))}))))
    (is (some #(str/includes? % "the store's own root")
              (:problems (open checkout {:checkout (str checkout)}))))))

(deftest a-separate-checkout-makes-the-first-push-to-an-empty-remote
  (let [{:keys [root remote]} (empty-remote-fixture!)
        t (new-ticket! root "the first ticket")
        served (io/file (.getParentFile ^File root) "served")
        checkout (io/file (.getParentFile ^File root) "checkout")]
    (copy-store! root served)
    (served! served "store" "migrate" "--to" "sqlite")
    (git! (.getParentFile ^File root) "init" "--quiet" "-b" "main" (str checkout))
    (git! checkout "remote" "add" "origin" (str remote))
    (let [r (export-served! checkout served)]
      (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
      (is (= (git! checkout "rev-parse" "HEAD") (git! remote "rev-parse" "main")))
      (is (some #(str/includes? % t) (tree-files remote "main"))))
    (testing "a plain fetch in the checkout leaves the next push working"
      (git! checkout "fetch" "--quiet" "origin")
      (served-ticket! served "the second ticket")
      (let [r (export-served! checkout served)]
        (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
        (is (= (git! checkout "rev-parse" "HEAD") (git! remote "rev-parse" "main")))))))

;; ------------------------------------------------------------ files git wrote into a separate checkout

(defn- served-holds?
  "Whether the served store at `served` holds every event that the
  checkout's HEAD holds for the ticket `t`."
  [served checkout t]
  (let [want (set (keep #(second (re-matches (re-pattern (str "tickets/" t "/events/(sha256-[0-9a-f]{64})\\.edn")) %))
                        (tree-files checkout "HEAD")))
        have (get-in (store/inventory (:store (ex/source-of served))) [t :events])]
    (and (seq want) (= want (set have)))))

(deftest a-pull-in-the-checkout-reaches-the-served-store
  (let [{:keys [checkout served remote other]} (sqlite-fixture!)
        theirs (new-ticket! other "written behind the server's back")
        _ (push-other! other "agent commit")
        ;; somebody brings the checkout up to date with git, which writes the
        ;; remote's ticket files into it without the admission gate
        _ (git! checkout "pull" "--quiet" "--ff-only" "origin" "main")
        ours (served-ticket! served "written through the server")
        r (export-served! checkout served)]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (is (served-holds? served checkout theirs)
        "the served store admitted the ticket git wrote into the checkout")
    (is (some #(str/starts-with? % (str "tickets/" ours "/")) (tree-files remote "main")))))

(deftest a-remote-event-on-a-ticket-git-pulled-is-taken-in
  (let [{:keys [checkout served remote other]} (sqlite-fixture!)
        theirs (new-ticket! other "written behind the server's back")
        _ (push-other! other "agent commit")
        _ (git! checkout "pull" "--quiet" "--ff-only" "origin" "main")
        ;; the remote moves on with an event on that ticket, which the gate
        ;; judges against the ticket's earlier events
        _ (tik! other "set" theirs "x=1")
        _ (push-other! other "a fact on their ticket")
        tip (git! remote "rev-parse" "main")
        ours (served-ticket! served "written through the server")
        r (export-served! checkout served)]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (is (= (git! checkout "rev-parse" "HEAD") (git! remote "rev-parse" "main")))
    (is (zero? (long (:exit (bgit/git ["-C" (str remote) "merge-base" "--is-ancestor" tip "main"] isolated)))))
    (is (served-holds? served checkout theirs)
        "the served store holds both of the remote's events on the ticket")
    (is (some #(str/starts-with? % (str "tickets/" ours "/")) (tree-files remote "main")))))

(deftest a-remote-file-git-wrote-into-the-worktree-is-taken-in
  (let [{:keys [checkout served remote other]} (sqlite-fixture!)
        theirs (new-ticket! other "written behind the server's back")
        _ (push-other! other "agent commit")
        ;; git writes the remote's files into the checkout without a commit
        _ (git! checkout "fetch" "--quiet" "origin" "main")
        _ (git! checkout "restore" "--source=FETCH_HEAD" "--worktree" "--" (str "tickets/" theirs))
        ours (served-ticket! served "written through the server")
        r (export-served! checkout served)]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (is (served-holds? served checkout theirs)
        "the served store admitted the files the merge joined")
    (is (some #(str/starts-with? % (str "tickets/" ours "/")) (tree-files remote "main")))))

(deftest a-refusal-of-what-head-holds-is-logged-and-fails-the-run
  (let [ok (volatile! nil)
        out (with-out-str
              (binding [*err* *out*]
                (vreset! ok (ex/report! "[metio/export]"
                                        {:outcome :committed :files 1 :events 1 :push :pushed
                                         :head-taken 2 :head-refused "the gate held one back"}))))]
    (is (false? @ok))
    (is (str/includes? out "took in 2 file(s) git wrote into the checkout") out)
    (is (str/includes? out "EXPORT refused: the gate held one back") out)
    (is (str/includes? out "pushed") out)))

;; ------------------------------------------------------------ what the store let go

(defn- fact-of
  "The id of the [:x] fact event the served store holds for ticket `t`."
  [served t]
  (some #(when (= [:x] (get-in % [:event/body :fact/path])) (:event/id %))
        (store/events (:store (ex/source-of served)) (parse-uuid t))))

(deftest an-event-removed-from-the-store-is-not-taken-back-from-the-exports-own-commit
  (let [{:keys [checkout served remote]} (sqlite-fixture!)
        ours (served-ticket! served "written through the server")
        _ (served! served "set" ours "x=1" "--actor" "seb")
        id (fact-of served ours)
        ;; the export commits it, and its push fails
        r1 (ex/run-once! checkout (assoc cfg :push false) (served-env checkout served))
        _ (is (= :committed (:outcome r1)) (pr-str r1))
        _ (is (some #(str/ends-with? % (str id ".edn")) (tree-files checkout "HEAD")))
        ;; the maintainer removes the event and its signatures from the
        ;; served store
        exec! (requiring-resolve 'tik.store.sqlite-jdbc/exec!)
        db (str (io/file served "tik.db"))
        _ (exec! db "DELETE FROM sidecars WHERE name LIKE ?" (str id ".%"))
        _ (exec! db "DELETE FROM events WHERE id=?" id)
        r (export-served! checkout served)]
    (is (= :pushed (:push r)) (pr-str r))
    (is (nil? (:head-refused r)) (pr-str r))
    (is (= 2 (:retracted r)) (pr-str r)) ;; the event and its signature
    (is (nil? (fact-of served ours)) "the export did not take the event back")
    (is (not-any? #(str/ends-with? % (str id ".edn")) (tree-files checkout "HEAD")))
    (is (not-any? #(str/includes? % id) (str/split-lines (git! remote "log" "--all" "--name-only" "--format=")))
        "no commit the remote holds ever carried it")
    (is (some #(str/starts-with? % (str "tickets/" ours "/")) (tree-files remote "main"))
        "the rest of the ticket went out")))

(deftest a-quarantined-event-is-not-taken-back-from-what-was-pushed
  (let [{:keys [checkout served]} (sqlite-fixture!)
        ours (served-ticket! served "written through the server")
        _ (served! served "set" ours "x=1" "--actor" "seb")
        id (fact-of served ours)
        r1 (export-served! checkout served)
        _ (is (= :pushed (:push r1)) (pr-str r1))
        _ (store/quarantine! ((requiring-resolve 'tik.store.sqlite/sqlite-store) (str (io/file served "tik.db"))) (parse-uuid ours) [id])
        r (export-served! checkout served)]
    (is (not (#{:refused :failed} (:push r))) (pr-str r))
    (is (nil? (:head-refused r)) (pr-str r))
    (is (nil? (fact-of served ours)) "the quarantine keeps it out")))

(deftest a-migration-anchor-of-the-served-store-reaches-the-checkout-and-the-remote
  (let [{:keys [checkout served remote]} (sqlite-fixture!)
        a "anchors/2026-12-19T08:17:20Z.edn"
        s (str "anchors/2026-12-19T08:17:20Z.csig." (str/join (repeat 64 "a")))
        put! (fn [n text] (io/make-parents (io/file served n)) (spit (io/file served n) text))]
    (put! a "{:anchor/format 1}\n")
    (put! s "signature")
    (let [r (export-served! checkout served)]
      (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
      (is (= "{:anchor/format 1}\n" (slurp (io/file checkout a))) "the checkout holds the anchor")
      (is (= "signature" (slurp (io/file checkout s))) "and its signature")
      (is (= #{a s} (set (str/split-lines (git! remote "ls-tree" "-r" "--name-only" "main" "--" "anchors"))))
          "and the remote's commit holds both"))
    (testing "a second run finds nothing new"
      (is (= :nothing (:outcome (export-served! checkout served)))))))

(deftest a-sidecar-naming-an-event-the-ticket-lacks-is-reported-and-skipped
  (let [{:keys [checkout served remote]} (sqlite-fixture!)
        orphaned (served-ticket! served "holds an orphaned sidecar")
        other (served-ticket! served "exports beside it")
        missing (str "sha256-" (str/join (repeat 64 "0")))
        name (str missing ".sig.orphan")
        db (:db ((requiring-resolve 'tik.store.sqlite/sqlite-store) (str (io/file served "tik.db"))))
        _ ((requiring-resolve 'tik.store.sqlite-jdbc/exec!)
           db "INSERT INTO sidecars(name,ticket,bytes) VALUES(?,?,?)" name orphaned (.getBytes "sig"))
        r (export-served! checkout served)]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (is (= [{:ticket orphaned :name name :event missing}] (:skipped r)))
    (is (not (.exists (io/file checkout "tickets" orphaned "events" name)))
        "the orphaned sidecar stays out of the checkout")
    (doseq [t [orphaned other]]
      (is (some #(str/starts-with? % (str "tickets/" t "/events/")) (tree-files remote "main"))
          (str t " still reaches the remote")))
    (testing "the report names the sidecar and the run counts as a success"
      (let [out (with-out-str (binding [*err* *out*] (is (true? (ex/report! "export" r)))))]
        (is (str/includes? out name) out)))
    (testing "a later write still goes out"
      (served! served "set" other "x=1" "--actor" "seb")
      (let [r (export-served! checkout served)]
        (is (= [:committed :pushed 1] [(:outcome r) (:push r) (:events r)]) (pr-str r))))))
