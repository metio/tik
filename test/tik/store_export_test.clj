;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store-export-test
  "The git export job against real repositories: a served store's
  checkout, a bare remote, and a second clone that pushes behind the
  server's back. Each test checks what the remote ends up holding, what
  the served store holds, and what the job refuses."
  (:require [briko.git :as bgit]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.bridge-commit :as bc]
            [tik.canonical :as canonical]
            [tik.export-plan :as plan]
            [tik.harness :as h]
            [tik.store-export :as ex])
  (:import (java.io File)
           (java.nio.file Files)))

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
    (spit (io/file root ".gitignore") ".derived-cache.json\n.derived-cache.edn\n.verify-cache\n")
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
    (is (= 1 (:taken r)) (pr-str r))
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

(deftest a-remote-changing-anything-but-ticket-files-is-refused
  (let [{:keys [root remote other]} (fixture!)
        _ (spit (io/file other "actors") "mallory ssh-ed25519 AAAA\n")
        _ (push-other! other "a trust change")
        tip (git! remote "rev-parse" "main")
        _ (new-ticket! root "ours")
        r (export! root)]
    (is (= :refused (:push r)) (pr-str r))
    (is (str/includes? (:why r) "A actors") (:why r))
    (is (= tip (git! remote "rev-parse" "main")))
    (is (not (.exists (io/file root "actors"))))))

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

;; ------------------------------------------------------------ packed tickets

(defn- ticket-tree
  "The file names of `ticket`'s events directory in the commit `rev` of
  `repo`."
  [repo rev ticket]
  (set (map #(last (str/split % #"/"))
            (remove str/blank?
                    (str/split-lines (git! repo "ls-tree" "-r" "--name-only" rev "--"
                                           (str "tickets/" ticket "/events")))))))

(defn- pack-names
  "The pack and index names among `names`."
  [names]
  (set (filter #(re-matches #"events(\.[0-9a-f]{64})?\.pack|events\.pack\.idx" %) names)))

(defn- loose-names [names]
  (set (filter #(re-matches #"sha256-[0-9a-f]{64}\.edn" %) names)))

(defn- disk-names
  "The file names of `ticket`'s events directory in the store at `root`."
  [root ticket]
  (set (map #(.getName ^File %) (.listFiles (h/events-dir root ticket)))))

(defn- remote-status
  "`tik status` of `ticket` in a fresh clone of `remote`: the clone
  reads the ticket from what the remote holds alone."
  [remote ticket]
  (let [c (io/file (h/temp-dir! "tik-export-clone") "c")]
    (git! (.getParentFile c) "clone" "--quiet" (str remote) (str c))
    (:out (tik! c "status" ticket))))

(deftest a-ticket-packed-before-its-first-export-reaches-the-remote
  (let [{:keys [root remote]} (fixture!)
        t (new-ticket! root "packed early")
        _ (tik! root "set" t "x=1")
        _ (tik! root "pack" t)
        r (export! root)
        names (ticket-tree remote "main" t)]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (is (empty? (:ignored r)) (pr-str (:ignored r)))
    (is (= (pack-names (disk-names root t)) (pack-names names)) (pr-str names))
    (is (= 2 (count (pack-names names))) (pr-str names))
    (is (str/includes? (remote-status remote t) "x") "the remote alone holds every event")
    (is (= {:outcome :nothing :push :none} (select-keys (export! root) [:outcome :push])))))

(deftest packing-an-exported-ticket-replaces-its-loose-files-on-the-remote
  (let [{:keys [root remote]} (fixture!)
        t (new-ticket! root "packed late")
        _ (tik! root "set" t "x=1")
        _ (export! root)
        _ (is (= 2 (count (loose-names (ticket-tree remote "main" t)))))
        _ (tik! root "set" t "y=2")
        _ (tik! root "pack" t)
        r (export! root)
        names (ticket-tree remote "main" t)]
    (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
    (is (empty? (:ignored r)) (pr-str (:ignored r)))
    (is (empty? (loose-names names)) (pr-str names))
    (is (= (pack-names (disk-names root t)) (pack-names names)) (pr-str names))
    (is (str/blank? (git! root "status" "--porcelain" "--" "tickets")))
    (let [s (remote-status remote t)]
      (is (and (str/includes? s "x") (str/includes? s "y")) s))
    (testing "a repack after more writes replaces the pack"
      (tik! root "set" t "z=3")
      (export! root)
      (tik! root "pack" t)
      (let [r (export! root)
            names (ticket-tree remote "main" t)]
        (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
        (is (empty? (:ignored r)) (pr-str (:ignored r)))
        (is (= (pack-names (disk-names root t)) (pack-names names)) (pr-str names))
        (is (empty? (loose-names names)) (pr-str names))
        (is (str/includes? (remote-status remote t) "z"))))))

(deftest an-event-file-removed-without-a-pack-is-never-committed-or-pushed
  (let [{:keys [root remote]} (fixture!)
        t (new-ticket! root "losing an event")
        _ (tik! root "set" t "x=1")
        _ (export! root)
        tip (git! remote "rev-parse" "main")
        ^File ev (first (filter #(str/ends-with? (.getName ^File %) ".edn")
                                (.listFiles (h/events-dir root t))))]
    (.delete ev)
    (testing "the export leaves the removal alone"
      (let [r (export! root)]
        (is (= :nothing (:outcome r)) (pr-str r))
        (is (some #(str/ends-with? (:path %) (.getName ev)) (:ignored r)) (pr-str (:ignored r)))
        (is (= tip (git! remote "rev-parse" "main")))))
    (testing "and refuses to push a commit that makes it"
      (git! root "rm" "--quiet" "--cached" "--" (str "tickets/" t "/events/" (.getName ev)))
      (git! root "-c" "user.name=x" "-c" "user.email=x@example.org" "commit" "--quiet" "-m" "drop")
      (let [r (export! root)]
        (is (= :refused (:push r)) (pr-str r))
        (is (= tip (git! remote "rev-parse" "main")))))))

(deftest a-remote-adding-loose-events-the-store-holds-packed-is-merged
  (let [{:keys [root remote other]} (fixture!)
        t (new-ticket! root "packed here, loose there")
        _ (tik! root "set" t "x=1")
        ;; another writer pushes the same events loose before the export ran
        _ (let [dst (io/file other "tickets" t "events")]
            (.mkdirs dst)
            (doseq [^File f (.listFiles (h/events-dir root t))]
              (io/copy f (io/file dst (.getName f)))))
        _ (push-other! other "the same ticket, loose")
        _ (tik! root "pack" t)
        r (export! root)]
    (is (= :pushed (:push r)) (pr-str r))
    (is (= (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main")))
    (testing "the next run folds the remote's loose copies into the pack"
      (let [r (export! root)
            names (ticket-tree remote "main" t)]
        (is (= [:committed :pushed] [(:outcome r) (:push r)]) (pr-str r))
        (is (empty? (loose-names names)) (pr-str names))
        (is (= (pack-names (disk-names root t)) (pack-names names)) (pr-str names))
        (is (str/blank? (git! root "status" "--porcelain" "--" "tickets")))))))

(deftest a-remote-adding-a-packed-ticket-is-admitted-event-by-event
  (let [{:keys [root remote other]} (fixture!)
        t (new-ticket! other "packed elsewhere")
        _ (tik! other "set" t "x=1")
        _ (tik! other "pack" t)
        _ (push-other! other "a packed ticket")
        _ (new-ticket! root "ours")
        r (export! root)]
    (is (= :pushed (:push r)) (pr-str r))
    (is (str/includes? (:out (tik! root "status" t)) "x") "the store holds the remote's events")
    (is (= (git! root "rev-parse" "HEAD") (git! remote "rev-parse" "main")))
    (let [r2 (export! root)]
      (is (not (#{:refused :failed} (:push r2))) (pr-str r2))
      (is (str/includes? (remote-status remote t) "x")))))
