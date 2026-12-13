;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store-export
  "The git export job of a served file store (ADR 0050 part 7, phase 1
  of part 9): the server owns the git history of the store it serves. On
  a schedule, and shortly after a write through its MCP endpoint, it
  commits the ticket files the store gained and pushes them to the
  store's git remote, which replaces each agent committing its own
  ticket under a lock. The decisions are pure (tik.export-plan); this
  namespace runs git, holds the checkout's lock and schedules the runs.

  One run, under the lock the store's bridges commit under:

  1. Commit. The new exportable files of the checkout (`git status`,
     tik.export-plan/new-files) become one commit, authored by the
     store's actor, with a message naming each ticket and its event
     count. What `tik pack` did to a ticket joins it: the event files
     it folded into a pack and the pack a repack replaced are removed,
     the rewritten index is staged, as long as the ticket still holds
     every event it held at HEAD (tik.export-plan/pack-changes-problem).
     Nothing else is staged, and somebody else's staged change stays
     staged and out of the commit (`git commit --only`). Nothing new, no
     commit.
  2. Push, plainly: never --force or --force-with-lease. Before pushing,
     everything between what the remote last held and HEAD must add
     exportable files or be such a pack change, so the job never pushes
     a change outside the store's ticket files, nor one that loses an
     event, whoever committed it.
  3. A push the remote refuses because it moved is answered by a fetch,
     never a rebase of the store's checkout. The remote's new commits
     must descend from what it held before (a rewritten remote is
     refused loudly) and may only add ticket files the store accepts:
     the files the store lacks are copied out of the remote's tree into
     a scratch directory and imported through the admission gate
     (`tik import --verify`, ADR 0050 part 3), a pack unpacked into its
     event files first; only once every one of them is in the store with
     the remote's bytes, or is an event file or pack whose every event
     the store holds in a pack of its own, does a merge commit
     join the remote's tip, built in a scratch index so the checkout is
     never switched. Then the push is tried again.

  A push that fails for any other reason leaves the store's files and
  its commits as they are; the next run pushes them."
  (:require [briko.git :as bgit]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.bridge-commit :as bc]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [call-with-temp-dir]]
            [tik.export-plan :as plan]
            [tik.pipeline-run :as run]
            [tik.store.file :as fstore])
  (:import (java.io File)
           (java.nio.file Files)
           (java.util.concurrent LinkedBlockingQueue TimeUnit)))

;; ------------------------------------------------------------ git

(defn git-runner
  "A function running git in the checkout at `root`: (git args) or (git
  args extra-env), returning briko.git's result map. Pathspecs are
  literal, paths printed unquoted, two minutes per call, never a prompt.
  `opts` are briko.git options, :extra-env among them, which a call's
  own extra-env extends."
  [root opts]
  (fn git
    ([args] (git args nil))
    ([args extra-env]
     (bgit/git (into ["-C" (str root) "--literal-pathspecs" "-c" "core.quotepath=off"] args)
               (cond-> (merge {:timeout-ms 120000} opts)
                 extra-env (update :extra-env merge extra-env))))))

(defn ssh-command
  "The GIT_SSH_COMMAND that makes git reach the remote with the deploy
  key at `key-path` alone, in batch mode, so a missing or refused key
  fails instead of asking. The path is single-quoted for the shell git
  runs the command with."
  [key-path]
  (str "ssh -i '" (str/replace (str key-path) "'" "'\\''")
       "' -o IdentitiesOnly=yes -o BatchMode=yes"))

(defn- ok? [r] (zero? (long (:exit r))))

(defn- why
  "One line naming a failed git call."
  [what r]
  (str "git " what " failed with exit " (:exit r) ": "
       (str/trim (last (str/split-lines (str (if (str/blank? (:err r)) (:out r) (:err r)) " "))))))

(defn- stop!
  "End this run with `outcome` (:refused, :failed or :deferred) and the
  sentence `why`; `run-once!` turns it into its result."
  [outcome why & {:as more}]
  (throw (ex-info why (merge more {::stop outcome}))))

(defn- git!
  "The trimmed stdout of the git call `args`, or a stop with :failed."
  ([git what args] (git! git what args nil))
  ([git what args env]
   (let [r (git args env)]
     (if (ok? r) (str/trim (str (:out r))) (stop! :failed (why what r))))))

(defn- git-out!
  "The stdout of the git call `args` as git wrote it, or a stop with
  :failed. Output whose first field may begin with a space, such as
  `git status --porcelain`, must not be trimmed."
  [git what args]
  (let [r (git args)]
    (if (ok? r) (str (:out r)) (stop! :failed (why what r)))))

(defn- rev
  "The commit `name` names, or nil."
  [git name]
  (let [r (git ["rev-parse" "--verify" "--quiet" "--end-of-options" (str name "^{commit}")])]
    (when (ok? r) (not-empty (str/trim (str (:out r)))))))

(defn- ancestor?
  "Whether commit `a` is an ancestor of `b` (or `b` itself)."
  [git a b]
  (let [r (git ["merge-base" "--is-ancestor" a b])]
    (case (long (:exit r))
      0 true
      1 false
      (stop! :failed (why "merge-base" r)))))

(defn- with-pathspec-file
  "(f path) with `paths` written NUL-separated to a scratch file, so
  git reads any number of them without an argument list's limit."
  [paths f]
  (let [tmp (File/createTempFile "tik-export" ".paths")]
    (try
      (spit tmp (str (str/join "\u0000" paths) "\u0000"))
      (f (str tmp))
      (finally (.delete tmp)))))

(defn- identity-config
  "The -c options that make the store's actor author and commit."
  [{{:keys [name email]} :author}]
  ["-c" (str "user.name=" name) "-c" (str "user.email=" email) "-c" "commit.gpgsign=false"])

;; ------------------------------------------------------------ commit

(defn- parse-index
  "The parsed pack index `s`, or ::unreadable."
  [s]
  (try (canonical/parse (str s)) (catch Exception _ ::unreadable)))

(defn- tree-view
  "A function of a ticket to {:paths :index}: its events directory in
  the commit `rev`, for tik.export-plan/pack-changes-problem."
  [git rev]
  (fn [t]
    (let [dir (str "tickets/" t "/events")
          paths (plan/nul-fields (git! git "ls-tree" ["ls-tree" "-r" "-z" "--name-only" rev "--" dir]))
          idx (str dir "/events.pack.idx")]
      {:paths paths
       :index (when (some #{idx} paths)
                (parse-index (git! git "cat-file" ["cat-file" "blob" (str rev ":" idx)])))})))

(defn- disk-view
  "A function of a ticket to {:paths :index}: its events directory as
  the checkout at `root` holds it."
  [root]
  (fn [t]
    (let [dir (str "tickets/" t "/events")
          fs (filter #(.isFile ^File %) (or (.listFiles (io/file (str root) dir)) []))
          idx (io/file (str root) dir "events.pack.idx")]
      {:paths (mapv #(str dir "/" (.getName ^File %)) fs)
       :index (when (.isFile idx) (parse-index (slurp idx)))})))

(defn- pack-changes
  "The changes of `status` a pack made that one commit may carry: per
  ticket, its removed or rewritten event files, packs and index, with
  the new packs and index it added, when the ticket still holds every
  event it held at HEAD (`before`) as the checkout holds it (`after`).
  Returns {:change [diff entries] :withheld #{paths}}, :withheld being
  the new packs and index of a ticket whose change would lose events,
  which stay out of the commit with the rest of that change."
  [status add before after]
  (let [changes (plan/status-changes status)
        ticket (comp :ticket plan/events-file :path)
        packish (filter (fn [p] (let [f (plan/events-file p)] (or (:pack f) (:index f)))) add)
        tickets (distinct (concat (map ticket changes) (map (comp :ticket plan/events-file) packish)))]
    (reduce (fn [acc t]
              (let [cs (filter #(= t (ticket %)) changes)
                    as (filter #(= t (:ticket (plan/events-file %))) packish)
                    entries (concat cs (map (fn [p] {:status "A" :path p}) as))]
                (if (plan/pack-changes-problem entries before after)
                  (update acc :withheld into as)
                  (update acc :change into cs))))
            {:change [] :withheld #{}}
            tickets)))

(defn- commit-step
  "Commit the checkout's new exportable files, and what `tik pack` did
  to a ticket's event files when the ticket keeps every event it held.
  Returns {:outcome :committed|:nothing :files n :events n :ignored
  [entries]}."
  [git root cfg]
  (let [status (plan/status-entries
                (git-out! git "status" ["status" "--porcelain=v1" "-z" "--no-renames"
                                    "--untracked-files=all" "--"
                                    "tickets" "processes/by-hash"]))
        {:keys [add ignored]} (plan/new-files status)
        head (rev git "HEAD")
        {:keys [change withheld]} (pack-changes status add
                                                 (if head (tree-view git head) (constantly {:paths []}))
                                                 (disk-view root))
        add (vec (remove withheld add))
        changed (set (map :path change))
        removed (vec (sort (keep #(when (= "D" (:status %)) (:path %)) change)))
        rewritten (vec (sort (keep #(when (= "M" (:status %)) (:path %)) change)))
        base {:ignored (into (vec (remove #(changed (:path %)) ignored))
                             (filter #(withheld (:path %)) status))}
        staged (into add rewritten)
        all (vec (sort (concat staged removed)))]
    (if (empty? all)
      (assoc base :outcome :nothing :files 0)
      (do
        (when (seq staged)
          (with-pathspec-file
            staged
            #(git! git "add" ["add" (str "--pathspec-from-file=" %) "--pathspec-file-nul"])))
        (when (seq removed)
          (with-pathspec-file
            removed
            #(git! git "rm" ["rm" "--cached" "--quiet" "--ignore-unmatch"
                             (str "--pathspec-from-file=" %) "--pathspec-file-nul"])))
        (with-pathspec-file
          all
          (fn [pf]
            (git! git "commit" (into (identity-config cfg)
                                     ["commit" "--quiet" "--only"
                                      (str "--pathspec-from-file=" pf) "--pathspec-file-nul"
                                      "--message" (plan/commit-message add removed)]))))
        (assoc base :outcome :committed :files (count all)
               :events (count (filter plan/event-path? add)))))))

;; ------------------------------------------------------------ the remote

(defn- tracking-ref [{:keys [remote branch]}]
  (str "refs/remotes/" remote "/" branch))

(defn- fetch!
  "Fetch the remote's branch into FETCH_HEAD alone and return its tip.
  --refmap= keeps git from moving the remote-tracking ref on its own,
  which would make a rewritten remote look like the one the store
  pushed to."
  [git {:keys [remote branch]}]
  (git! git "fetch" ["fetch" "--quiet" "--no-tags" "--refmap=" remote (str "refs/heads/" branch)])
  (or (rev git "FETCH_HEAD") (stop! :failed "git fetch left no FETCH_HEAD")))

(defn- diff-entries
  "The raw diff entries from `a` to `b`."
  [git a b]
  (plan/raw-diff (git! git "diff" ["diff" "--raw" "-z" "--no-renames" "--no-abbrev" a b])))

(defn- local-blobs
  "The object id git gives the checkout's file at each of `paths`, or
  nil for a path the checkout lacks."
  [git root paths]
  (let [present (filterv #(.isFile (io/file (str root) %)) paths)
        ids (mapcat (fn [chunk]
                      (str/split-lines (git! git "hash-object" (into ["hash-object" "--"] chunk))))
                    (partition-all 200 present))]
    (merge (zipmap paths (repeat nil)) (zipmap present ids))))

(defn- check-digests!
  "Stop with :refused unless every content-addressed file of `paths`
  below `dir` hashes to its name."
  [^File dir paths]
  (doseq [p paths
          :let [want (plan/address-of p)]
          :when want
          :let [have (canonical/address-of-bytes (Files/readAllBytes (.toPath (io/file dir p))))]
          :when (not= want have)]
    (stop! :refused (str "the remote's " p " does not hash to its name (" have ")"))))

(defn- unpack!
  "Replace each pack below `dir` by the event files it holds, each slice
  checked against its id, so the admission gate judges a packed event
  like any other; a pack its index does not describe is dropped and
  stays missing from the store. Stops with :refused when an index and
  its pack disagree."
  [^File dir]
  (doseq [^File idx (file-seq dir)
          :when (and (.isFile idx) (= "events.pack.idx" (.getName idx)))
          :let [evdir (.getParentFile idx)
                index (try (fstore/read-pack-index evdir) (catch Exception _ nil))]]
    (when-not (plan/index-ids index)
      (stop! :refused (str "the remote's " (.relativize (.toPath dir) (.toPath idx)) " is no pack index")))
    (doseq [{:keys [id] :as entry} (:entries index)]
      (let [bs (try (fstore/pack-slice evdir index entry)
                    (catch clojure.lang.ExceptionInfo e
                      (stop! :refused (str "the remote's pack in " (.relativize (.toPath dir) (.toPath evdir))
                                           " does not hold what its index lists: " (ex-message e)))))]
        (Files/write (.toPath (io/file evdir (str id ".edn"))) ^bytes bs
                     ^"[Ljava.nio.file.OpenOption;" (make-array java.nio.file.OpenOption 0))))
    (.delete idx))
  (doseq [^File f (file-seq dir)
          :when (and (.isFile f) (re-matches #"events\.[0-9a-f]{64}\.pack" (.getName f)))]
    (.delete f)))

(defn- take-in!
  "Copy the files the remote added that the store lacks into a scratch
  directory, unpack its packs and import them through the admission
  gate. Stops with :refused unless every one is admitted."
  [git import! tip paths]
  (call-with-temp-dir
   "tik-export"
   (fn [^File dir]
     (with-pathspec-file
       paths
       (fn [pf]
         (git! git "restore" ["--work-tree" (str dir) "restore" (str "--source=" tip) "--worktree"
                              (str "--pathspec-from-file=" pf) "--pathspec-file-nul"])))
     (check-digests! dir paths)
     (unpack! dir)
     (let [r (import! dir)]
       (when-not (zero? (long (:exit r)))
         (stop! :refused (str "the admission gate did not admit everything the remote holds"
                              " (tik import --verify exited " (:exit r) "); nothing was merged or pushed")))))))

(defn- index-entries!
  "Put the remote's `entries` into the index `env` names, each with the
  mode and object id the remote's tree gives it."
  [git entries env]
  (doseq [chunk (partition-all 200 entries)]
    (git! git "update-index"
          (into ["update-index" "--add"]
                (mapcat (fn [{:keys [mode blob path]}] ["--cacheinfo" (str mode "," blob "," path)]))
                chunk)
          env)))

(defn- merge-commit!
  "Join the remote's `tip` to HEAD in a commit whose tree is HEAD's plus
  the remote's `entries`, built in a scratch index from the objects the
  remote's tree names, then put them in the checkout's own index too.
  Each is a file the store holds with those bytes, or an event file or
  pack whose events the store holds packed otherwise, which the next
  commit removes again. The checkout is never switched, so no file of
  the store is written by git."
  [git cfg head tip entries]
  (let [idx (File/createTempFile "tik-export" ".index")
        env {"GIT_INDEX_FILE" (str idx)}]
    (try
      (.delete idx)
      (git! git "read-tree" ["read-tree" head] env)
      (index-entries! git entries env)
      (let [tree (git! git "write-tree" ["write-tree"] env)
            c (git! git "commit-tree"
                    (into (identity-config cfg)
                          ["commit-tree" tree "-p" head "-p" tip
                           "-m" (plan/merge-message (:remote cfg) (:branch cfg) tip (map :path entries))]))]
        (git! git "update-ref" ["update-ref" (str "refs/heads/" (:branch cfg)) c head])
        (index-entries! git entries nil)
        c)
      (finally (.delete idx)))))

(defn- held-elsewhere
  "A predicate of a path of the remote's `tip` the checkout at `root`
  lacks: whether it is an event file or a pack (or its index) whose every
  event the store holds in another file, as `tik pack` leaves a ticket."
  [git root tip]
  (let [view (disk-view root)]
    (fn [p]
      (when-let [{:keys [ticket loose]} (plan/events-file p)]
        (let [{:keys [paths index]} (view ticket)
              held (plan/held-events paths index)
              theirs (if loose
                       #{loose}
                       (let [idx (str "tickets/" ticket "/events/events.pack.idx")
                             r (git ["cat-file" "blob" (str tip ":" idx)])]
                         (when (ok? r) (plan/index-ids (parse-index (:out r))))))]
          (boolean (and held (seq theirs) (every? held theirs))))))))

(defn- reconcile!
  "Bring the remote's new commits into HEAD after the remote refused a
  push. Returns the number of files taken in."
  [git root cfg import!]
  (let [known (rev git (tracking-ref cfg))
        tip (fetch! git cfg)
        head (or (rev git "HEAD") (stop! :failed "HEAD names no commit"))]
    (when (and known (not (ancestor? git known tip)))
      (stop! :refused (str "the remote's " (:branch cfg) " no longer holds " (subs known 0 12)
                           ", which this store pushed: its history was rewritten. Nothing was"
                           " merged or pushed; a person must decide which history is the store's")))
    (if (ancestor? git tip head)
      0
      (let [base (git! git "merge-base" ["merge-base" head tip])
            entries (diff-entries git base tip)
            _ (when-let [p (plan/only-additions-problem entries)]
                (stop! :refused (str "the remote's new commits hold " p
                                     "; the export takes in only new ticket files. Nothing was merged or pushed")))
            paths (mapv :path entries)
            want (into {} (map (juxt :path :blob)) entries)
            have (local-blobs git root paths)
            differs (filter #(and (have %) (not= (have %) (want %))) paths)
            _ (when (seq differs)
                (stop! :refused (str "the remote holds other bytes than this store under "
                                     (str/join ", " (take 3 differs)))))
            missing (filterv #(nil? (have %)) paths)]
        (when (seq missing)
          (take-in! git import! tip missing))
        (let [have (local-blobs git root paths)
              held? (held-elsewhere git root tip)
              short (remove #(if (have %) (= (have %) (want %)) (held? %)) paths)]
          (when (seq short)
            (stop! :refused (str "after the import the store still lacks the remote's "
                                 (str/join ", " (take 3 short)) "; nothing was merged or pushed"))))
        (merge-commit! git cfg head tip entries)
        (count missing)))))

(defn- push-guard!
  "Stop with :refused unless everything from `base` to HEAD adds
  exportable files or makes a pack change
  that keeps every event (tik.export-plan/pack-changes-problem)."
  [git base]
  (when-let [p (plan/pack-changes-problem (diff-entries git base "HEAD")
                                         (tree-view git base) (tree-view git "HEAD"))]
    (stop! :refused (str "the branch holds " p "; the export pushes only new ticket files"))))

(def max-attempts
  "Pushes one run tries: the first, and one after each merge of a remote
  that moved meanwhile."
  3)

(defn- push-step
  "Push HEAD to the remote's branch, merging the remote's new commits
  when it refuses. Returns {:push :none|:pushed :taken n}."
  [git root cfg import!]
  (loop [attempt 1 taken 0]
    (let [known (rev git (tracking-ref cfg))
          head (rev git "HEAD")]
      (cond
        (and known head (ancestor? git head known))
        {:push :none :taken taken}

        (nil? known)
        ;; never pushed from here: learn what the remote holds first
        (if (< attempt max-attempts)
          (let [n (reconcile! git root cfg import!)]
            (git! git "update-ref" ["update-ref" (tracking-ref cfg) "FETCH_HEAD"])
            (recur (inc attempt) (+ taken (long n))))
          (stop! :failed (str "the remote's " (:branch cfg) " could not be read")))

        :else
        (do
          (push-guard! git known)
          (let [r (git ["push" "--quiet" "--porcelain" (:remote cfg)
                        (str "HEAD:refs/heads/" (:branch cfg))])]
            (cond
              (ok? r)
              (do (git! git "update-ref" ["update-ref" (tracking-ref cfg) head])
                  {:push :pushed :taken taken})

              (and (plan/push-rejected? (str (:out r) (:err r))) (< attempt max-attempts))
              (let [n (reconcile! git root cfg import!)]
                ;; the fetch shows what the remote holds; record it once merged
                (git! git "update-ref" ["update-ref" (tracking-ref cfg) "FETCH_HEAD"])
                (recur (inc attempt) (+ taken (long n))))

              :else
              (stop! :failed (why "push" r)))))))))

;; ------------------------------------------------------------ one run

(defn- locked-run
  "Everything that runs under the lock."
  [git root cfg import!]
  (let [b (git ["symbolic-ref" "--quiet" "--short" "HEAD"])
        branch (str/trim (str (:out b)))]
    (if (not= branch (:branch cfg))
      {:outcome :deferred
       :why (str "the checkout is on " (if (ok? b) branch "a detached HEAD")
                 ", not on " (:branch cfg) "; not exporting")}
      (let [c (commit-step git root cfg)]
        (try
          (cond-> c
            (:push cfg) (merge (push-step git root cfg import!)))
          (catch clojure.lang.ExceptionInfo e
            (if-let [o (::stop (ex-data e))]
              (assoc c :push o :why (ex-message e))
              (throw e))))))))

(defn run-once!
  "Run the export of the checkout at `root` once, with the settings
  `cfg` (tik.export-plan/settings). `env` holds :git (a `git-runner`),
  :lock (a lock function, tik.bridge-commit/store-lock) and :import! (a
  function of a directory that imports it through the admission gate
  and returns {:exit n}). Never throws for a git, lock or admission
  failure; returns {:outcome :committed|:nothing|:deferred|:refused|
  :failed :files n :events n :push :none|:pushed|:refused|:failed|
  :deferred :taken n :why … :ignored [entries]}."
  [root cfg {:keys [git lock import!]}]
  (try
    (let [r (lock #(locked-run git root cfg import!))]
      (if-let [w (::bc/unavailable r)]
        {:outcome :deferred :why w}
        r))
    (catch clojure.lang.ExceptionInfo e
      (cond
        (::bc/unavailable (ex-data e)) {:outcome :deferred :why (::bc/unavailable (ex-data e))}
        (::stop (ex-data e)) {:outcome (::stop (ex-data e)) :why (ex-message e)}
        :else (throw e)))))

(defn report!
  "Write the outcome of `run-once!` under the label `lbl`: a commit, a
  push and anything taken in at :info, a deferral at :notice, a refusal
  or failure at :err, and each changed file the export leaves alone at
  :warning. Returns true when the run neither failed nor refused."
  [lbl {:keys [outcome files events push taken why ignored]}]
  (doseq [{:keys [xy path]} (take 10 ignored)]
    (run/emit! :warning lbl (str "left alone, not a new ticket file: " xy " " path)))
  (when (= :committed outcome)
    (run/emit! :info lbl (str "committed " files " file(s), " events " event(s)")))
  (when (and taken (pos? (long taken)))
    (run/emit! :info lbl (str "took in " taken " file(s) from the remote through the admission gate")))
  (when (= :pushed push) (run/emit! :info lbl "pushed"))
  (let [bad (or (#{:refused :failed} outcome) (#{:refused :failed} push))
        level (cond bad :err (or (= :deferred outcome) (= :deferred push)) :notice)]
    (when (and level why)
      (run/emit! level lbl (str (when bad "EXPORT ") (name (or bad :deferred)) ": " why)))
    (not bad)))

;; ------------------------------------------------------------ the schedule

(defonce ^{:private true
           :doc "The wake-up queue of each running export job, by the
  canonical path of its store's root."}
  queues
  (atom {}))

(defn- canonical-root [root]
  (try (.getCanonicalPath (io/file (str root)))
       (catch java.io.IOException _ (str root))))

(defn nudge!
  "Ask the export job of the store at `root` to run soon, after a write
  reached the store. Does nothing when no job exports that store."
  [root]
  (when-let [^LinkedBlockingQueue q (get @queues (canonical-root root))]
    (.offer q :write)))

(def settle-ms
  "How long a nudged job waits before it runs, so the writes of one
  burst land in one commit."
  2000)

(defn start!
  "Run `export!`, a thunk exporting the store at `root` once, on a daemon
  thread: at once, then every `every-ms`, and `settle-ms` after a
  `nudge!`, until `stop?` (tests) says stop. Returns the thread."
  [root every-ms export! & {:keys [stop? settle] :or {stop? (constantly false) settle settle-ms}}]
  (let [q (LinkedBlockingQueue.)
        ^Runnable body (bound-fn []
                         (try
                           (loop []
                             (when-not (stop?)
                               (export!)
                               (when (.poll q (long every-ms) TimeUnit/MILLISECONDS)
                                 (Thread/sleep (long settle))
                                 (.clear q))
                               (recur)))
                           (finally (swap! queues dissoc (canonical-root root)))))
        thread-name (str "tik-export-" (.getName (io/file (str root))))]
    (swap! queues assoc (canonical-root root) q)
    (doto (Thread. body thread-name)
      (.setDaemon true)
      (.start))))

;; ------------------------------------------------------------ in the backend

(defn import-argv
  "The argv that imports `dir` through the admission gate into the store
  a child's environment names, with the backend's own command `self` and
  forwarded properties `props` (tik.self/command)."
  [self props dir]
  (run/run-argv self props nil (fn [_ _] ["import" (str dir) "--verify"]) {}))

(def import-timeout-ms
  "How long one import of the remote's files may take."
  600000)

(defn job-env
  "The run-once! environment of the export job `job` ({:ctx :settings
  :ssh-key}) in a backend that starts itself with `self` and `props`."
  [{:keys [ctx settings ssh-key]} {:keys [self props]}]
  (let [root (:root ctx)
        lbl (str "[" (:name ctx) "/export]")
        git (git-runner root (when ssh-key {:extra-env {"GIT_SSH_COMMAND" (ssh-command ssh-key)}}))
        lock-file (or (bc/lock-file git settings)
                      (io/file root ".git" (:lock settings)))]
    {:git git
     :lock (bc/store-lock lock-file (:lock-timeout settings) nil
                          (bc/flock-program (System/getenv "PATH")))
     :import! (fn [dir]
                (run/run-child! (str lbl " [import]") (import-argv self props dir)
                                (run/child-env {:tik/store ctx}) import-timeout-ms))
     :label lbl}))

(defn start-job!
  "Start the export job `job` in a backend whose run environment is
  `env` (tik.backend/run-env). Returns its thread."
  [{:keys [ctx settings] :as job} env]
  (let [{:keys [label] :as e} (job-env job env)
        root (:root ctx)]
    (start! root (:every-ms settings)
            (fn []
              (try (report! label (run-once! root settings e))
                   (catch Exception x
                     (run/emit! :err label (str "EXPORT failed: " (ex-message x)))))))))
