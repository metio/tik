;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store-export
  "The git export job of a served store (ADR 0050 part 7, phase 1 of
  part 9): the server owns the git history of the store it serves. On a
  schedule, and shortly after a write through its MCP endpoint, it
  commits the ticket files the store gained and pushes them to a git
  remote, which replaces each agent committing its own ticket under a
  lock. The checkout is the store's own root for a file store, or a
  separate checkout the store of any backend is written into. The
  decisions are pure (tik.export-plan); this namespace runs git, holds
  the checkout's lock and schedules the runs.

  One run, under the lock the checkout's bridges commit under:

  0. Let go what the store let go. A file the export's own unpushed
     commits hold and the served store no longer holds, because its
     maintainer quarantined or removed it, leaves those commits: the
     branch moves back to what the remote last held, the file leaves
     the index, and step 2 commits the rest anew (`retract-step!`).
     Commits the remote received are never rewritten.
  1. Take in and write, for a separate checkout. Every ticket file HEAD
     holds that the served store lacks, which git wrote into the
     checkout past the admission gate (a pull, a reset), is imported
     through the gate first (`take-in-head!`); a file the export
     committed itself or one the store holds in its quarantine is not.
     Then every file of the store the checkout lacks is written into it
     in the file store's layout, with the bytes `tik export` writes
     (`materialize!`). Nothing the checkout holds is replaced.
  2. Commit. The new exportable files of the checkout (`git status`,
     tik.export-plan/new-files), for a separate checkout only those the
     store holds with the same bytes, become one commit, authored by the
     store's actor, with a message naming each ticket and its event
     count. Nothing else is staged, and somebody else's staged change
     stays staged and out of the commit (`git commit --only`). Nothing
     new, no commit.
  3. Push, plainly: never --force or --force-with-lease. Before pushing,
     everything HEAD adds to what the remote last held must add
     exportable files, so the job never pushes a change outside the
     store's ticket files, whoever committed it. What the remote last
     held is the export's own record, a ref below refs/tik-export/ that
     only a push or an intake of the export moves, so a plain `git fetch`
     in the checkout changes nothing the export decides by. A remote
     without the branch held nothing: the first push creates it, and
     everything HEAD holds must then be exportable files. With nothing
     to push, the run fetches the branch once instead, so a store nobody
     writes to still learns that the remote moved.
  4. Take in what the fetch brought. A push the remote refuses because
     it moved is answered by a fetch too, never a rebase of the store's
     checkout. The remote's new commits must descend from what it held
     before (a rewritten remote is refused loudly), and below tickets/ and processes/by-hash/ they
     may only add files the store accepts: the files the store lacks,
     whether or not the checkout holds them, are copied out of the
     remote's tree into a scratch directory, refused unless each is a
     regular file, and imported through the
     admission gate (`tik import --verify`, ADR 0050 part 3) into the
     served store, and written into a separate checkout from there. A
     change anywhere else, such as the maintainer's commit to actors or
     roles.edn, and a file of an event the store holds in its
     quarantine join the branch as the remote has them and are never
     written into the store: trust inputs change through the server,
     never through git. Only once every admitted file is in the
     checkout with the remote's bytes does the branch move: to the
     remote's tip itself when HEAD has no commit of its own, else to a
     merge commit built in a scratch index. The checkout is never
     switched. Then a refused push is tried again.

  A push or fetch that fails for any other reason leaves the store's
  files and its commits as they are; the next run pushes them."
  (:require [briko.fs :as bfs]
            [briko.git :as bgit]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.bridge-commit :as bc]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [call-with-temp-dir]]
            [tik.export-plan :as plan]
            [tik.pipeline-run :as run]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.store.sqlite :as sqlite])
  (:import (java.io File)
           (java.nio.file Files LinkOption)
           (java.util Arrays)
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

;; ------------------------------------------------------------ a store apart from its checkout

(defn source-of
  "The served store at `root`, read-only, as a source the export writes
  into a separate checkout: {:store :root}. A tik.db there is the SQLite
  store, anything else the file store. Archived definitions and their
  signatures live under processes/by-hash/ of `root` for either."
  [root]
  (let [db (io/file (str root) "tik.db")]
    {:root (str root)
     :store (if (.isFile db)
              (sqlite/read-only-store (str db))
              (fstore/file-store (str root)))}))

(defn- definition-file
  "The archived definition or its signature `n` below the root `r`."
  ^File [r n]
  (io/file (str r) "processes" "by-hash" (str n)))

(defn- file-bytes
  "The bytes of `f`, or nil when it is no file."
  ^bytes [^File f]
  (when (.isFile f) (Files/readAllBytes (.toPath f))))

(defn- source-bytes
  "The bytes the source holds under the exportable path `p`, or nil."
  [{:keys [store root]} p]
  (let [[kind & args] (plan/store-file p)
        [t n] args]
    (case kind
      :event (when (store/has-event? store t n) (store/event-bytes store t n))
      :sidecar (store/read-sidecar store t n)
      :blob (store/blob-bytes store t n)
      :definition (file-bytes (definition-file root (first args)))
      :anchor (store/trust-input-bytes store t)
      nil)))

(defn- holds?
  "Whether the source holds the checkout's file at `p` with the same bytes."
  [source checkout p]
  (let [have (source-bytes source p)]
    (boolean (and have (Arrays/equals ^bytes have (file-bytes (io/file (str checkout) p)))))))

(defn- absent-fn
  "Whether the `source` lacks the file under an exportable path, a
  sidecar whose event it lacks included, as a predicate that reads the
  source's inventory once, so judging every
  path of a large tree costs one listing rather than a read per file."
  [{:keys [store root]}]
  (let [inv (store/inventory store)
        anchors (delay (set (store/trust-input-names store)))
        blobs (memoize #(set (store/blob-hashes store %)))]
    (fn [p]
      (let [[kind t n] (plan/store-file p)]
        (case kind
          :event (not (contains? (get-in inv [t :events]) n))
          :sidecar (or (not (contains? (get-in inv [t :sidecars]) n))
                       (not (contains? (get-in inv [t :events]) (store/sidecar-target n))))
          :blob (not (contains? (blobs t) n))
          :definition (not (.isFile (definition-file root t)))
          :anchor (not (contains? @anchors t))
          false)))))

(defn- held-back-fn
  "Whether the exportable path names an event the `source` holds in its
  quarantine, or a sidecar of one: a file the store let go on purpose,
  which the export never takes back."
  [{:keys [store]}]
  (let [held (memoize #(set (store/quarantined-ids store %)))]
    (fn [p]
      (let [[kind t n] (plan/store-file p)]
        (case kind
          :event (contains? (held t) n)
          :sidecar (contains? (held t) (store/sidecar-target n))
          false)))))

(defn- lacks-fn
  "Whether the `source` lacks the file under an exportable path and would
  take it in: absent from its event set, blobs or definitions, and not
  held in its quarantine."
  [source]
  (let [absent? (absent-fn source)
        held? (held-back-fn source)]
    (fn [p] (and (absent? p) (not (held? p))))))

(defn- served
  "The served store as a source: `source` for a separate checkout, else
  the file store whose root is the checkout `root`."
  [root source]
  (or source {:root (str root) :store (fstore/file-store (str root))}))

(defn- write-new-definitions!
  "Copy each archived definition and signature of the source root
  `from` that the checkout `to` lacks. Returns how many."
  [from to]
  (let [names (fn [r] (set (keep #(let [n (.getName ^File %)]
                                    (when (plan/exportable? (str "processes/by-hash/" n)) n))
                                 (.listFiles (definition-file r "")))))
        new (sort (remove (names to) (names from)))]
    (doseq [n new
            :let [dest (definition-file to n)]]
      (io/make-parents dest)
      (bfs/atomic-write! (str dest) (file-bytes (definition-file from n)) {}))
    (count new)))

(defn materialize!
  "Write every file of the `source` that the checkout at `checkout`
  lacks into it, in the file store's layout: events, their signature and
  witness sidecars, blobs, the archived definitions with their
  signatures, and the migration anchors with theirs, without which
  derivation credit finds no anchor in a checkout. Events go through the file store's append, as `tik export`
  writes them, so the two produce the same bytes; each written event is
  checked to hash to its name. A file the checkout already holds is
  never replaced, whatever its bytes. A sidecar whose event the
  checkout does not hold after the events are written is left out and
  named, so one orphaned signature holds back neither its ticket's other
  files nor any other ticket. Returns {:written n :skipped [{:ticket
  :name :event}]}; stops with :failed when the source cannot be read or
  an event does not hash to its name."
  [{:keys [store root] :as _source} checkout]
  (let [dest (fstore/file-store (str checkout))
        have (store/inventory dest)
        n (volatile! 0)
        skipped (volatile! [])]
    (try
      (doseq [[t {:keys [events sidecars]}] (sort-by key (store/inventory store))
              :let [held (get have t)
                    new-events (set (remove (or (:events held) #{}) events))
                    new-sidecars (sort (remove (or (:sidecars held) #{}) sidecars))
                    new-blobs (sort (remove (set (store/blob-hashes dest t)) (store/blob-hashes store t)))]]
        (when (seq new-events)
          (doseq [e (store/events store t)
                  :let [id (:event/id e)]
                  :when (new-events id)]
            (store/append! dest e)
            (let [written (canonical/address-of-bytes (store/event-bytes dest t id))]
              (when (not= id written)
                (stop! :failed (str "the event " id " of " t " was written as " written
                                    "; the checkout's copy is not the store's"))))
            (vswap! n inc)))
        (doseq [s new-sidecars
                :let [target (store/sidecar-target s)]]
          (if (and target (not (store/has-event? dest t target)))
            (vswap! skipped conj {:ticket (str t) :name s :event target})
            (do (store/put-sidecar! dest t s (store/read-sidecar store t s))
                (vswap! n inc))))
        (doseq [b new-blobs]
          (store/put-blob! dest t b (store/blob-bytes store t b))
          (vswap! n inc)))
      (doseq [a (sort (remove (set (store/trust-input-names dest))
                              (filter plan/exportable? (store/trust-input-names store))))]
        (store/put-trust-input! dest a (store/trust-input-bytes store a))
        (vswap! n inc))
      {:written (+ (long @n) (long (write-new-definitions! root checkout)))
       :skipped @skipped}
      (catch clojure.lang.ExceptionInfo e
        (if (::stop (ex-data e))
          (throw e)
          (stop! :failed (str "writing the served store into the checkout failed: " (ex-message e))))))))

;; ------------------------------------------------------------ commit

(defn- commit-step
  "Commit the checkout's new exportable files; with a `source`, only those
  the source holds with the same bytes. Returns {:outcome
  :committed|:nothing :files n :events n :ignored [entries]}."
  [git root cfg source]
  (let [{:keys [add ignored]} (plan/new-files
                               (plan/status-entries
                                (git! git "status" ["status" "--porcelain=v1" "-z" "--no-renames"
                                                    "--untracked-files=all" "--"
                                                    "tickets" "processes/by-hash" "anchors"])))
        {add true foreign false} (if source
                                   (group-by #(holds? source root %) add)
                                   {true add})
        add (vec add)
        base {:ignored (into ignored (map (fn [p] {:xy "??" :path p :foreign true})) foreign)}]
    (if (empty? add)
      (assoc base :outcome :nothing :files 0)
      (with-pathspec-file
        add
        (fn [pf]
          (git! git "add" ["add" (str "--pathspec-from-file=" pf) "--pathspec-file-nul"])
          (git! git "commit" (into (identity-config cfg)
                                   ["commit" "--quiet" "--only"
                                    (str "--pathspec-from-file=" pf) "--pathspec-file-nul"
                                    "--message" (plan/commit-message add)]))
          (assoc base :outcome :committed :files (count add)
                 :events (count (filter plan/event-path? add))))))))

;; ------------------------------------------------------------ the remote

(defn- tracking-ref [{:keys [remote branch]}]
  (str "refs/remotes/" remote "/" branch))

(defn- pushed-ref
  "The export's record of the remote's tip it last pushed or took in.
  Outside refs/remotes/, so no fetch's refspec ever moves it."
  [{:keys [remote branch]}]
  (str "refs/tik-export/" remote "/" branch))

(defn- known-tip
  "What the remote last held as far as the export knows: its own
  record, or, in a checkout the export has never pushed from, the
  remote-tracking ref of whoever set the checkout up. Nil when neither
  exists."
  [git cfg]
  (or (rev git (pushed-ref cfg)) (rev git (tracking-ref cfg))))

(defn- remote-has-branch?
  "Whether the remote holds the branch at all; a freshly created,
  empty repository does not."
  [git {:keys [remote branch]}]
  (let [r (git ["ls-remote" "--exit-code" remote (str "refs/heads/" branch)])]
    (case (long (:exit r))
      0 true
      2 false
      (stop! :failed (why "ls-remote" r)))))

(defn- fetch!
  "Fetch the remote's branch into FETCH_HEAD alone and return its tip.
  --refmap= leaves the remote-tracking ref alone: the export records
  what it took from the remote in its own ref once the intake is done."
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

(defn- check-regular!
  "Stop with :refused unless every one of `paths` below `dir` is a
  regular file. A symlink's target is a file of this host, which the
  import would read and copy into the served store."
  [^File dir paths]
  (when-let [p (first (remove #(Files/isRegularFile (.toPath (io/file dir %))
                                                    (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))
                              paths))]
    (stop! :refused (str p " is not a regular file; the export takes in only regular files"))))

(defn- take-in!
  "Copy the files `paths` of the commit `tip` into a scratch directory
  and import them through the admission gate. Stops with :refused unless
  every one is a regular file and admitted, naming them as `what` and
  the consequence as `outcome`."
  [git import! tip paths what outcome]
  (call-with-temp-dir
   "tik-export"
   (fn [^File dir]
     (with-pathspec-file
       paths
       (fn [pf]
         (git! git "restore" ["--work-tree" (str dir) "restore" (str "--source=" tip) "--worktree"
                              (str "--pathspec-from-file=" pf) "--pathspec-file-nul"])))
     (check-regular! dir paths)
     (check-digests! dir paths)
     (let [r (import! dir)]
       (when-not (zero? (long (:exit r)))
         (stop! :refused (str "the admission gate did not admit everything " what
                              " (tik import --verify exited " (:exit r) "); " outcome)))))))

(defn- set-entries!
  "Make the index `env` names (the checkout's own when nil) hold each of
  the diff entries `kept-out` as the remote's side of the diff has it:
  removed for a deletion, else the remote's blob and mode. Nothing is
  written into the worktree."
  [git kept-out env]
  (doseq [{:keys [status mode blob path]} kept-out]
    (if (= "D" status)
      (git! git "update-index" ["update-index" "--force-remove" "--" path] env)
      (git! git "update-index" ["update-index" "--add" "--cacheinfo" (str mode "," blob "," path)] env))))

(defn- stage!
  "Make the index `env` names (the checkout's own when nil) hold `paths`,
  taken from the checkout's files, and the diff entries `kept-out` as
  the remote has them."
  [git paths kept-out env]
  (when (seq paths)
    (with-pathspec-file
      paths
      #(git! git "add" ["add" (str "--pathspec-from-file=" %) "--pathspec-file-nul"] env)))
  (set-entries! git kept-out env))

(defn- merge-commit!
  "A commit joining the remote's `tip` to `head`, whose tree is `head`'s
  plus the remote's `paths`, taken from the checkout's files, and its
  `kept-out` changes as the remote has them. The tree is built in a
  scratch index; no branch, index or worktree of the checkout changes."
  [git cfg head tip paths kept-out]
  (let [idx (File/createTempFile "tik-export" ".index")
        env {"GIT_INDEX_FILE" (str idx)}]
    (try
      (.delete idx)
      (git! git "read-tree" ["read-tree" head] env)
      (stage! git paths kept-out env)
      (let [tree (git! git "write-tree" ["write-tree"] env)]
        (git! git "commit-tree"
              (into (identity-config cfg)
                    ["commit-tree" tree "-p" head "-p" tip
                     "-m" (plan/merge-message (:remote cfg) (:branch cfg) tip paths kept-out)])))
      (finally (.delete idx)))))

(defn- record-tip!
  "Record `tip` as what the remote holds."
  [git cfg tip]
  (git! git "update-ref" ["update-ref" (pushed-ref cfg) tip]))

(defn- join-tip!
  "Move the branch from `head` to a commit that holds the remote's `tip`:
  the tip itself when `head` is its ancestor, else a merge of the two.
  Servers that share a remote come to rest because one with nothing of
  its own adds no commit. The tip is recorded before the branch moves,
  so a run that dies between the two leaves HEAD behind the record and
  the next run repeats the intake. The remote's `paths` and `kept-out`
  changes are then staged in the checkout's own index. The checkout is
  never switched, so git writes no file of the store: a kept-out change,
  such as the maintainer's commit to actors, joins the branch's history
  and stays out of the store."
  [git cfg head tip paths kept-out]
  (let [c (if (ancestor? git head tip)
            tip
            (merge-commit! git cfg head tip paths kept-out))]
    (record-tip! git cfg tip)
    (git! git "update-ref" ["update-ref" (str "refs/heads/" (:branch cfg)) c head])
    (stage! git paths kept-out nil)))

(defn- reconcile!
  "Fetch the remote's branch, bring its new commits into HEAD and record
  its tip. `refresh!` writes what the import added to the served store
  into the checkout, when the two are apart. With a `source`, a file the
  checkout already holds is imported too when the served store lacks
  it: git may have written it there, past the admission gate. The
  remote's changes outside the store's paths, and its files of events
  the store quarantined, join the branch as the remote has them and
  never reach the store. Returns the number of files taken in."
  [git root cfg {:keys [import! refresh! source]}]
  (let [known (known-tip git cfg)
        tip (fetch! git cfg)
        head (or (rev git "HEAD") (stop! :failed "HEAD names no commit"))]
    (when (and known (not (ancestor? git known tip)))
      (stop! :refused (str "the remote's " (:branch cfg) " no longer holds " (subs known 0 12)
                           ", which this store pushed: its history was rewritten. Nothing was"
                           " merged or pushed; a person must decide which history is the store's")))
    (if (ancestor? git tip head)
      (do (record-tip! git cfg tip)
          0)
      (let [base (git! git "merge-base" ["merge-base" head tip])
            {entries true outside false} (group-by #(plan/store-path? (:path %))
                                                   (diff-entries git base tip))
            _ (when-let [p (plan/only-additions-problem entries)]
                (stop! :refused (str "the remote's new commits hold " p
                                     "; the export takes in only new ticket files. Nothing was merged or pushed")))
            ;; what the store let go on purpose joins the history as the
            ;; remote has it and stays out of the store, like a change
            ;; outside the store's paths
            {held-back true entries false} (group-by #(boolean ((held-back-fn (served root source)) (:path %)))
                                                     entries)
            kept-out (into (vec outside) held-back)
            paths (mapv :path entries)
            want (into {} (map (juxt :path :blob)) entries)
            have (local-blobs git root paths)
            differs (filter #(and (have %) (not= (have %) (want %))) paths)
            _ (when (seq differs)
                (stop! :refused (str "the remote holds other bytes than this store under "
                                     (str/join ", " (take 3 differs)))))
            lacks? (if source (lacks-fn source) (constantly false))
            missing (filterv #(or (nil? (have %)) (lacks? %)) paths)]
        (when (seq missing)
          (take-in! git import! tip missing "the remote holds" "nothing was merged or pushed")
          (when refresh! (refresh!)))
        (let [have (local-blobs git root paths)
              short (remove #(= (have %) (want %)) paths)]
          (when (seq short)
            (stop! :refused (str "after the import the store still lacks the remote's "
                                 (str/join ", " (take 3 short)) "; nothing was merged or pushed"))))
        (join-tip! git cfg head tip paths kept-out)
        (count missing)))))

(defn- head-files
  "Every path HEAD holds, as entries adding it to an empty tree."
  [git]
  (into []
        (comp (remove str/blank?) (map (fn [p] {:status "A" :path p})))
        (str/split (git! git "ls-tree" ["ls-tree" "-r" "-z" "--full-tree" "--name-only" "HEAD"])
                   #"\u0000")))

(defn- push-guard!
  "Stop with :refused unless everything HEAD adds to `known`, the
  remote's tip as the export knows it, adds exportable files. The diff
  starts at their merge base, so commits the remote holds and HEAD does
  not yet are no part of what the push sends. A nil `known` is a remote
  without the branch: then every file HEAD holds is pushed."
  [git cfg known]
  (let [entries (if known
                  (diff-entries git (git! git "merge-base" ["merge-base" known "HEAD"]) "HEAD")
                  (head-files git))]
    (when-let [p (plan/only-additions-problem entries)]
      (stop! :refused (str "the branch holds " p "; the export pushes only new ticket files"
                           (when-not known
                             (str " and the remote has no " (:branch cfg) " yet")))))))

(def max-attempts
  "Pushes one run tries: the first, and one after each merge of a remote
  that moved meanwhile."
  3)

(defn- push-step
  "Push HEAD to the remote's branch, taking the remote's new commits in
  when it refuses. With nothing to push, fetch once instead, since no
  refused push can tell that the remote moved. Returns {:push
  :none|:pushed :taken n}."
  [git root cfg intake]
  (loop [attempt 1 taken 0]
    (let [known (known-tip git cfg)
          head (rev git "HEAD")]
      (cond
        (nil? head)
        {:push :none :taken taken}

        ;; `attempt` grows only after a fetch, so an idle run fetches once
        (and known (ancestor? git head known))
        (if (= 1 attempt)
          (recur (inc attempt) (long (reconcile! git root cfg intake)))
          {:push :none :taken taken})

        (and (nil? known) (remote-has-branch? git cfg))
        ;; never pushed from here: learn what the remote holds first
        (if (< attempt max-attempts)
          (recur (inc attempt) (+ taken (long (reconcile! git root cfg intake))))
          (stop! :failed (str "the remote's " (:branch cfg) " could not be read")))

        :else
        (do
          (push-guard! git cfg known)
          (let [r (git ["push" "--quiet" "--porcelain" (:remote cfg)
                        (str "HEAD:refs/heads/" (:branch cfg))])]
            (cond
              (ok? r)
              (do (record-tip! git cfg head)
                  {:push :pushed :taken taken})

              (and (plan/push-rejected? (str (:out r) (:err r))) (< attempt max-attempts))
              (recur (inc attempt) (+ taken (long (reconcile! git root cfg intake))))

              :else
              (stop! :failed (why "push" r)))))))))

;; ------------------------------------------------------------ one run

(defn- head-store-paths
  "Every exportable path HEAD holds."
  [git]
  (into []
        (filter plan/exportable?)
        (plan/nul-fields (git! git "ls-tree" ["ls-tree" "-r" "-z" "--name-only" "HEAD"
                                              "--" "tickets" "processes/by-hash"]))))

(defn- own-unpushed-paths
  "The exportable paths that commits of HEAD add which neither the
  export's record of the remote nor the remote-tracking ref reaches,
  merges left out: the files this checkout committed itself and has not
  pushed. Git never wrote them past the admission gate; they came from
  the served store."
  [git cfg]
  (let [nots (filterv some? [(rev git (pushed-ref cfg)) (rev git (tracking-ref cfg))])]
    (if (rev git "HEAD")
      (into #{} (filter plan/exportable?)
            (plan/nul-fields
             (git! git "log" (-> ["log" "--no-merges" "--diff-filter=A" "--name-only" "-z" "--format=" "HEAD"]
                                 (into (when (seq nots) (cons "--not" nots)))
                                 (into ["--" "tickets" "processes/by-hash"])))))
      #{})))

(defn- retract-step!
  "Take out of the export's own unpushed commits every file the served
  store no longer holds, so a file the store let go, whether moved into
  its quarantine or removed by its maintainer, is neither taken back nor
  pushed. The branch moves back to what the remote last held without
  touching the index, the files the store let go leave the index (and a
  separate checkout's worktree), and the commit step commits what stays
  anew. Only commits the remote never received are rewritten. Returns
  the number of files taken out."
  [git root cfg source]
  (let [known (known-tip git cfg)
        head (rev git "HEAD")]
    (if-not (and known head (not= known head) (ancestor? git known head))
      0
      (let [gone (vec (sort (filter (absent-fn (served root source)) (own-unpushed-paths git cfg))))]
        (if (empty? gone)
          0
          (do (git! git "update-ref" ["update-ref" (str "refs/heads/" (:branch cfg)) known head])
              (with-pathspec-file
                gone
                #(git! git "rm" ["rm" "--cached" "--quiet" "--ignore-unmatch"
                                 (str "--pathspec-from-file=" %) "--pathspec-file-nul"]))
              (when source
                (doseq [p gone] (io/delete-file (io/file (str root) p) true)))
              (count gone)))))))

(defn- take-in-head!
  "Import through the admission gate each file HEAD holds that the served
  `source` lacks. A separate checkout gains such files when git writes
  them, by a pull or a reset somebody ran in it, and the store never
  sees them otherwise: later events of the same tickets would then be
  refused when the remote brings them, and every push after that with
  them. A refusal here does not stop the run, since these files are the
  remote's already and the store's own new files still go out. A file the
  export committed itself came from the store and is never taken back,
  nor is one the store holds in its quarantine. Returns {:head-taken n}
  with :head-refused, the reason, when the gate held some back."
  [git cfg import! source]
  (let [own (own-unpushed-paths git cfg)
        lacks? (lacks-fn source)
        paths (when (rev git "HEAD")
                (filterv #(and (not (own %)) (lacks? %)) (head-store-paths git)))]
    (if (empty? paths)
      {:head-taken 0}
      (let [r (try (take-in! git import! "HEAD" paths "HEAD holds"
                             "those files stay out of the served store")
                   nil
                   (catch clojure.lang.ExceptionInfo e
                     (if (::stop (ex-data e)) (ex-message e) (throw e))))]
        (cond-> {:head-taken (count (remove (lacks-fn source) paths))}
          r (assoc :head-refused r))))))

(defn- locked-run
  "Everything that runs under the lock."
  [git root cfg {:keys [source] :as intake}]
  (let [b (git ["symbolic-ref" "--quiet" "--short" "HEAD"])
        branch (str/trim (str (:out b)))]
    (if (not= branch (:branch cfg))
      {:outcome :deferred
       :why (str "the checkout is on " (if (ok? b) branch "a detached HEAD")
                 ", not on " (:branch cfg) "; not exporting")}
      (let [retracted (retract-step! git root cfg source)
            head (when source (take-in-head! git cfg (:import! intake) source))
            {:keys [written skipped]} (if source (materialize! source root) {:written 0})
            c (merge (cond-> (assoc (commit-step git root cfg source) :written written :retracted retracted)
                       (seq skipped) (assoc :skipped skipped))
                     head)]
        (try
          (cond-> c
            (:push cfg) (merge (push-step git root cfg intake)))
          (catch clojure.lang.ExceptionInfo e
            (if-let [o (::stop (ex-data e))]
              (assoc c :push o :why (ex-message e))
              (throw e))))))))

(defn run-once!
  "Run the export of the checkout at `root` once, with the settings
  `cfg` (tik.export-plan/settings). `env` holds :git (a `git-runner`),
  :lock (a lock function, tik.bridge-commit/store-lock), :import! (a
  function of a directory that imports it through the admission gate
  into the served store and returns {:exit n}) and, when the served
  store is not the checkout itself, :source (`source-of` the served
  store), whose files are written into the checkout first, after each
  file HEAD holds and the served store lacks is imported. Never throws
  for a git, lock or admission failure; returns {:outcome
  :committed|:nothing|:deferred|:refused|:failed :written n :retracted n
  :files n :events n :push :none|:pushed|:refused|:failed|:deferred :taken n
  :head-taken n :head-refused … :skipped [{:ticket :name :event}] :why …
  :ignored [entries]}."
  [root cfg {:keys [git lock import! source]}]
  (try
    (let [intake {:import! import!
                  :source source
                  :refresh! (when source #(materialize! source root))}
          r (lock #(locked-run git root cfg intake))]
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
  :warning, as is each sidecar left out because the checkout lacks its
  event. Returns true when the run neither failed nor refused."
  [lbl {:keys [outcome files events push taken why ignored head-taken head-refused retracted skipped]}]
  (doseq [{:keys [ticket name event]} skipped]
    (run/emit! :warning lbl (str "left out, the sidecar " name " of " ticket
                                 " names the event " event " the ticket does not hold")))
  (doseq [{:keys [xy path foreign]} (take 10 ignored)]
    (run/emit! :warning lbl (str (if foreign
                                   "left alone, not a file the served store holds: "
                                   "left alone, not a new ticket file: ")
                                 xy " " path)))
  (when (= :committed outcome)
    (run/emit! :info lbl (str "committed " files " file(s), " events " event(s)")))
  (when (and retracted (pos? (long retracted)))
    (run/emit! :info lbl (str "took " retracted " file(s) the served store no longer holds out of unpushed commits")))
  (when (and taken (pos? (long taken)))
    (run/emit! :info lbl (str "took in " taken " file(s) from the remote through the admission gate")))
  (when (and head-taken (pos? (long head-taken)))
    (run/emit! :info lbl (str "took in " head-taken " file(s) git wrote into the checkout through the admission gate")))
  (when head-refused
    (run/emit! :err lbl (str "EXPORT refused: " head-refused)))
  (when (= :pushed push) (run/emit! :info lbl "pushed"))
  (let [bad (or (#{:refused :failed} outcome) (#{:refused :failed} push) (when head-refused :refused))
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
  :ssh-key :checkout}) in a backend that starts itself with `self` and
  `props`. Git runs in the job's :checkout when it names one, which the
  served store is then written into, else in the store's own root."
  [{:keys [ctx settings ssh-key checkout]} {:keys [self props]}]
  (let [root (or checkout (:root ctx))
        lbl (str "[" (:name ctx) "/export]")
        git (git-runner root (when ssh-key {:extra-env {"GIT_SSH_COMMAND" (ssh-command ssh-key)}}))
        lock-file (or (bc/lock-file git settings)
                      (io/file root ".git" (:lock settings)))]
    {:git git
     :checkout root
     :source (when checkout (source-of (:root ctx)))
     :lock (bc/store-lock lock-file (:lock-timeout settings) nil
                          (bc/flock-program (System/getenv "PATH")))
     :import! (fn [dir]
                (run/run-child! (str lbl " [import]") (import-argv self props dir)
                                (run/child-env {:tik/store ctx}) import-timeout-ms))
     :label lbl}))

(defn start-job!
  "Start the export job `job` in a backend whose run environment is
  `env` (tik.backend/run-env). Returns its thread, which a write to the
  served store nudges."
  [{:keys [ctx settings] :as job} env]
  (let [{:keys [label checkout] :as e} (job-env job env)]
    (start! (:root ctx) (:every-ms settings)
            (fn []
              (try (report! label (run-once! checkout settings e))
                   (catch Exception x
                     (run/emit! :err label (str "EXPORT failed: " (ex-message x)))))))))
