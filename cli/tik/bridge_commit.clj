;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bridge-commit
  "A polling bridge commits the files it wrote to a git-backed file store
  and, when asked, pushes them (ADR 0049). The decisions are pure
  (tik.commit-plan); this namespace records the writes, keeps the pending
  list, holds the store's lock and runs git.

  The bridge sees its own writes through `recording-store`, a store that
  passes every call to the real one and notes each event, sidecar and
  pinned definition it was asked to write. Those paths, and the ones an
  earlier run could not commit, are the only paths a commit names: a
  file somebody else left in the working tree is never staged, and
  somebody else's staged change stays staged and out of the commit
  (`git commit --only`).

  Everything runs under the store's lock on a file in the git directory,
  the one the store's own scripts take, so a bridge never races an
  agent's commit, fetch or rebase. Where the `flock` program exists the
  lock is an flock(2) held by a child that ends with tik; elsewhere, as
  on macOS, it is an exclusive file lock this process holds itself
  (`store-lock`). Either lock ends with tik, however it ends. A lock that
  is not free within the timeout, a branch other than the configured one, or a working tree
  with tracked changes defers the step and loses nothing: the files stay
  on disk, their paths stay pending, and a commit that could not be
  pushed waits on the branch for the next run."
  (:require [briko.git :as bgit]
            [briko.process :as proc]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.bridge-cursor :as cursor]
            [tik.commit-plan :as plan]
            [tik.store.protocol :as store])
  (:import (java.io File IOException)
           (java.lang ProcessHandle)
           (java.nio.channels FileChannel)
           (java.nio.file OpenOption StandardOpenOption)))

;; ------------------------------------------------------------ recording

(defn recording-store
  "[store writes]: a store that passes every call to `s` and conjoins to
  the atom `writes` each write it passes on, as tik.commit-plan/write-path
  reads them: [:event ticket id], [:sidecar ticket name], and [:archive
  hash] for the definition a ticket/create event pins. Blobs pass
  through unrecorded, since the commit plan has no path for them."
  [s]
  (let [writes (atom [])]
    [(reify store/EventStore
       (append! [_ event]
         (let [r (store/append! s event)
               t (str (:event/ticket event))]
           (swap! writes conj [:event t (str (:event/id event))])
           (when (= :ticket/create (:event/type event))
             (when-let [h (get-in event [:event/body :ticket/process-hash])]
               (swap! writes conj [:archive (str h)])))
           r))
       (events [_ ticket-id] (store/events s ticket-id))
       (ticket-ids [_] (store/ticket-ids s))
       (has-event? [_ ticket-id event-id] (store/has-event? s ticket-id event-id))
       (event-bytes [_ ticket-id event-id] (store/event-bytes s ticket-id event-id))
       (put-sidecar! [_ ticket-id name bytes]
         (let [r (store/put-sidecar! s ticket-id name bytes)]
           (swap! writes conj [:sidecar (str ticket-id) (str name)])
           r))
       (sidecar-names [_ ticket-id] (store/sidecar-names s ticket-id))
       (read-sidecar [_ ticket-id name] (store/read-sidecar s ticket-id name))

       store/BlobStore
       (put-blob! [_ ticket-id hash bytes] (store/put-blob! s ticket-id hash bytes))
       (blob-bytes [_ ticket-id hash] (store/blob-bytes s ticket-id hash))
       (blob-hashes [_ ticket-id] (store/blob-hashes s ticket-id))
       (delete-blob! [_ ticket-id hash] (store/delete-blob! s ticket-id hash))

       store/Backing
       ;; the admission gate reads the quarantine of the store underneath
       (backing-store [_] (store/backing-store s)))
     writes]))

(defn written-paths
  "The store paths of the recorded `writes`, distinct, in the order written."
  [writes]
  (vec (distinct (keep plan/write-path writes))))

;; ------------------------------------------------------------ pending

(defn pending-file
  "Where the pending paths of the store at `root` are kept: beside the
  bridge cursors, outside the store (tik.bridge-cursor)."
  ^File [root]
  (cursor/cursor-file root "commit"))

(defn read-pending
  "The pending paths kept in `f`; none when it is missing or unreadable.
  The paths are checked again by tik.commit-plan/plan before use."
  [^File f]
  (let [c (cursor/read-cursor f "committing only this run's writes")]
    (if (and (= 1 (:tik/commit-pending c)) (vector? (:paths c)))
      (filterv string? (:paths c))
      [])))

(defn write-pending!
  "Keep `paths` as the pending paths in `f`; an empty list removes the file."
  [^File f paths]
  (if (seq paths)
    (cursor/write-cursor! f {:tik/commit-pending 1 :paths (vec paths)})
    (when (.exists f) (.delete f))))

;; ------------------------------------------------------------ the lock

(defn- unavailable!
  "Throw the refusal `publish!` turns into a deferred commit. `cause` is
  ::held when another holder kept the lock for the whole wait, and
  ::unusable when the lock cannot be taken on this host at all."
  [cause why]
  (throw (ex-info "lock unavailable" {::unavailable why ::cause cause})))

(def ^:private holder-script
  "The command flock runs while it holds the lock: it prints `locked`, then
  waits as long as the process whose pid is its first argument lives. That
  pid is this process, never $PPID, which is flock. So the lock ends
  within about two seconds of this process ending, however it ends, a
  SIGKILL among them, and at once when the holder is closed."
  "echo locked; while kill -0 \"$1\" 2>/dev/null; do sleep 1; done")

(defn flock-lock
  "A lock function over the file `lock-file`, held as flock(2) by the
  `flock` program for as long as the thunk it is given runs, so it
  excludes the store's shell scripts, which take the same lock with
  `flock`. A JVM file lock would not: on Linux it is an fcntl lock, which
  flock(2) does not see. Returns the thunk's value, or
  {::unavailable reason} when the lock is not free within `timeout-s`
  seconds or `program`, the flock program, cannot run. The holder is a
  child process that watches this one (`holder-script`): closing it
  releases the lock at once, and this process ending, however it ends,
  releases it within about two seconds."
  [^File lock-file timeout-s runner program]
  (fn [thunk]
    (let [h (proc/start [program "--exclusive" "--timeout" (str timeout-s) (str lock-file)
                         "sh" "-c" holder-script "sh" (str (.pid (ProcessHandle/current)))]
                        (cond-> {} runner (assoc :runner runner)))]
      (try
        (proc/wait-ready h {:pattern #"locked" :timeout-ms (* 1000 (+ 10 (long timeout-s)))
                            :settle-ms 0})
        (catch Exception e
          (proc/close h)
          (unavailable! ::held (str "the lock " lock-file " was not free within "
                             timeout-s " s (" (ex-message e) ")"))))
      (try (thunk) (finally (proc/close h))))))

(defonce ^{:private true
           :doc "The canonical paths of the lock files a thread of this
  process holds through `file-lock`. The operating system's lock belongs
  to the process, and the JVM refuses a second lock on a file the
  process already holds, so threads take turns here first."}
  claimed
  (atom #{}))

(defn- claim!
  "Whether this call claimed `path` for its thread; false while another
  thread of the process holds it."
  [path]
  (let [[before _] (swap-vals! claimed conj path)]
    (not (contains? before path))))

(defn- try-file-lock
  "An open channel on `f` holding an exclusive lock over the whole file,
  or nil when another process holds a lock on it. Closing the channel
  releases the lock, and so does this process ending, however it ends.
  Creates `f` when it is missing; its contents are never touched."
  ^FileChannel [^File f]
  (let [ch (FileChannel/open (.toPath f)
                             ^"[Ljava.nio.file.OpenOption;"
                             (into-array OpenOption [StandardOpenOption/CREATE
                                                     StandardOpenOption/WRITE]))]
    (try
      (if (.tryLock ch)
        ch
        (do (.close ch) nil))
      (catch Throwable t
        (.close ch)
        (throw t)))))

(defn file-lock
  "A lock function over the file `lock-file`, held by this process as an
  exclusive lock on the whole file for as long as the thunk it is given
  runs, so it excludes every other process taking the same lock this
  way, and the threads of this one. The operating system releases it
  when this process ends, however it ends, so a lock file left behind
  by a process that died holds nothing. On macOS it also excludes
  flock(2) holders, since there both calls take the same lock; on Linux
  it does not, which is why `store-lock` prefers `flock-lock` where the
  `flock` program exists. Returns the thunk's value, or
  {::unavailable reason} when the lock is not free within `timeout-s`
  seconds or the file cannot be opened."
  [^File lock-file timeout-s]
  (fn [thunk]
    (let [f (.getAbsoluteFile lock-file)
          path (try (.getCanonicalPath f)
                    (catch IOException e
                      (unavailable! ::unusable (str "the lock " lock-file " cannot be resolved ("
                                         (ex-message e) ")"))))
          deadline (+ (System/currentTimeMillis) (* 1000 (long timeout-s)))
          acquire (fn []
                    (when (claim! path)
                      (or (try (try-file-lock f)
                               (catch Throwable t
                                 (swap! claimed disj path)
                                 (unavailable! ::unusable (str "the lock " lock-file " cannot be taken ("
                                                    (or (ex-message t) (.getName (class t))) ")"))))
                          (do (swap! claimed disj path) nil))))
          ch (loop []
               (or (acquire)
                   (if (< (System/currentTimeMillis) deadline)
                     (do (Thread/sleep 50) (recur))
                     (unavailable! ::held (str "the lock " lock-file " was not free within "
                                        timeout-s " s")))))]
      (try (thunk)
           (finally
             (.close ^FileChannel ch)
             (swap! claimed disj path))))))

(defn flock-program
  "The `flock` program on the search path `path` (a PATH value), or nil
  when none of its directories holds one, as on macOS."
  [path]
  (some (fn [dir]
          (let [f (io/file dir "flock")]
            (when (and (.isFile f) (.canExecute f))
              (str f))))
        (remove str/blank? (str/split (str path) (re-pattern File/pathSeparator)))))

(defn store-lock
  "The lock function over the store's lock file `lock-file`: `flock-lock`
  when `flock`, the flock program `flock-program` found, is set, so the
  store's shell scripts are excluded on Linux, and `file-lock` when it
  is nil. `flock-lock` runs the program `flock` names, through
  `runner`, the briko.process Runner."
  [^File lock-file timeout-s runner flock]
  (if flock
    (flock-lock lock-file timeout-s runner flock)
    (file-lock lock-file timeout-s)))

(defn- with-lock
  "The value of `thunk` under `lock`, or {::unavailable reason}."
  [lock thunk]
  (try (lock thunk)
       (catch clojure.lang.ExceptionInfo e
         (if-let [why (::unavailable (ex-data e))]
           {::unavailable why}
           (throw e)))))

;; ------------------------------------------------------------ git

(defn git-runner
  "A function running git in the store at `root` with an argument
  vector and returning briko.git's result map: pathspecs literal, paths
  printed unquoted, two minutes per call, never a prompt. `opts` are
  briko.git options, :runner and :extra-env among them."
  [root opts]
  (fn [args]
    (bgit/git (into ["-C" (str root) "--literal-pathspecs" "-c" "core.quotepath=off"] args)
              (merge {:timeout-ms 120000} opts))))

(defn- ok?
  "Whether a git result exited 0."
  [r]
  (zero? (long (:exit r))))

(defn- why
  "One line naming a failed git call."
  [what r]
  (str "git " what " failed with exit " (:exit r) ": "
       (str/trim (last (str/split-lines (str (if (str/blank? (:err r)) (:out r) (:err r)) " "))))))

(defn- commit-step
  "Stage and commit the existing paths among `paths`, under the lock.
  Returns {:outcome :committed|:nothing|:failed :files n :why}."
  [git source paths]
  (if (empty? paths)
    {:outcome :nothing :files 0}
    (let [add (git (into ["add" "--"] paths))]
      (if-not (ok? add)
        {:outcome :failed :why (why "add" add)}
        (let [diff (git (into ["diff" "--cached" "--name-only" "--relative" "-z" "--"] paths))
              staged (vec (sort (filter (set paths) (plan/nul-separated (:out diff)))))]
          (cond
            (not (ok? diff)) {:outcome :failed :why (why "diff" diff)}
            ;; every path is committed already, by somebody else
            (empty? staged) {:outcome :committed :files 0}
            :else
            (let [c (git (into ["commit" "--quiet" "--signoff" "--only"
                                "--message" (plan/commit-message source staged) "--"]
                               staged))]
              (if (ok? c)
                {:outcome :committed :files (count staged)}
                {:outcome :failed :why (why "commit" c)}))))))))

(defn- push-step
  "Bring the branch up to date with the remote and push it, when it holds
  commits the remote does not. Returns {:push :none|:pushed|:deferred|
  :failed :why}."
  [git {:keys [remote branch]}]
  (let [upstream (str remote "/" branch)
        ahead (git ["rev-list" "--count" (str upstream "..HEAD")])
        n (when (ok? ahead) (plan/ahead-count (:out ahead)))]
    (if (and (some? n) (zero? (long n)))
      {:push :none}
      (let [dirty (git ["status" "--porcelain" "--untracked-files=no" "-z"])]
        (cond
          (not (ok? dirty)) {:push :failed :why (why "status" dirty)}
          (seq (plan/nul-separated (:out dirty)))
          {:push :deferred
           :why "the working tree has tracked changes that are not the bridge's; not rebasing"}
          :else
          (let [fetch (git ["fetch" "--quiet" remote branch])]
            (if-not (ok? fetch)
              {:push :failed :why (why "fetch" fetch)}
              (let [rebase (git ["rebase" "--quiet" upstream])]
                (if-not (ok? rebase)
                  (do (git ["rebase" "--abort"])
                      {:push :failed :why (why "rebase" rebase)})
                  (let [push (git ["push" "--quiet" remote (str "HEAD:" branch)])]
                    (if (ok? push)
                      {:push :pushed}
                      {:push :failed :why (why "push" push)})))))))))))

(defn- locked-steps
  "Everything that runs under the lock: check the branch, commit, push."
  [git source cfg paths]
  (let [b (git ["symbolic-ref" "--quiet" "--short" "HEAD"])
        branch (str/trim (str (:out b)))]
    (if (not= branch (:branch cfg))
      {:outcome :deferred
       :why (str "the store is on " (if (ok? b) branch "a detached HEAD")
                 ", not on " (:branch cfg) "; not committing")}
      (let [c (commit-step git source paths)]
        (cond-> c
          (and (:push cfg) (not= :failed (:outcome c))) (merge (push-step git cfg)))))))

(defn publish!
  "Commit what this run of the bridge `source` wrote to the store at
  `root`, and push when the :git settings `cfg` (tik.commit-plan/config)
  ask for it. `env` holds :writes (the recorded writes), :git (a
  git-runner), :lock (a lock function, see `store-lock`) and
  :pending-file. Never throws for a git or lock failure; returns
  {:outcome :committed|:nothing|:deferred|:failed :files n :push … :why
  :invalid [paths]}, which the caller reports.

  Paths that no longer exist are dropped: a path names a write this run
  or an earlier one made, and a file that is gone has nothing left to
  commit."
  [root source cfg {:keys [writes git lock pending-file]}]
  (let [p (plan/plan (read-pending pending-file) (written-paths writes) (:max-paths cfg))
        exists? #(.isFile (io/file (str root) %))
        p (-> p
              (update :commit #(filterv exists? %))
              (update :later #(filterv exists? %)))
        result (if (and (empty? (:commit p)) (not (:push cfg)))
                 {:outcome :nothing :files 0}
                 (let [r (with-lock lock #(locked-steps git source cfg (:commit p)))]
                   (if-let [w (::unavailable r)]
                     {:outcome :deferred :why w}
                     r)))]
    (write-pending! pending-file (plan/still-pending p (:outcome result)))
    (cond-> result
      (seq (:invalid p)) (assoc :invalid (:invalid p))
      (seq (:later p)) (assoc :later (count (:later p))))))

(defn lock-file
  "The lock file `cfg` names inside the git directory of the repository
  holding `root`, or nil when `root` lies in no git repository."
  ^File [git cfg]
  (let [r (git ["rev-parse" "--path-format=absolute" "--git-common-dir"])]
    (when (ok? r)
      (io/file (str/trim (:out r)) (:lock cfg)))))

(defn report
  "Print the outcome of `publish!` for the bridge `source` and return the
  tally it adds: :git-committed (files), :git-pushed, :git-deferred, and
  :error for a failed commit or push."
  [source {:keys [outcome files push why invalid later]}]
  (doseq [p invalid]
    (binding [*out* *err*]
      (println (str "git: dropped a pending path that is not a bridge write: " (pr-str p)))))
  (when (and later (pos? (long later)))
    (println (str "git: " later " file(s) over :max-paths left for the next run")))
  (let [line (fn [& parts] (println (apply str "git: " parts)))]
    (case outcome
      :committed (when (pos? (long (or files 0))) (line "committed " files " file(s) of bridge " source))
      :deferred (line "commit deferred: " why)
      :failed (binding [*out* *err*] (line "commit failed, the files stay pending: " why))
      nil)
    (case push
      :pushed (line "pushed")
      :deferred (line "push deferred: " why)
      :failed (binding [*out* *err*] (line "push failed, the commit waits for the next run: " why))
      nil)
    (cond-> {}
      (and (= :committed outcome) (pos? (long (or files 0)))) (assoc :git-committed files)
      (= :pushed push) (assoc :git-pushed 1)
      (or (= :deferred outcome) (= :deferred push)) (assoc :git-deferred 1)
      (or (= :failed outcome) (= :failed push)) (assoc :error 1))))
