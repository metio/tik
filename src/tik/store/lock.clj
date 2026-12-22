;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store.lock
  "An exclusive lock on a file, held by this process for as long as a
  thunk runs. It excludes every other process taking the same lock this
  way, and the other threads of this one. The operating system releases
  it when the process ends, however it ends, so a lock file a dead
  process left behind holds nothing. On macOS it also excludes flock(2)
  holders, since there both calls take the same lock; on Linux it does
  not.

  The lock is host-local exclusion between processes sharing one
  directory (ADR 0063). No event, read or derivation depends on it."
  (:import (java.io File IOException)
           (java.nio.channels FileChannel)
           (java.nio.file OpenOption StandardOpenOption)))

(defonce ^{:private true
           :doc "The canonical paths of the lock files a thread of this
  process holds through `locked`. The operating system's lock belongs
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

(defn- lock-failed!
  "Throw :store/lock-failed for `lock-file`, saying why in `kind`."
  [lock-file kind ^Throwable cause]
  (throw (ex-info (str "the lock " lock-file " " kind)
                  {:reason :store/lock-failed :lock (str lock-file) :kind kind}
                  cause)))

(defn locked
  "The value of (thunk) while this process holds an exclusive lock on the
  whole of `lock-file`, or the value of (busy) when the lock is not free
  within `wait-ms` milliseconds. Throws ex-info :store/lock-failed, with
  :lock, :kind (\"cannot be resolved\" or \"cannot be taken\") and the
  cause, when the file cannot be resolved, created or opened, as in a
  directory that does not exist. Never writes, truncates or deletes the lock
  file, since deleting one another process holds open would let two
  holders lock different files. Not reentrant: a thread already holding
  the lock waits for itself."
  [^File lock-file wait-ms busy thunk]
  (let [f (.getAbsoluteFile lock-file)
        path (try (.getCanonicalPath f)
                  (catch IOException e (lock-failed! lock-file "cannot be resolved" e)))
        deadline (+ (System/currentTimeMillis) (long wait-ms))
        acquire (fn []
                  (when (claim! path)
                    (or (try (try-file-lock f)
                             (catch Throwable t
                               (swap! claimed disj path)
                               (lock-failed! lock-file "cannot be taken" t)))
                        (do (swap! claimed disj path) nil))))
        ch (loop []
             (or (acquire)
                 (when (< (System/currentTimeMillis) deadline)
                   (Thread/sleep 50)
                   (recur))))]
    (if ch
      (try (thunk)
           (finally
             (.close ^FileChannel ch)
             (swap! claimed disj path)))
      (busy))))
