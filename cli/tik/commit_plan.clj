;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.commit-plan
  "The pure half of a bridge committing what it wrote to a git-backed
  file store (ADR 0049): which files a commit may name, the message that
  names their tickets, which of them stay pending for the next run, and
  the settings of a bridge config's :git block. tik.bridge-commit runs
  git and holds the lock; nothing here reads a file, a clock or a
  process.

  A bridge commits only the files it wrote itself, as the store paths
  the file backend gives them: an event, a signature or witness sidecar
  beside it, and the archived definition a ticket it created pins. Every
  path is checked against the exact shapes those files have, so neither a
  tampered pending list nor an odd ticket id can make a commit name
  anything else."
  (:require [clojure.string :as str]))

(def defaults
  "The settings a :git block leaves out. 120 s is the wait the store's
  own scripts give the same lock; 2000 paths keep one commit's argument
  list near 220 KB, well inside the kernel's limit, and the rest stays
  pending for the next run."
  {:push false
   :remote "origin"
   :branch "main"
   :lock "tik-bridge.lock"
   :lock-timeout 120
   :max-paths 2000})

(def ^:private ref-name-re
  "A remote or branch name a :git block may give: what git accepts for
  the names the store's scripts use, without a leading dash (which git
  would read as an option) and without `..`."
  #"[A-Za-z0-9_][A-Za-z0-9._/-]{0,99}")

(def ^:private lock-name-re
  "A lock file name, which lives directly in the repository's git
  directory."
  #"[A-Za-z0-9_][A-Za-z0-9._-]{0,99}")

(defn- refuse!
  "Throw the config refusal `msg`."
  [msg]
  (throw (ex-info msg {:reason :git/config})))

(defn config
  "The settings of the :git block of the bridge config `cfg`, defaults
  filled in, or nil when the config has none: committing is opt-in, so a
  store without git or without a remote keeps working as before. Throws
  ex-info {:reason :git/config} for a block that is not a map, a :push
  that is not a boolean, a :remote or :branch that is not a plain ref
  name, a :lock that is not a plain file name, and a :lock-timeout or
  :max-paths that is not a positive integer within bounds."
  [cfg]
  (when (contains? cfg :git)
    (let [g (:git cfg)]
      (when-not (map? g)
        (refuse! ":git must be a map, e.g. {:push true}"))
      (when-let [unknown (seq (remove (set (keys defaults)) (keys g)))]
        (refuse! (str ":git does not know " (str/join ", " (map pr-str unknown))
                      "; it takes " (str/join ", " (map pr-str (sort (keys defaults)))))))
      (let [c (merge defaults g)]
        (when-not (boolean? (:push c))
          (refuse! ":git :push must be true or false"))
        (doseq [k [:remote :branch]
                :let [v (get c k)]]
          (when-not (and (string? v) (re-matches ref-name-re v) (not (str/includes? v "..")))
            (refuse! (str ":git " k " must be a plain name such as \"origin\" or \"main\", not "
                          (pr-str v)))))
        (when-not (and (string? (:lock c)) (re-matches lock-name-re (:lock c))
                       (not (str/includes? (:lock c) "..")))
          (refuse! (str ":git :lock must be a file name in the git directory, not "
                        (pr-str (:lock c)))))
        (when-not (and (int? (:lock-timeout c)) (<= 1 (long (:lock-timeout c)) 600))
          (refuse! ":git :lock-timeout must be a number of seconds from 1 to 600"))
        (when-not (and (int? (:max-paths c)) (<= 1 (long (:max-paths c)) 10000))
          (refuse! ":git :max-paths must be a whole number from 1 to 10000"))
        c))))

;; ------------------------------------------------------------ paths

(def ^:private ticket-re #"[0-9A-Za-z][0-9A-Za-z-]{0,99}")
(def ^:private event-id-re #"sha256-[0-9a-f]{64}")

(def ^:private path-re
  "Every path a bridge commit may name, relative to the store root: an
  event, a sidecar of one (signature, post-quantum signature, witness),
  or an archived process definition."
  #"tickets/([0-9A-Za-z][0-9A-Za-z-]{0,99})/events/sha256-[0-9a-f]{64}(\.edn|\.(csig|sig|pqsig|witness|pqwitness|cwitness)\.[0-9A-Za-z_-]{1,100})|processes/by-hash/sha256-[0-9a-f]{64}\.edn")

(defn committable?
  "Whether `p` is a store path a bridge commit may name."
  [p]
  (and (string? p) (some? (re-matches path-re p))))

(defn ticket-of
  "The ticket id a committable path belongs to, nil for an archived
  definition."
  [p]
  (second (re-matches path-re p)))

(defn write-path
  "The store path of one write a recording store saw, or nil when the
  write does not have the shape of one: [:event ticket event-id],
  [:sidecar ticket name] or [:archive process-hash]."
  [[kind a b]]
  (let [p (case kind
            :event (when (and (re-matches ticket-re (str a)) (re-matches event-id-re (str b)))
                     (str "tickets/" a "/events/" b ".edn"))
            :sidecar (when (re-matches ticket-re (str a))
                       (str "tickets/" a "/events/" b))
            :archive (when (re-matches event-id-re (str a))
                       (str "processes/by-hash/" a ".edn"))
            nil)]
    (when (committable? p) p)))

(defn plan
  "What one run commits: the committable paths among `pending` (left by
  earlier runs) and `written` (this run's writes), distinct and sorted,
  at most `max-paths` in :commit and the rest in :later. Paths that are
  not committable go to :invalid, to be reported and forgotten."
  [pending written max-paths]
  (let [all (distinct (concat pending written))
        ok (vec (sort (filter committable? all)))]
    {:commit (vec (take max-paths ok))
     :later (vec (drop max-paths ok))
     :invalid (vec (remove committable? all))}))

(defn still-pending
  "The paths the next run must try again after this run's `outcome`:
  :committed (the commit holds :commit, so only :later stays) or anything
  else (nothing was committed, so all of :commit and :later stay). A push
  that fails after a commit keeps nothing pending: the commit itself
  waits on the branch, and the next run pushes it."
  [{:keys [commit later]} outcome]
  (if (= :committed outcome) later (vec (concat commit later))))

;; ------------------------------------------------------------ message

(def ^:private max-listed 50)

(defn commit-message
  "The commit message for `paths` written by the bridge `source`: a
  subject counting the files and naming up to three tickets by their
  short id, and a body listing every ticket's full id (at most 50, then a
  count). The sign-off trailer is git's, from --signoff."
  [source paths]
  (let [tickets (vec (sort (distinct (keep ticket-of paths))))
        short (map #(subs % 0 (min 8 (count %))) tickets)
        subject (str "bridge " source ": record " (count paths) " file(s)"
                     (when (seq tickets)
                       (str " of " (str/join ", " (take 3 short))
                            (when (> (count tickets) 3)
                              (str " and " (- (count tickets) 3) " more")))))]
    (str subject "\n\n"
         (if (seq tickets)
           (str "Tickets:\n"
                (str/join "\n" (map #(str "- " %) (take max-listed tickets)))
                (when (> (count tickets) max-listed)
                  (str "\n- and " (- (count tickets) max-listed) " more"))
                "\n")
           "Archived process definitions only.\n"))))

;; ------------------------------------------------------------ git output

(defn nul-separated
  "The paths of git output written with -z, empty entries dropped."
  [s]
  (vec (remove str/blank? (str/split (str s) #"\u0000"))))

(defn ahead-count
  "The commit count `git rev-list --count` printed, or nil when it
  printed something else."
  [s]
  (some-> (re-matches #"\s*(\d+)\s*" (str s)) second parse-long))
