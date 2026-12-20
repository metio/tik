;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.export-plan
  "The pure half of the git export job (ADR 0050 part 7 and part 9,
  phase 1): the settings of a store's `:export` block in backend.edn,
  which paths an export may commit and push, the messages of its
  commits, and how git's answers read. tik.store-export runs git; nothing
  here reads a file, a clock or a process.

  An export commits and pushes only the files a store holds for its
  tickets: events, their signature and witness sidecars, blobs, and the
  archived definitions tickets pin, and the migration anchors with
  their signatures that derivation credit reads. Each path is checked against the
  exact shape the file store gives it, so a stray file in the checkout, a
  file a person edited or a path from the remote that names anything
  else is never staged, pushed or taken in."
  (:require [clojure.string :as str]))

;; ------------------------------------------------------------ settings

(def defaults
  "The settings an `:export` block leaves out. A minute keeps the remote
  close behind the store without a commit per write; the lock is the one
  a bridge commit takes (tik.commit-plan), so the two never race in one
  checkout."
  {:every "PT1M"
   :remote "origin"
   :branch "main"
   :push true
   :lock "tik-bridge.lock"
   :lock-timeout 120})

(def ^:private setting-keys
  (into #{:key :author :checkout} (keys defaults)))

(def ^:private ref-name-re
  "A remote or branch name: what git accepts for the names a store uses,
  without a leading dash (which git would read as an option) and without
  `..`."
  #"[A-Za-z0-9_][A-Za-z0-9._/-]{0,99}")

(def ^:private lock-name-re
  "A lock file name, which lives directly in the repository's git
  directory."
  #"[A-Za-z0-9_][A-Za-z0-9._-]{0,99}")

(def ^:private author-name-re
  "A commit author's name: printable, without the angle brackets and
  line breaks git's ident format reserves."
  #"[^<>\n\r\u0000]{1,100}")

(def ^:private author-email-re
  #"[^<>\s\u0000]{1,200}")

(defn- duration-ms
  "Milliseconds of an ISO-8601 duration string, or nil."
  [x]
  (when (string? x)
    (try (.toMillis (java.time.Duration/parse x)) (catch Exception _ nil))))

(defn- plain-name? [re v]
  (and (string? v) (some? (re-matches re v)) (not (str/includes? v ".."))))

(defn problems
  "Every problem with the `:export` block `x` of the store named `sname`
  (a keyword), as strings; empty when it may run. `key-spec?` judges a
  :key the way the backend judges a store's signing key."
  [sname x key-spec?]
  (let [p (str "export " (name sname))]
    (if-not (map? x)
      [(str p ": must be a map such as {:every \"PT1M\" :remote \"origin\"}")]
      (let [c (merge defaults x)
            author (:author c)]
        (cond-> []
          (seq (remove setting-keys (keys x)))
          (conj (str p ": unknown key(s) " (str/join ", " (sort (map pr-str (remove setting-keys (keys x)))))
                     "; it takes " (str/join ", " (map pr-str (sort setting-keys)))))

          (not (pos? (or (duration-ms (:every c)) 0)))
          (conj (str p ": :every " (pr-str (:every c)) " is not a positive ISO-8601 duration"))

          (not (plain-name? ref-name-re (:remote c)))
          (conj (str p ": :remote must be a plain name such as \"origin\", not " (pr-str (:remote c))))

          (not (plain-name? ref-name-re (:branch c)))
          (conj (str p ": :branch must be a plain name such as \"main\", not " (pr-str (:branch c))))

          (not (boolean? (:push c)))
          (conj (str p ": :push must be true or false"))

          (not (plain-name? lock-name-re (:lock c)))
          (conj (str p ": :lock must be a file name in the git directory, not " (pr-str (:lock c))))

          (not (and (int? (:lock-timeout c)) (<= 1 (long (:lock-timeout c)) 600)))
          (conj (str p ": :lock-timeout must be a number of seconds from 1 to 600"))

          (and (contains? x :key) (not (key-spec? (:key x))))
          (conj (str p ": :key must name the deploy key: a file path, {:file …}, {:credential …} or {:command …}"))

          (and (contains? x :checkout)
               (not (and (string? (:checkout x)) (not (str/blank? (:checkout x))))))
          (conj (str p ": :checkout must name the git checkout the store is exported into,"
                     " such as \"~/git/github.com/metio/.tik\""))

          (and (contains? x :author)
               (not (and (map? author)
                         (= #{:name :email} (set (keys author)))
                         (string? (:name author)) (re-matches author-name-re (:name author))
                         (string? (:email author)) (re-matches author-email-re (:email author)))))
          (conj (str p ": :author must be {:name \"…\" :email \"…\"}, without angle brackets or line breaks")))))))

(defn settings
  "The settings of a checked `:export` block `x` for a store whose actor
  is `actor`: the defaults filled in, :every-ms, and an author that names
  the actor when the block names none. The address is under the reserved
  .invalid domain, so it can never reach anybody."
  [x actor]
  (let [c (merge defaults x)]
    (assoc c
           :every-ms (duration-ms (:every c))
           :author (or (:author x) {:name (str actor) :email (str actor "@tik.invalid")}))))

;; ------------------------------------------------------------ paths

(def ^:private exportable-re
  "Every path an export may commit or take in, relative to the store
  root, with the ticket (group 1) and, for a content-addressed file, the
  content address its bytes must have (group 2, 3 or 4)."
  #"tickets/([0-9A-Za-z][0-9A-Za-z-]{0,99})/(?:events/(?:(sha256-[0-9a-f]{64})\.edn|sha256-[0-9a-f]{64}\.(?:csig|sig|pqsig|witness|pqwitness|cwitness)\.[0-9A-Za-z_-]{1,100})|blobs/(sha256-[0-9a-f]{64}))|processes/by-hash/(?:(sha256-[0-9a-f]{64})\.edn|sha256-[0-9a-f]{64}\.c?sig\.[0-9A-Za-z_-]{1,100})|anchors/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?Z(?:\.edn|\.csig\.[0-9a-f]{64})")

(defn exportable?
  "Whether `p` is a store path an export may commit, push or take in."
  [p]
  (and (string? p) (some? (re-matches exportable-re p))))

(defn ticket-of
  "The ticket an exportable path belongs to, nil for an archived
  definition."
  [p]
  (second (re-matches exportable-re (str p))))

(defn address-of
  "The content address the bytes at the exportable path `p` must have,
  or nil for a sidecar, whose name is its key's and not its content's."
  [p]
  (let [[_ _ ev blob dfn] (re-matches exportable-re (str p))]
    (or ev blob dfn)))

(defn store-file
  "What the exportable path `p` holds of a store: [:event ticket id],
  [:sidecar ticket name], [:blob ticket hash], [:definition file name]
  for an archived definition or its signature, all of which live under
  processes/by-hash/ whatever the backend, or [:anchor trust-input-name]
  for a migration anchor or its signature. nil for any other path."
  [p]
  (when (exportable? p)
    (if-let [[_ t kind n] (re-matches #"tickets/([^/]+)/(events|blobs)/([^/]+)" p)]
      (cond
        (= "blobs" kind) [:blob t n]
        (str/ends-with? n ".edn") [:event t (subs n 0 (- (count n) 4))]
        :else [:sidecar t n])
      (if (str/starts-with? p "anchors/")
        [:anchor p]
        [:definition (subs p (count "processes/by-hash/"))]))))

(defn event-path?
  "Whether `p` is an event file."
  [p]
  (boolean (and (ticket-of p) (str/ends-with? p ".edn"))))

;; ------------------------------------------------------------ messages

(def ^:private max-listed 50)

(defn- counts-line
  "`<ticket> n event(s), m other file(s)` for one ticket's paths."
  [t ps]
  (let [evs (count (filter event-path? ps))
        rest (- (count ps) evs)]
    (str "- " t ": " evs " event(s)"
         (when (pos? rest) (str ", " rest " sidecar or blob file(s)")))))

(defn commit-message
  "The message of the commit that holds `paths`: a subject counting the
  events and tickets, naming up to three tickets by short id, and a body
  with each ticket's full id and its event count (at most 50, then a
  count of the rest), and the counts of archived definition and
  migration anchor files."
  [paths]
  (let [by-ticket (into (sorted-map) (group-by ticket-of (filter ticket-of paths)))
        anchors (filter #(= :anchor (first (store-file %))) paths)
        defs (remove #(or (ticket-of %) (= :anchor (first (store-file %)))) paths)
        evs (count (filter event-path? paths))
        short (map #(subs % 0 (min 8 (count %))) (keys by-ticket))
        n (count by-ticket)]
    (str "tik export: " evs " event(s) on " n " ticket(s)"
         (when (pos? n)
           (str " (" (str/join ", " (take 3 short))
                (when (> n 3) (str " and " (- n 3) " more")) ")"))
         "\n\n"
         (when (pos? n)
           (str "Tickets:\n"
                (str/join "\n" (map (fn [[t ps]] (counts-line t ps)) (take max-listed by-ticket)))
                (when (> n max-listed) (str "\n- and " (- n max-listed) " more"))
                "\n"))
         (when (seq defs)
           (str (when (pos? n) "\n") (count defs) " archived definition file(s)\n"))
         (when (seq anchors)
           (str (when (or (pos? n) (seq defs)) "\n") (count anchors) " migration anchor file(s)\n")))))

(defn merge-message
  "The message of the commit joining the remote's `tip` after its
  `paths` were admitted into the store; `kept-out` are the remote's
  other changes, joined as the remote has them."
  [remote branch tip paths & [kept-out]]
  (let [evs (count (filter event-path? paths))
        ts (count (distinct (keep ticket-of paths)))]
    (str "tik export: merge " remote "/" branch " (" (subs tip 0 (min 12 (count tip))) ")\n\n"
         "The remote held " evs " event(s) on " ts " ticket(s) this store lacked; the\n"
         "admission gate admitted all of them before this commit.\n"
         (when (seq kept-out)
           (str "\n" (count kept-out) " other change(s) of the remote are joined as the remote\n"
                "has them and were not written into the store.\n")))))

;; ------------------------------------------------------------ git output

(defn nul-fields
  "The fields of git output written with -z, empty ones dropped."
  [s]
  (vec (remove str/blank? (str/split (str s) #"\u0000"))))

(defn status-entries
  "The entries of `git status --porcelain=v1 -z --no-renames`: one
  {:xy \"??\" :path p} each."
  [s]
  (vec (keep (fn [f]
               (when (< 3 (count f))
                 {:xy (subs f 0 2) :path (subs f 3)}))
             (nul-fields s))))

(defn new-files
  "What one export may commit, from `status-entries`: :add, the
  exportable paths that are untracked or staged as new, sorted, and
  :ignored, every other entry, which an export never stages."
  [entries]
  (let [addable? (fn [{:keys [xy path]}]
                   (and (#{"??" "A "} xy) (exportable? path)))]
    {:add (vec (sort (distinct (map :path (filter addable? entries)))))
     :ignored (vec (remove addable? entries))}))

(defn raw-diff
  "The entries of `git diff --raw -z --no-renames --no-abbrev`: one
  {:status \"A\" :mode <the new side's mode> :blob <the new side's object
  id> :path p} each."
  [s]
  (loop [fs (nul-fields s) out []]
    (if-let [[head path & more] (seq fs)]
      (let [[_ mode _ dst status] (str/split (str head) #"\s+")]
        (recur more (conj out {:status status :mode mode :blob dst :path path})))
      out)))

(defn store-path?
  "Whether `p` lies where a store keeps its ticket files and archived
  definitions, tickets/ and processes/by-hash/: the paths an export
  commits, and the only paths whose changes it judges. A change anywhere
  else in the remote, such as the maintainer's commit to actors or
  roles.edn, is the remote's business: an export joins it into the
  branch's history and never writes it into the store."
  [p]
  (and (string? p)
       (or (str/starts-with? p "tickets/") (str/starts-with? p "processes/by-hash/"))))

(defn only-additions-problem
  "Why the diff `entries` is not one an export may take in or push, or
  nil: every entry must add an exportable path. Event files are written
  once and never changed or removed, so anything else is a change the
  export does not make or accept."
  [entries]
  (let [bad (remove #(and (= "A" (:status %)) (exportable? (:path %))) entries)]
    (when (seq bad)
      (str (count bad) " change(s) that are not new ticket files, e.g. "
           (str/join ", " (map #(str (:status %) " " (:path %)) (take 3 bad)))))))

(defn push-rejected?
  "Whether a failed push's stderr says the remote moved: refused as not
  a fast-forward, which a fetch and merge answers. Any other failure,
  such as an unreachable remote, leaves the commit for the next run."
  [err]
  (boolean (re-find #"non-fast-forward|fetch first|\[rejected\]" (str err))))

(defn ahead-count
  "The count `git rev-list --count` printed, or nil."
  [s]
  (some-> (re-matches #"\s*(\d+)\s*" (str s)) second parse-long))
