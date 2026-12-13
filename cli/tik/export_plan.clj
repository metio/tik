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
  archived definitions tickets pin. Each path is checked against the
  exact shape the file store gives it, so a stray file in the checkout, a
  file a person edited or a path from the remote that names anything
  else is never staged, pushed or taken in."
  (:require [clojure.string :as str]
            [tik.canonical :as canonical]))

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
  (into #{:key :author} (keys defaults)))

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
  content address its bytes must have (group 2, 4 or 5, or the hex of
  group 3 for a pack). A pack carries its content address in its name;
  its index, events.pack.idx, is rewritten by every repack and has
  none."
  #"tickets/([0-9A-Za-z][0-9A-Za-z-]{0,99})/(?:events/(?:(sha256-[0-9a-f]{64})\.edn|events\.([0-9a-f]{64})\.pack|events\.pack\.idx|sha256-[0-9a-f]{64}\.(?:sig|pqsig|witness|pqwitness)\.[0-9A-Za-z_-]{1,100})|blobs/(sha256-[0-9a-f]{64}))|processes/by-hash/(?:(sha256-[0-9a-f]{64})\.edn|sha256-[0-9a-f]{64}\.sig\.[0-9A-Za-z_-]{1,100})")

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
  (let [[_ _ ev pack blob dfn] (re-matches exportable-re (str p))]
    (or ev (some->> pack (str canonical/address-prefix)) blob dfn)))

;; ------------------------------------------------------------ packs

(def ^:private events-file-re
  #"tickets/([0-9A-Za-z][0-9A-Za-z-]{0,99})/events/(?:(sha256-[0-9a-f]{64})\.edn|events\.([0-9a-f]{64})\.pack|(events\.pack\.idx))")

(defn events-file
  "What the path `p` holds of a ticket's events: {:ticket t :loose id}
  for an event file, {:ticket t :pack address} for a pack, {:ticket t
  :index true} for the pack index, nil for anything else."
  [p]
  (when-let [[_ t id hex idx] (re-matches events-file-re (str p))]
    (cond id {:ticket t :loose id}
          hex {:ticket t :pack (str canonical/address-prefix hex)}
          idx {:ticket t :index true})))

(defn index-ids
  "The event ids the parsed pack index `idx` lists, or nil when `idx` is
  not a pack index: a map naming its :pack with one {:id …} entry per
  event."
  [idx]
  (when (and (map? idx) (string? (:pack idx))
             (sequential? (:entries idx))
             (every? #(and (map? %) (string? (:id %))) (:entries idx)))
    (set (map :id (:entries idx)))))

(defn held-events
  "The events a ticket's tree holds: the id of each event file among
  `paths` and, when they include the pack index `index` (parsed), every
  id it lists. nil when that index is no pack index or names a pack
  `paths` lack, since then the tree cannot be read."
  [paths index]
  (let [fs (keep events-file paths)
        loose (set (keep :loose fs))
        ids (index-ids index)]
    (cond
      (not-any? :index fs) loose
      (and ids (some #(= (:pack index) (:pack %)) fs)) (into loose ids)
      :else nil)))

(defn- repack-change?
  "Whether the diff entry is one a pack makes: an event file, a pack or
  the index removed, or the index rewritten."
  [{:keys [status path]}]
  (when-let [f (events-file path)]
    (or (= "D" status) (and (= "M" status) (:index f)))))

(defn pack-changes-problem
  "Why the diff `entries` are not ones an export may commit or push, or
  nil. Every entry adds an exportable path or is one `tik pack` makes:
  it folds a ticket's event files into a pack and removes them, writes a
  new pack and index and removes the pack it replaces. Each ticket such
  a change touches must hold every event after (`after`) that it held
  before (`before`); both are functions of a ticket to {:paths [its
  events directory's paths] :index <its parsed pack index or nil>}."
  [entries before after]
  (let [bad (remove #(or (and (= "A" (:status %)) (exportable? (:path %)))
                         (repack-change? %))
                    entries)
        touched (distinct (keep (fn [e]
                                  (let [f (events-file (:path e))]
                                    (when (and f (or (repack-change? e) (:pack f) (:index f)))
                                      (:ticket f))))
                                entries))
        held (fn [view t] (let [{:keys [paths index]} (view t)] (held-events paths index)))
        lost (keep (fn [t]
                     (let [b (held before t) a (held after t)]
                       (cond
                         (nil? a) (str t ": its pack index cannot be read or names a pack it lacks")
                         (nil? b) (str t ": its earlier pack index cannot be read")
                         (seq (remove a b)) (str t ": " (count (remove a b)) " event(s) it held would be gone"))))
                   touched)]
    (cond
      (seq bad)
      (str (count bad) " change(s) that are not new ticket files, e.g. "
           (str/join ", " (map #(str (:status %) " " (:path %)) (take 3 bad))))
      (seq lost)
      (str "a pack change that loses events: " (str/join "; " (take 3 lost))))))

(defn status-changes
  "The `status-entries` that remove or rewrite one of a ticket's event
  files, packs or pack index, as diff entries {:status \"D\"|\"M\" :path
  p :xy xy}: what `tik pack` leaves in a checkout."
  [entries]
  (vec (keep (fn [{:keys [xy path]}]
               (when (and (events-file path) (not= "??" xy))
                 (cond (str/includes? xy "D") {:status "D" :path path :xy xy}
                       (str/includes? xy "M") {:status "M" :path path :xy xy})))
             entries)))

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
         (when (pos? rest) (str ", " rest " sidecar, blob or pack file(s)")))))

(defn- commit-message*
  [paths]
  (let [by-ticket (into (sorted-map) (group-by ticket-of (filter ticket-of paths)))
        defs (remove ticket-of paths)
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
           (str (when (pos? n) "\n") (count defs) " archived definition file(s)\n")))))

(defn commit-message
  "The message of the commit that holds `paths`: a subject counting the
  events and tickets, naming up to three tickets by short id, and a body
  with each ticket's full id and its event count (at most 50, then a
  count of the rest). `removed` are the event files and packs a repack
  replaced, counted on a line of their own, or in the subject of a
  commit that removes and adds nothing else."
  ([paths] (commit-message paths []))
  ([paths removed]
   (if (and (empty? paths) (seq removed))
     (let [ts (sort (distinct (keep ticket-of removed)))]
       (str "tik export: remove " (count removed) " packed file(s) on " (count ts) " ticket(s)\n\n"
            "Their tickets still hold every event:\n"
            (str/join "\n" (map #(str "- " %) (take max-listed ts)))
            (when (> (count ts) max-listed) (str "\n- and " (- (count ts) max-listed) " more"))
            "\n"))
     (str (commit-message* paths)
          (when (seq removed)
            (str "\n" (count removed) " event or pack file(s) removed; their tickets still hold every event\n"))))))

(defn merge-message
  "The message of the commit joining the remote's `tip` after its
  `paths` were admitted into the store."
  [remote branch tip paths]
  (let [evs (count (filter event-path? paths))
        ts (count (distinct (keep ticket-of paths)))]
    (str "tik export: merge " remote "/" branch " (" (subs tip 0 (min 12 (count tip))) ")\n\n"
         "The remote held " evs " event(s) on " ts " ticket(s) this store lacked; the\n"
         "admission gate admitted all of them before this commit.\n")))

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
