;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.github-pulls
  "The pure half of the `:pulls` source of `tik bridge github`: which
  tickets it watches, the GraphQL query that reads their pull requests,
  the snapshot and fingerprint of one pull request, and which tickets a
  sweep probes. Nothing here reads the store, the network or the clock,
  so every decision is a function of its arguments.

  The source brings a pull request's changes into a ticket by running the
  ticket's own process probe, the same one `tik probe` runs, so the probe
  stays the one definition of what a pull request means for a stage. A
  probe also derives facts from the ticket's own facts (whether a verdict
  still stands for the current head), so an event the ticket gained makes
  it due as much as a change on GitHub does.

  The cursor, {ticket-id \"<fingerprint>:<events digest>\"}, lives outside
  the store and only decides WHEN to run a probe; it is never evidence.
  Losing it costs one probe per watched ticket, and a stale one at worst
  one probe too many or a change noticed one sweep late, never a wrong
  fact."
  (:require [clojure.string :as str]
            [tik.canonical :as canonical]))

(def url-pattern
  "A pull request on github.com: an owner login (letters, digits and
  hyphens, at most 39), a repository name (letters, digits, `.`, `_` and
  `-`, at most 100) and a number without a leading zero."
  #"^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})/pull/([1-9][0-9]{0,9})$")

(defn parse-url
  "{:owner :name :number} of a github.com pull request URL, or nil for
  anything else: another host, an issue, a repository named `.` or `..`,
  trailing text."
  [url]
  (when (string? url)
    (when-let [[_ owner repo n] (re-matches url-pattern url)]
      (when-not (#{"." ".."} repo)
        {:owner owner :name repo :number (parse-long n)}))))

(defn owner-key
  "An owner login as GitHub compares it: without regard to case."
  [owner]
  (str/lower-case (str owner)))

(defn watch-list
  "Which of `tickets` the source watches. Each ticket is {:id :url
  :probe?}, :url its [:pr :url] fact and :probe? whether its process
  declares a probe; the caller has already left settled tickets out.
  `owners` are the accounts whose pull requests may be read, compared
  without regard to case; `max-tickets` bounds one sweep.

  Returns {:watch [{:id :url :owner :name :number}] :skipped [{:id :url
  :reason}] :over n}. A ticket is skipped as :not-github (the URL is not
  a github.com pull request), :foreign-owner (an account outside
  `owners`, whose pull request this bridge was not set up to read) or
  :no-probe (nothing could bring the change in). The first `max-tickets`
  watchable tickets by id are watched and the rest counted in :over, so
  the same ones are left out on every sweep until the cap is raised."
  [tickets owners max-tickets]
  (let [allowed (set (map owner-key owners))
        judged (for [{:keys [id url probe?]} (sort-by (comp str :id) tickets)
                     :let [pr (parse-url url)]]
                 (cond
                   (nil? pr) {:skip {:id id :url url :reason :not-github}}
                   (not (allowed (owner-key (:owner pr)))) {:skip {:id id :url url :reason :foreign-owner}}
                   (not probe?) {:skip {:id id :url url :reason :no-probe}}
                   :else {:watch (assoc pr :id id :url url)}))
        watchable (keep :watch judged)]
    {:watch (vec (take max-tickets watchable))
     :skipped (vec (keep :skip judged))
     :over (max 0 (- (count watchable) (long max-tickets)))}))

(defn batches
  "The watched tickets as queries: one per repository and at most `size`
  distinct pull request numbers, each {:owner :name :numbers [n ...]}.
  Tickets naming the same pull request share its read."
  [watch size]
  (vec (for [[[_ repo] ws] (sort-by key (group-by (juxt (comp owner-key :owner) :name) watch))
             numbers (partition-all size (sort (distinct (map :number ws))))]
         {:owner (:owner (first ws)) :name repo :numbers (vec numbers)})))

(def ^:private pr-fields
  "The fields one pull request is read with: what the change-family
  probes read (head, state, merge commit, check rollup), and the merge
  queue entry. Check runs are read as counts per state, never as a list,
  so the answer is the same size for 3 checks or 300: a pull request with
  316 check runs answered about 930 bytes on 2026-12-01."
  (str "fragment PR on PullRequest {"
       " number state headRefOid mergeCommit { oid }"
       " isInMergeQueue mergeQueueEntry { state }"
       " commits(last: 1) { nodes { commit { statusCheckRollup { state"
       " contexts { totalCount checkRunCountsByState { state count }"
       " statusContextCountsByState { state count } } } } } } }"))

(defn query
  "The GraphQL query reading the pull requests `numbers` of the
  repository named by the variables $owner and $name, each under the
  alias pr<number>. Only validated numbers enter the text; the owner and
  the repository travel as variables."
  [numbers]
  (when-not (every? #(and (int? %) (pos? (long %))) numbers)
    (throw (ex-info "pull request numbers must be positive integers" {:numbers numbers})))
  (str "query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) {"
       (str/join (for [n numbers] (str " pr" n ": pullRequest(number: " n ") { ...PR }")))
       " } } " pr-fields))

(def ^:private states #{"OPEN" "CLOSED" "MERGED"})

(def ^:private oid-pattern #"^[0-9a-f]{40}$")

(defn- counts
  "A GraphQL list of {state count} as a sorted map of the non-zero ones,
  or ::bad when it is not such a list."
  [xs]
  (if (and (sequential? xs)
           (every? #(and (map? %) (string? (:state %)) (nat-int? (:count %))) xs))
    (into (sorted-map) (for [{:keys [state count]} xs :when (pos? (long count))] [state count]))
    ::bad))

(defn snapshot
  "What one pull request node says, as plain data, or nil when the node
  is not the shape the query asked for: a missing or malformed head, an
  unknown state. A nil snapshot is never fingerprinted, so a garbled
  answer cannot pass for an unchanged pull request."
  [node]
  (when (map? node)
    (let [{:keys [state headRefOid mergeCommit isInMergeQueue mergeQueueEntry commits]} node
          rollup (get-in commits [:nodes 0 :commit :statusCheckRollup])
          ctx (:contexts rollup)
          runs (counts (or (:checkRunCountsByState ctx) []))
          statuses (counts (or (:statusContextCountsByState ctx) []))]
      (when (and (states state)
                 (string? headRefOid) (re-matches oid-pattern headRefOid)
                 (or (nil? mergeCommit) (re-matches oid-pattern (str (:oid mergeCommit))))
                 (or (nil? rollup) (map? rollup))
                 (not= ::bad runs) (not= ::bad statuses))
        {:state state
         :head headRefOid
         :merge-commit (:oid mergeCommit)
         :queue (when (true? isInMergeQueue) (or (:state mergeQueueEntry) "QUEUED"))
         :rollup (:state rollup)
         :checks (or (:totalCount ctx) 0)
         :runs runs
         :statuses statuses}))))

(defn fingerprint
  "The content address of a snapshot: two reads give the same value
  exactly when they say the same thing about the pull request."
  [snap]
  (canonical/sha256-hex (pr-str (into (sorted-map) snap))))

(defn events-digest
  "The content address of a set of event ids, whatever their order or
  repetition. It is taken over every event of a ticket's log, credited or
  not, so it changes exactly when the log gains an event. The newest
  event would miss one synced in with an older :at, and the heads would
  miss a parent stored after its child."
  [ids]
  (canonical/sha256-hex (str/join "\n" (sort (distinct ids)))))

(defn cursor-key
  "What the cursor keeps for a ticket: the fingerprint of its pull
  request and the digest of its events, as one string."
  [fingerprint digest]
  (str fingerprint ":" digest))

(defn- read-cursor-key
  "[fingerprint digest] of a cursor entry. An entry without a digest is a
  fingerprint alone, and its nil digest matches no ticket."
  [s]
  (let [[fp digest] (str/split s #":" 2)]
    [fp digest]))

(defn subs-safe
  "`s` cut to at most `n` characters, on one line."
  [s n]
  (let [s (str/replace (str s) #"[\p{Cntrl}]" " ")]
    (subs s 0 (min (count s) (long n)))))

(defn- repository-not-found
  "The error with which the GraphQL answer `body` says GitHub cannot
  resolve the repository itself, or nil: `data` came with a null
  repository, and a NOT_FOUND names exactly that path. A null repository
  alone, or with any other error, does not say so."
  [body]
  (let [{:keys [data errors]} body]
    (when (and (map? data) (contains? data :repository) (nil? (:repository data))
               (sequential? errors))
      (some #(when (and (map? %) (= "NOT_FOUND" (:type %)) (= ["repository"] (:path %))) %)
            errors))))

(defn read-answer
  "The pull requests `numbers` of one repository from the parsed GraphQL
  answer `body`: {:snapshots {n snapshot} :unresolved {n message}}. A
  pull request GitHub could not resolve (NOT_FOUND, or one the token
  cannot see) or whose node is malformed lands in :unresolved with the
  reason. An answer without the repository, or with errors and no data,
  throws, so a repository-wide failure is never read as every pull
  request unresolved.

  The :reason of that exception is :pulls/unreadable when GitHub answers
  that it cannot resolve the repository, and :pulls/no-repository
  otherwise. GitHub answers a repository the token cannot see like one
  that does not exist, so the two cannot be told apart; both are a
  standing fact about the token and the name, not a failure of this read."
  [numbers body]
  (let [repo (get-in body [:data :repository])
        errors (:errors body)
        first-error (some-> (first errors) :message str (subs-safe 200))]
    (when-not (map? repo)
      (when-let [e (repository-not-found body)]
        (throw (ex-info (str "GitHub cannot resolve the repository: "
                             (subs-safe (:message e) 200))
                        {:reason :pulls/unreadable})))
      (throw (ex-info (str "GitHub answered without the repository"
                           (when first-error (str ": " first-error)))
                      {:reason :pulls/no-repository})))
    (reduce (fn [acc n]
              (let [k (keyword (str "pr" n))
                    err (some #(when (= ["repository" (str "pr" n)] (:path %))
                                 (some-> (:message %) str (subs-safe 200)))
                              errors)
                    snap (snapshot (get repo k))]
                (cond
                  snap (assoc-in acc [:snapshots n] snap)
                  err (assoc-in acc [:unresolved n] err)
                  (nil? (get repo k)) (assoc-in acc [:unresolved n] "GitHub returned no pull request")
                  :else (assoc-in acc [:unresolved n] "the pull request's answer has an unexpected shape"))))
            {:snapshots {} :unresolved {}}
            numbers)))

(defn- due-reasons
  "Why a ticket is due: #{:new} when the cursor has no `entry` for it,
  otherwise :pull and :events for the halves of the entry that differ.
  Empty when nothing changed."
  [entry fingerprint digest]
  (if (nil? entry)
    #{:new}
    (let [[fp seen] (read-cursor-key entry)]
      (cond-> #{}
        (not= fp fingerprint) (conj :pull)
        (not= seen digest) (conj :events)))))

(defn plan
  "Which watched tickets a sweep probes, from

    :watch       the tickets as watch-list gives them
    :snapshots   {[owner-key name number] snapshot}, the pull requests
                 read this sweep
    :events      {ticket-id events-digest} of the watched tickets
    :cursor      {ticket-id cursor-key} from the last sweep
    :attempted   {ticket-id Instant}, when each ticket was last probed,
                 whatever came of it
    :max-probes  the most tickets to probe

  A ticket whose pull request was read is due when the cursor does not
  know it, or when its pull request or its events differ from the
  cursor's. Tickets never attempted go first, then the oldest attempt,
  then by id, so a ticket that stays due because its probe is blocked or
  fails cannot keep the others from their turn. The due tickets past
  :max-probes are deferred, their cursor entries untouched so they stay
  due.

  Returns {:probe [{… :fingerprint :events :due reasons}] :unchanged
  [ids] :deferred [ids]}, reasons a non-empty subset of #{:new :pull
  :events}."
  [{:keys [watch snapshots events cursor attempted max-probes]}]
  (let [rows (for [{:keys [id owner name number] :as w} watch
                   :let [snap (get snapshots [(owner-key owner) name number])]
                   :when snap
                   :let [fp (fingerprint snap)
                         digest (get events (str id))]]
               (assoc w :fingerprint fp :events digest
                      :due (due-reasons (get cursor (str id)) fp digest)))
        due (->> (filter (comp seq :due) rows)
                 ;; nil, a ticket never attempted, sorts before any Instant
                 (sort-by (juxt #(get attempted (str (:id %))) (comp str :id))))]
    {:probe (vec (take max-probes due))
     :deferred (mapv :id (drop max-probes due))
     :unchanged (mapv :id (remove (comp seq :due) rows))}))

(defn next-cursor
  "The cursor after a sweep: the entries of `cursor` for tickets still
  watched, with the cursor-key of every ticket whose probe ran to the
  end (`probed`, {ticket-id cursor-key}). A ticket no longer watched,
  because it settled or lost its pull request, drops out, so the cursor
  never outgrows the watch list."
  [cursor watch probed]
  (let [ids (set (map (comp str :id) watch))]
    (merge (into {} (filter (comp ids key)) cursor)
           (into {} (for [[id k] probed] [(str id) k])))))

(defn next-attempted
  "When each watched ticket was last probed, after a sweep that started
  at `t0` and began the probes of the tickets `tried`: the entries of
  `attempted` for tickets still watched, with `t0` for those in `tried`."
  [attempted watch tried t0]
  (next-cursor attempted watch (zipmap tried (repeat t0))))

(defn snapshot-key
  "The key `plan` looks a watched ticket's snapshot up by."
  [owner name number]
  [(owner-key owner) name number])

(defn rested?
  "Did the last sweep that read GitHub, at `swept-at`, start less than
  `interval` before `now`? A `swept-at` after `now` (a clock set back)
  does not count, so a wrong clock cannot stop the source for good."
  [^java.time.Instant swept-at ^java.time.Instant now ^java.time.Duration interval]
  (boolean (and swept-at
                (not (.isAfter swept-at now))
                (.isBefore now (.plus swept-at interval)))))
