;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bridge-sync
  "The polling bridges that mirror another system into the store:
  `bridge github` and `bridge gitlab` (CI failure streaks, tik.forge;
  `bridge github` also watches the pull requests of open tickets,
  tik.bridge-pulls),
  `bridge redmine` (issues, tik.redmine) and `bridge odoo` (Odoo records
  through a per-model profile, tik.odoo). Each mints events that are a
  pure function of the remote history and appends the ones the store
  lacks, so a re-poll writes nothing and replicas converge by union
  (ADR 0021). The remote enters as an injected `get-json`, which keeps the
  sync functions testable without a network.

  A config with a :git block commits the files the poll wrote to the
  store's git repository, and pushes them with :push true
  (tik.bridge-commit, ADR 0049)."
  (:require [briko.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [read-edn-file]]
            [tik.bridge-actions :as actions]
            [tik.bridge-commit :as commit]
            [tik.bridge-cursor :as cursor]
            [tik.bridge-pulls :as bp]
            [tik.cli-core :refer [all-ticket-ctx append!* archive-process! cache-flush! claimed-at
                                  db-path die exit! load-process now repo-key root store-holder
                                  the-store]]
            [tik.commit-plan :as commit-plan]
            [tik.forge :as forge]
            [tik.github :as gh]
            [tik.github-actions :as ga]
            [tik.gitlab :as gl]
            [tik.odoo :as od]
            [tik.odoo-describe :as odd]
            [tik.redmine :as rm]
            [tik.render :as render :refer [sid]]
            [briko.secret :as secret]
            [tik.store.protocol :as store]
            [tik.storeops :as storeops]
            [tik.text :refer [safe-name]])
  (:import (java.time Duration Instant)))

;; ---------------------------------------------------------------- shared

(defn- create-id
  "The id of the ticket's create event, or nil when the ticket is absent."
  [s id]
  (some #(when (= :ticket/create (:event/type %)) (:event/id %))
        (store/events s id)))

(defn- pinned-ctx
  "`ctx` with the process the store's ticket `id` was created under, when
  the store holds that ticket. A bridge rebuilds a ticket's whole event
  chain on every sync and relies on identical events colliding, so the
  rebuilt create event has to repeat the existing one byte for byte: one
  that named a later definition would start a second root."
  [s ctx id]
  (if-let [body (some #(when (= :ticket/create (:event/type %)) (:event/body %))
                      (store/events s id))]
    (assoc ctx
           :process (:ticket/process body)
           :version (:ticket/process-version body)
           :process-hash (:ticket/process-hash body))
    ctx))

(defn- append-fresh!
  "Append the events this store lacks, in order; returns how many."
  [s events opts]
  (let [fresh (remove #(store/has-event? s (:event/ticket %) (:event/id %)) events)]
    (doseq [e fresh] (append!* s e opts))
    (count fresh)))

(defn bridge-ctx
  "The bridge actor and the pinned process every ticket is minted under,
  plus the clamp that keeps a forward-dated remote timestamp from sorting
  last forever."
  [{:keys [process actor]} opts]
  (let [proc-name (safe-name (name process))
        proc (load-process proc-name)]
    {:actor (or (:actor opts) actor)
     :process (keyword proc-name)
     :version (:process/version proc)
     :process-hash (archive-process! proc)
     :clamp #(claimed-at % (now))}))

(defn- read-config
  "The EDN config at --config or `file` in the store root; dies naming `hint` when it is missing."
  [opts file hint]
  (let [f (io/file (or (:config opts) (str (io/file (root) file))))]
    (when-not (.exists f)
      (die (str "no config at " f " (" hint ")")))
    (read-edn-file f)))

(defn- since
  "The instant a sweep looks back to: now minus the block's :lookback, 14 days by default."
  [block]
  (.minus ^Instant (now) (Duration/parse (or (:lookback block) "P14D"))))

(defn- tallying
  "A fresh outcome tally: the atom, a :bump function per outcome and a :report function counting and printing an error."
  []
  (let [tally (atom {})]
    {:tally tally
     :bump #(swap! tally update % (fnil inc 0))
     :report (fn [what e]
               (swap! tally update :error (fnil inc 0))
               (binding [*out* *err*]
                 (println (str "error " what ": " (ex-message e)))))}))

(defn bridge-store
  "[store commit!] for a bridge whose config is `cfg`: the store it
  writes to, and a function (fn [source tally] tally') that commits what
  the bridge wrote through that store when `cfg` has a :git block
  (tik.bridge-commit) and returns the tally with the outcome added.
  Without :git the store is the plain one and commit! returns the tally
  as it was. Dies on a :git block it cannot read, and on one for a SQLite
  store, which has no files to commit. git, and `flock` where the PATH
  holds it, run through the briko.process Runner `runner` (the local
  one when nil); without `flock` the lock is held in-process."
  [cfg runner]
  (let [gcfg (try (commit-plan/config cfg)
                  (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        s (the-store)]
    (cond
      (nil? gcfg) [s (fn [_ tally] tally)]
      (db-path) (die "the config's :git block commits a file store; this store is a tik.db")
      :else
      (let [[recording writes] (commit/recording-store s)]
        [recording
         (fn [source tally]
           (let [r (root)
                 git (commit/git-runner r (cond-> {} runner (assoc :runner runner)))
                 lf (commit/lock-file git gcfg)
                 outcome (if lf
                           (commit/publish! r source gcfg
                                            {:writes @writes
                                             :git git
                                             :lock (commit/store-lock lf (:lock-timeout gcfg) runner
                                                                     (commit/flock-program
                                                                      (System/getenv "PATH")))
                                             :pending-file (commit/pending-file r)})
                           {:outcome :failed
                            :why (str r " lies in no git repository")})]
             (merge-with + tally (commit/report source outcome))))]))))

(defn- finish!
  "Flush the derivation cache, commit what the sweep wrote through
  `commit!` (see bridge-store), print the sweep's tally under `label`
  and exit 1 when it counted an error."
  [label commit! tally]
  (cache-flush!)
  (let [tally (commit! label tally)]
    (println (str label " sweep complete: " (into (sorted-map) tally)))
    (exit! (if (:error tally) 1 0))))

(defn- outcome-line
  "The line printed for one streak-sync outcome."
  [{:keys [outcome id events repo branch workflow-id oldest]}]
  (case outcome
    :ticket (str "new ticket " (sid id) " (" events " event(s))")
    :update (str "+" events " event(s) -> " (sid id))
    :recovered (str "recovered " (sid id))
    :unknown-start (str "skip " repo " workflow " workflow-id "@" branch
                        ": streak starts before the fetched history (oldest "
                        oldest "); raise :max-pages")
    (str outcome)))

;; ---------------------------------------------------------------- ci streaks

(defn sync-streaks!
  "Bring one workflow's streaks on one branch into the store. `ctx` is a
  bridge-ctx plus :host :repo :branch :workflow-id; `history` is
  {:runs :complete?} in the tik.forge run shape; `cfg` holds the
  conclusion sets. Returns outcome maps {:outcome :ticket|:update|
  :recovered|:unknown-start :id … :events n}; never prints."
  [s ctx cfg {:keys [runs complete?]} since opts]
  (let [ctx (assoc ctx :repo-key (repo-key (last (str/split (:repo ctx) #"/"))))]
    (doall
     (for [st (forge/streaks cfg runs complete?)
           :when (forge/in-lookback? since st)
           :let [r (cond
                     (:rerun st)
                     (let [rr (:rerun st)
                           id (forge/streak-ticket-id ctx rr)]
                       (when-let [cid (create-id s id)]
                         (let [n (append-fresh! s [(forge/green-event ctx id cid rr)] opts)]
                           (when (pos? n) {:outcome :recovered :id id :events n}))))

                     (not (:known-start? st))
                     {:outcome :unknown-start :repo (:repo ctx) :branch (:branch ctx)
                      :workflow-id (:workflow-id ctx) :oldest (:url (first (:failed st)))}

                     :else
                     (let [ctx (pinned-ctx s ctx (forge/streak-ticket-id ctx (first (:failed st))))
                           {:keys [id events blobs]} (forge/streak-events ctx st)
                           created? (nil? (create-id s id))]
                       (doseq [[h t] blobs] (forge/write-blob! (root) id h t))
                       (let [n (append-fresh! s events opts)]
                         (when (pos? n)
                           {:outcome (cond created? :ticket
                                           (:green st) :recovered
                                           :else :update)
                            :id id :events n}))))]
           :when r]
       r))))

(defn- ci-defaults
  "The bridge settings a CI source block implies: its :process, ci-failure by default."
  [block]
  {:process (or (:process block) :ci-failure)})

;; ---------------------------------------------------------------- github

(def ^:private gh-sources
  "The config blocks that enable a GitHub source."
  [:actions :pulls])

(defn- github-cfg
  "The run conclusions counting as failing and green for a GitHub Actions block, defaults overridden by the block."
  [acfg]
  (merge gh/conclusions (select-keys acfg [:failing :green])))

(defn sync-github-workflow!
  "One GitHub workflow on one branch: fetch its history and sync it."
  [s get-json acfg ctx {:keys [repo branch workflow-id since]} opts]
  (let [cfg (github-cfg acfg)]
    (sync-streaks! s (assoc ctx :host gh/host :repo repo :branch branch :workflow-id workflow-id)
                   cfg
                   (gh/workflow-history get-json cfg repo workflow-id branch
                                        (or (:max-pages acfg) 5))
                   since opts)))

(defn github-ctx
  "The bridge context of a GitHub Actions block: its process and the config's actor, github by default."
  [acfg cfg opts]
  (bridge-ctx (assoc (ci-defaults acfg) :actor (or (:actor cfg) "github")) opts))

(defn- github-config
  "The GitHub bridge config; dies when it enables no source."
  [opts]
  (let [cfg (read-config opts "github.edn"
                         (str "need {:repos [\"owner/name\" …] or :orgs [\"owner\"]"
                              " and a source block, :actions {} or :pulls {}}"))]
    (when-not (some cfg gh-sources)
      (die "the github config enables no source: add :actions {}, :pulls {} or both"))
    cfg))

(defn- github-token
  "owner -> that owner's token: the :tokens entry for the owner, else
  :token, else $GITHUB_TOKEN. A fine-grained GitHub token is scoped to
  one resource owner, hence one per owner. Each token resolves once, on
  first use, so a command for an owner the sweep never touches never
  runs, and one that runs goes through the briko.process Runner `runner`
  (the local one when nil)."
  [cfg runner]
  (let [resolve-spec (memoize (fn [spec] (secret/resolve1 "token" spec {:runner runner})))]
    (fn [owner]
      (resolve-spec (or (get-in cfg [:tokens owner]) (:token cfg) {:env "GITHUB_TOKEN"})))))

(defn- github-getter
  "owner -> the `get-json` carrying that owner's token, from `token-for`,
  built by `make` (tik.github/json-getter or conditional-getter). Every
  answer's rate limit goes into the atom `rates` under its owner."
  [cfg token-for make rates]
  (let [api (or (:api cfg) "https://api.github.com")]
    (fn [owner]
      (make api (token-for owner)
            {:observe (fn [{:keys [headers]}]
                        (let [r (forge/rate headers)]
                          (when (seq r) (swap! rates assoc owner r))))}))))

(defn github-poll!
  "One sweep of the :actions source over every configured repository
  (tik.bridge-actions): a repository whose newest completed runs carry
  the ETag the cursor holds is skipped, every other one has each active
  workflow synced in isolation, so one failing API call skips that
  repository and the sweep continues. `read-for` maps an owner to its
  tik.github/conditional-getter, `rates` is the atom of the last rate
  limit each owner's token reported. Returns the tally; an :actions
  block with an invalid setting dies."
  [s get-json-for read-for rates cfg ctxs opts]
  (let [{:keys [tally bump report]} (tallying)]
    (when-let [acfg (:actions cfg)]
      (let [incr (try (ga/config acfg)
                      (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
            ctx (:actions ctxs)
            t0 (since acfg)
            dflt (cursor/cursor-file (root) "actions")]
        (actions/sweep! (gh/targets get-json-for cfg report)
                   {:read! (fn [owner path q etag] ((read-for owner) path q etag))
                    :sync! (fn [repo branch wf]
                             (sync-github-workflow! s (get-json-for (gh/owner-of repo)) acfg ctx
                                                    {:repo repo :branch branch :workflow-id wf
                                                     :since t0}
                                                    opts))
                    :rate-of #(get @rates %)
                    :now now
                    :since t0
                    :cursor-file (if-let [d (:state-dir acfg)]
                                   (io/file (str d) (.getName dflt))
                                   dflt)
                    :fingerprint (ga/fingerprint ctx (github-cfg acfg))
                    :bump bump
                    :report report
                    :print-outcome #(println (outcome-line %))}
                   incr)))
    @tally))

(defn pulls-poll!
  "One sweep of the :pulls source when `cfg` enables it (see
  tik.bridge-pulls): the probes it runs sign as the bridge actor with the
  key in `opts` and go through the briko.process Runner `runner`.
  `post-for` maps an owner to the GraphQL `post-json` carrying its token.
  Returns the tally; a :pulls block with an invalid setting dies."
  [s post-for cfg opts runner]
  (let [{:keys [tally bump report]} (tallying)]
    (when (:pulls cfg)
      (let [pcfg (try (bp/config cfg)
                      (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
            popts (-> opts
                      (dissoc :command)
                      (assoc :actor (or (:actor opts) (:actor cfg) "github")))
            holder (store-holder)
            dflt (bp/default-cursor-file (root))]
        (bp/sweep! (all-ticket-ctx s)
                   {:post-for post-for
                    :probe! #(storeops/probe-ticket! s holder % popts runner)
                    :now now
                    :cursor-file (if-let [d (:state-dir pcfg)]
                                   (io/file (str d) (.getName dflt))
                                   dflt)
                    :bump bump
                    :report report}
                   pcfg)))
    @tally))

(defn watched?
  "Is a workflow_run on this repository and branch one the config covers?
  Explicit :repos entries name their branches (default branch otherwise);
  :orgs entries cover every repository of the owner on its default branch."
  [cfg repo branch default-branch]
  (let [entry (some #(let [e (if (string? %) {:repo %} %)] (when (= repo (:repo e)) e))
                    (:repos cfg))]
    (and (not (contains? (set (:exclude cfg)) repo))
         (or (some? entry) (contains? (set (:orgs cfg)) (gh/owner-of repo)))
         (contains? (set (or (seq (:branches entry)) [default-branch])) branch))))

(defn- actions-delivery
  "The sync a `workflow_run` delivery asks for, as a thunk, or nil when
  the delivery is not a completed run the config covers."
  [s get-json-for cfg ctxs opts p]
  (let [run (:workflow_run p)
        repo (get-in p [:repository :full_name])
        branch (:head_branch run)]
    (when (and (:actions cfg)
               (= "completed" (:action p))
               (watched? cfg repo branch (get-in p [:repository :default_branch])))
      (fn []
        (sync-github-workflow! s (get-json-for (gh/owner-of repo)) (:actions cfg) (:actions ctxs)
                               {:repo repo :branch branch :workflow-id (:workflow_id run)
                                :since (since (:actions cfg))}
                               opts)))))

(def ^:private deliveries
  "X-GitHub-Event kind -> the function turning a delivery into a sync
  thunk. A further source registers its event kind here."
  {"workflow_run" actions-delivery})

(defn github-webhook-handler
  "The httpkit handler for GitHub webhook deliveries. It answers at once
  and runs the sync in the background (GitHub gives a delivery ten
  seconds); syncs are serialized within this process only."
  [s get-json-for cfg ctxs opts secret]
  (let [;; httpkit accepts a body of up to 8 MiB, and the delivery is
        ;; authenticated before it is parsed, so the parse takes the same
        ;; bound; a workflow_run delivery measured about 15 KB of run
        ;; (2026-11-28)
        parse #(json/parse-string % {:keys :keyword :max-bytes (* 8 1024 1024)})
        lock (Object.)]
    (fn [{:keys [request-method headers body]}]
      (try
        (let [bytes (if body (.readAllBytes ^java.io.InputStream body) (byte-array 0))
              kind (get headers "x-github-event")]
          (cond
            (not= :post request-method) {:status 405 :body "POST only\n"}
            (not (gh/valid-signature? secret bytes (get headers "x-hub-signature-256")))
            {:status 401 :body "bad signature\n"}
            (= "ping" kind) {:status 200 :body "pong\n"}
            (not (contains? deliveries kind)) {:status 204}
            :else
            (if-let [job ((deliveries kind) s get-json-for cfg ctxs opts
                                            (parse (String. ^bytes bytes "UTF-8")))]
              (do (future
                    (locking lock
                      (try
                        (doseq [r (job)] (println (outcome-line r)))
                        (cache-flush!)
                        (catch Exception e
                          (binding [*out* *err*]
                            (println (str "error in " kind " delivery: " (ex-message e))))))))
                  {:status 202 :body "accepted\n"})
              {:status 204})))
        (catch Exception e
          {:status 400 :body (str "tik: " (ex-message e) "\n")})))))

(defn cmd-bridge-github
  "bridge github [--config github.edn] [--webhook [--port N]]
  Failed GitHub Actions runs become ci-failure tickets, one per failure
  streak (see tik.forge), and with a :pulls block every unsettled ticket
  whose github.com pull request changed has its own probe re-run (see
  tik.bridge-pulls). Without --webhook it polls once and exits; schedule
  it from a timer or `tik backend`. A poll skips a repository whose runs
  answer 304 to the ETag of its last sync (tik.bridge-actions). Pull
  requests are only polled.
  With --webhook it serves GitHub `workflow_run` deliveries, authenticated
  by the X-Hub-Signature-256 HMAC, and syncs the delivered workflow. Both
  drivers are idempotent, so running them side by side, or on several
  replicas, is safe.

  A {:command} secret runs through the briko.process Runner `runner`
  (the local one when nil)."
  ([opts] (cmd-bridge-github opts nil))
  ([opts runner]
  (let [cfg (github-config opts)
        ;; a webhook server runs for weeks: it commits nothing, so it
        ;; records nothing either
        [s commit!] (if (:webhook opts) [(the-store) nil] (bridge-store cfg runner))
        token-for (github-token cfg runner)
        rates (atom {})
        get-json-for (memoize (github-getter cfg token-for gh/json-getter rates))
        read-for (memoize (github-getter cfg token-for gh/conditional-getter rates))
        ctxs (cond-> {}
               (:actions cfg) (assoc :actions (github-ctx (:actions cfg) cfg opts)))]
    (if (:webhook opts)
      (let [secret (secret/resolve1 "webhook secret"
                                    (or (get-in cfg [:webhook :secret])
                                        {:env "GITHUB_WEBHOOK_SECRET"})
                                    {:runner runner})
            _ (when (str/blank? secret)
                (die "bridge github --webhook needs a secret (:webhook {:secret …} or GITHUB_WEBHOOK_SECRET)"))
            port (or (some-> (:port opts) str parse-long)
                     (get-in cfg [:webhook :port])
                     8787)
            run-server (requiring-resolve 'org.httpkit.server/run-server)]
        (run-server (github-webhook-handler s get-json-for cfg ctxs opts secret) {:port port})
        (println (str "github webhook listening on :" port " (ctrl-c stops)"))
        @(promise))
      (let [graphql (or (get-in cfg [:pulls :graphql]) gh/graphql-url)
            post-for (memoize (fn [owner] (gh/graphql-poster graphql (token-for owner))))]
        (finish! "github" commit! (merge-with + (github-poll! s get-json-for read-for rates cfg ctxs opts)
                                      (pulls-poll! s post-for cfg opts runner))))))))

;; ---------------------------------------------------------------- gitlab

(defn- gitlab-cfg
  "The pipeline statuses counting as failing and green for a GitLab pipelines block, defaults overridden by the block."
  [pcfg]
  (merge gl/conclusions (select-keys pcfg [:failing :green])))

(defn sync-gitlab-source!
  "One GitLab pipeline source on one branch of `target`: fetch its history
  and sync it."
  [s get-json pcfg ctx target branch source since opts]
  (let [cfg (gitlab-cfg pcfg)]
    (sync-streaks! s (assoc ctx :repo (:repo target) :branch branch :workflow-id source)
                   cfg
                   (gl/pipeline-history get-json cfg target source branch
                                        (or (:max-pages pcfg) 5))
                   since opts)))

(defn gitlab-poll!
  "One sweep over every configured GitLab project; each (project, branch,
  source) syncs in isolation. Returns the tally."
  [s get-json cfg ctx opts]
  (let [{:keys [tally bump report]} (tallying)
        pcfg (:pipelines cfg)
        t0 (since pcfg)]
    (doseq [target (gl/targets get-json cfg report)
            branch (:branches target)]
      (try
        (doseq [source (gl/active-sources get-json target branch t0)
                r (sync-gitlab-source! s get-json pcfg ctx target branch source t0 opts)]
          (bump (:outcome r))
          (println (outcome-line r)))
        (catch Exception e
          (report (str (:repo target) "@" branch) e))))
    @tally))

(defn cmd-bridge-gitlab
  "bridge gitlab [--config gitlab.edn]
  Failed GitLab pipelines become ci-failure tickets, one per failure
  streak. Polls once and exits. A :tunnel {:ssh dest :target host:port}
  holds an SSH port forward open for the sweep, for an API that only
  listens on its own host.

  A {:command} secret runs through the briko.process Runner `runner`
  (the local one when nil)."
  ([opts] (cmd-bridge-gitlab opts nil))
  ([opts runner]
  (let [cfg (read-config opts "gitlab.edn"
                         (str "need {:url \"https://gitlab.example\" :membership true"
                              " or :groups […] or :projects […], and :pipelines {}}"))
        _ (when-not (:url cfg) (die "the gitlab config needs :url"))
        _ (when-not (:pipelines cfg) (die "the gitlab config enables no source: add :pipelines {}"))
        [s commit!] (bridge-store cfg runner)
        ctx (assoc (bridge-ctx (assoc (ci-defaults (:pipelines cfg))
                                      :actor (or (:actor cfg) "gitlab"))
                               opts)
                   :host (gl/host-of (:url cfg)))
        token (secret/resolve1 "token" (or (:token cfg) {:env "GITLAB_TOKEN"}) {:runner runner})
        api (or (:api cfg) (str (str/replace (:url cfg) #"/+$" "") "/api/v4"))
        tally (forge/with-tunnel (:tunnel cfg) api runner
                (fn [base] (gitlab-poll! s (gl/json-getter base token) cfg ctx opts)))]
    (finish! "gitlab" commit! tally))))

;; ---------------------------------------------------------------- redmine

(defn- mirrored-ids
  "Ids of the records this store already mirrors, read from the bridge's
  URL facts at `path`: each value `pattern` matches yields its first group.
  A record that leaves the bridge's query (reassigned, moved) therefore
  keeps being mirrored."
  [s path pattern]
  (set (for [id (store/ticket-ids s)
             e (store/events s id)
             :when (and (= :fact/assert (:event/type e))
                        (= path (get-in e [:event/body :fact/path])))
             :let [[_ n] (re-matches pattern (str (get-in e [:event/body :fact/value])))]
             :when n]
         (parse-long n))))

(defn- mirrored-issue-ids
  "Ids of the issues from the Redmine at `url` this store already holds."
  [s url]
  (mirrored-ids s [:redmine :url]
                (re-pattern (str (java.util.regex.Pattern/quote
                                  (str (str/replace (str url) #"/+$" "") "/issues/"))
                                 "(\\d+)"))))

(defn sync-issue!
  "Mirror one issue (with its journal) into the store; returns an outcome
  map or nil when nothing was new."
  [s ctx issue opts]
  (let [ctx (pinned-ctx s ctx (rm/ticket-id (:host ctx) (:id issue)))
        {:keys [id events blobs]} (rm/issue-events ctx issue)
        created? (nil? (create-id s id))]
    (doseq [[h t] blobs] (forge/write-blob! (root) id h t))
    (let [n (append-fresh! s events opts)]
      (when (pos? n)
        {:outcome (if created? :ticket :update) :id id :events n}))))

(defn redmine-poll!
  "One sweep: every issue the :query selects plus every issue already
  mirrored, each fetched with its journal and synced in isolation."
  [s get-json cfg ctx opts]
  (let [{:keys [tally bump report]} (tallying)
        listed (rm/list-issues get-json (or (:query cfg) {:assigned_to_id "me"}))
        known (remove (set (map :id listed)) (mirrored-issue-ids s (:url cfg)))
        summaries (into listed (when (seq known) (rm/issues-by-id get-json (sort known))))
        tables (assoc (rm/fetch-tables get-json summaries) :users (:users cfg))]
    (doseq [{issue-id :id} (sort-by :id summaries)]
      (try
        (let [issue (rm/issue-with-journal get-json issue-id)]
          (when-let [r (sync-issue! s (assoc ctx :names (rm/names tables issue)) issue opts)]
            (bump (:outcome r))
            (println (str (outcome-line r) " #" issue-id))))
        (catch Exception e
          (report (str "#" issue-id) e))))
    @tally))

(defn cmd-bridge-redmine
  "bridge redmine [--config redmine.edn]
  Redmine issues become redmine-issue tickets mirroring the issue's
  status, assignee, priority, tracker, project, subject and due date, with
  description and notes as artifacts. Polls once and exits.

  A {:command} secret runs through the briko.process Runner `runner`
  (the local one when nil)."
  ([opts] (cmd-bridge-redmine opts nil))
  ([opts runner]
  (let [cfg (read-config opts "redmine.edn"
                         "need {:url \"https://redmine.example\" :key <secret spec>}")
        _ (when-not (:url cfg) (die "the redmine config needs :url"))
        [s commit!] (bridge-store cfg runner)
        ctx (assoc (bridge-ctx {:process (or (:process cfg) :redmine-issue)
                                :actor (or (:actor cfg) "redmine")}
                               opts)
                   :host (rm/host-of (:url cfg))
                   :url (:url cfg))
        key (secret/resolve1 "API key" (or (:key cfg) {:env "REDMINE_API_KEY"}) {:runner runner})]
    (finish! "redmine" commit! (redmine-poll! s (rm/json-getter (:url cfg) key) cfg ctx opts)))))

;; ---------------------------------------------------------------- odoo

(defn- mirrored-record-ids
  "Ids of the records of `model` from the Odoo at `host` this store
  already holds: every ticket whose [:odoo :id] fact names a record whose
  ticket id is that ticket's own (see `od/mirrored-id`). The ticket id is
  the identity `sync-record!` writes under, so a record is found exactly
  when its ticket exists, whatever text the server URL carries, and a
  ticket of another host or model never stands in for one."
  [s host model]
  (set (for [id (store/ticket-ids s)
             e (store/events s id)
             :when (and (= :fact/assert (:event/type e))
                        (= [:odoo :id] (get-in e [:event/body :fact/path])))
             :let [n (od/mirrored-id host model id (get-in e [:event/body :fact/value]))]
             :when n]
         n)))

(defn sync-record!
  "Mirror one record (with its chatter) into the store; returns an outcome
  map or nil when nothing was new."
  [s ctx record messages opts]
  (let [ctx (pinned-ctx s ctx (od/ticket-id (:host ctx) (get-in ctx [:profile :model]) (:id record)))
        {:keys [id events blobs]} (od/record-events ctx record messages)
        created? (nil? (create-id s id))]
    (doseq [[h t] blobs] (forge/write-blob! (root) id h t))
    (let [n (append-fresh! s events opts)]
      (when (pos? n)
        {:outcome (if created? :ticket :update) :id id :events n}))))

(defn odoo-poll!
  "One sweep: every record the :domain selects (by default the profile's,
  for project.task the tasks assigned to the bridge's Odoo user) plus
  every record already mirrored, each fetched with its chatter and synced
  in isolation."
  [s x cfg {:keys [profile] :as ctx} opts]
  (let [{:keys [tally bump report]} (tallying)
        listed (od/list-records x profile (or (:domain cfg) (od/default-domain profile (:uid ctx))))
        known (remove (set (map :id listed)) (mirrored-record-ids s (:host ctx) (:model profile)))
        records (into listed (when (seq known) (od/records-by-id x profile (sort known))))
        ctx (assoc ctx :labels (od/fetch-labels x profile))]
    (doseq [record (sort-by :id records)]
      (try
        (when-let [r (sync-record! s ctx record (od/record-messages x profile (:id record)) opts)]
          (bump (:outcome r))
          (println (str (outcome-line r) " #" (:id record))))
        (catch Exception e
          (report (str "#" (:id record)) e))))
    @tally))

(defn odoo-config
  "The profile and stage sets an odoo.edn `cfg` selects, or throws an
  ex-info naming what is missing or wrong."
  [cfg]
  (doseq [k [:url :db :user]]
    (when-not (get cfg k)
      (throw (ex-info (str "the odoo config needs " k) {:reason :odoo/bad-config :key k}))))
  (let [profile (od/resolve-profile cfg)]
    {:profile profile :stage-sets (od/stage-sets profile cfg)}))

(defn cmd-bridge-odoo
  "bridge odoo [--config odoo.edn]
  Odoo records become tickets through the profile the config names, by
  default project tasks as odoo-task tickets mirroring the task's title,
  stage, assignee and project, with its conversation as artifacts. Polls
  once and exits.

  A {:command} secret runs through the briko.process Runner `runner`
  (the local one when nil)."
  ([opts] (cmd-bridge-odoo opts nil))
  ([opts runner]
  (let [cfg (read-config opts "odoo.edn"
                         (str "need {:url \"https://odoo.example\" :db \"…\" :user \"…\""
                              " :password <secret spec> :closed-stages [\"Done\" …]}"))
        {:keys [profile stage-sets]} (try (odoo-config cfg)
                                          (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        [s commit!] (bridge-store cfg runner)
        call (forge/json-rpc-caller "Odoo API" (str (str/replace (:url cfg) #"/+$" "") "/jsonrpc"))
        user (secret/resolve1 "user" (:user cfg) {:runner runner})
        password (secret/resolve1 "password" (or (:password cfg) {:env "ODOO_PASSWORD"}) {:runner runner})
        uid (or (od/login call (:db cfg) user password)
                (die (str "Odoo refused the login of " user " to database " (:db cfg))))
        x (od/executor call (:db cfg) uid password)
        names (od/user-names x (keys (:users cfg)))
        ctx (assoc (bridge-ctx {:process (or (:process cfg) (:process profile))
                                :actor (or (:actor cfg) "odoo")}
                               opts)
                   :profile profile
                   :host (od/host-of (:url cfg))
                   :url (:url cfg)
                   :uid uid
                   :stage-sets stage-sets
                   :users (into {} (for [[id actor] (:users cfg)
                                         :let [n (get names id)]
                                         :when n]
                                     [n actor])))]
    (finish! "odoo" commit! (odoo-poll! s x cfg ctx opts)))))

(defn odoo-describe-settings
  "The connection settings `tik bridge odoo describe` reads from an
  odoo.edn `cfg`, or throws an ex-info naming what is missing or wrong.
  The password must be a secret spec, never a literal in the file."
  [cfg]
  (doseq [k [:url :db :user]]
    (when-not (get cfg k)
      (throw (ex-info (str "the odoo config needs " k) {:reason :odoo/bad-config :key k}))))
  (when (string? (:password cfg))
    (throw (ex-info (str "the odoo config's :password must be a secret spec such as"
                         " {:env \"ODOO_PASSWORD\"} or {:command \"…\"}, not a literal")
                    {:reason :odoo/bad-config :key :password})))
  {:url (:url cfg) :db (:db cfg) :user (:user cfg)
   :password (or (:password cfg) {:env "ODOO_PASSWORD"})})

(defn cmd-bridge-odoo-describe
  "bridge odoo describe --model <model> [--config odoo.edn] [--edn | --format json]
  The model's fields as the Odoo server describes them through the
  read-only fields_get: type, label, selection values, relation and the
  tracked flag, and how the registered profile of that model fits them.
  Every call goes through `odd/read-only-call`, so no write is reachable,
  and nothing printed carries the password.

  A {:command} secret runs through the briko.process Runner `runner`
  (the local one when nil)."
  ([opts] (cmd-bridge-odoo-describe opts nil))
  ([opts runner]
  (let [model (:model opts)
        _ (when-not (odd/model-name? model)
            (die "usage: tik bridge odoo describe --model <model> [--config odoo.edn] [--edn | --format json]"))
        fmt (render/output-format opts)
        cfg (read-config opts "odoo.edn"
                         (str "need {:url \"https://odoo.example\" :db \"…\" :user \"…\""
                              " :password <secret spec>}"))
        settings (try (odoo-describe-settings cfg)
                      (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        user (secret/resolve1 "user" (:user settings) {:runner runner})
        password (secret/resolve1 "password" (:password settings) {:runner runner})
        call (forge/json-rpc-caller "Odoo API" (str (str/replace (:url settings) #"/+$" "") "/jsonrpc"))
        described (try (odd/fetch call {:db (:db settings) :user user :password password
                                        :model model :host (od/host-of (:url settings))})
                       (catch Exception e
                         (die (odd/redact password (or (ex-message e) (.getSimpleName (class e)))))))
        profile (get od/profiles model)
        result (cond-> described
                 profile (assoc :coverage (odd/profile-coverage
                                           profile described (odd/config-stage-sets profile cfg))))]
    (println (odd/redact password (odd/render-result fmt result)))
    (exit! 0))))
