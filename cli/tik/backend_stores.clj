;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.backend-stores
  "One `tik-server backend` serving several stores (ADR 0041): reading and
  checking a `backend.edn` with `:stores`, and opening each store's
  context before anything runs.

    {:stores
     {:metio {:root \"~/git/github.com/metio/.tik\"
              :org \"metio\"
              :actor \"claude\"
              :key {:command [\"pasejo\" \"secret\" \"show\" \"tik/metio/claude\"]}
              :mcp-token-file \"~/.config/tik/mcp-token-metio\"
              :mcp-origin \"http://127.0.0.1:7777/s/metio\"}
      :personal {:root \"~/git/.tik\" :org \"default\" :actor \"claude\"
                 :key {:credential \"tik-default-key\"}}}
     :serve {:host \"127.0.0.1\" :port 7777}
     :export {:metio {:every \"PT1M\" :remote \"origin\" :branch \"main\"
                      :key {:file \"~/.config/tik/deploy-key-metio\"}}}
     :notify {:poll \"PT2S\"}
     :pipelines [{:id :github-metio :store :metio :every \"PT10M\"
                  :config \"github.edn\" :run [\"bridge\" \"github\"]}]}

  A pipeline names one way to fire: `:every` on a schedule, `:watch true`
  all the time, or `:on-change true` when a ticket of its store gained an
  event or a client asks. The last kind runs a probe and nothing else
  (tik.probe-runner), once the ticket was quiet for `:quiet` (PT10S):

    {:id :feature-changes :store :metio :on-change true
     :run [\"probe\" \"--where\" \"process=feature\" \"--reclaim\" \"bridge\"]}

  `:stores` may instead be a vector of names, `[:metio :personal]`,
  which `with-registry-stores` replaces by those entries of the host's
  store registry (tik.store-registry), so each store is described once
  per host.

  `check` is pure: it takes the parsed config and returns every problem it
  finds, so a config is judged as a whole and each refusal is tested on
  its own. `open-stores!` does the I/O: it resolves each key into a
  private runtime directory, proves the key signs as the store's actor
  against that store's own actors file, and reads the MCP tokens. A
  store's :mcp-origin turns on signed connection assertions on its /mcp
  (ADR 0038, tik.mcp-auth), judged against that store's actors; no two
  stores share one, so an assertion opens exactly one store. Any
  problem refuses the whole backend (fail closed); see the ADR for why a
  half-up backend is not offered.

  The limits of ADR 0050 part 5 (tik.limits) are set in two places.
  `:serve {:limits {:address/requests {:per-minute n :burst m}}
  :trusted-proxies [\"127.0.0.1\"]}` bounds each source address of the
  listener, whichever store it asks, and names the reverse proxies whose
  X-Forwarded-For header names the source. A store's `:limits` bound its
  actors and blobs: `:actor/requests`, `:actor/bytes`, `:submit/events`
  and `:store/blob-bytes`. A limit left out keeps tik.limits/defaults."
  (:require [briko.fs :as bfs]
            [briko.git :as bgit]
            [briko.loopback :as loopback]
            [briko.paths :as paths]
            [briko.template :as template]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.actor-proof :as actor-proof]
            [tik.args :as args]
            [tik.cli-core :as core]
            [tik.composite-key :as ck]
            [tik.context :as context]
            [tik.event-signature :as event-signature]
            [tik.export-plan :as export-plan]
            [tik.identity :as identity]
            [tik.limits :as limits]
            [tik.mailbox :as mailbox]
            [tik.mcp-auth :refer [origin?]]
            [tik.pimdir :as pimdir]
            [tik.pipeline-run :as run]
            [tik.reclaim :as reclaim]
            [tik.role-source :as membership]
            [tik.schedule :as schedule]
            [tik.select :as select]
            [tik.sign :as sign]
            [briko.secret :as secret]
            [tik.store-registry :as registry])
  (:import (java.io File)))

(def store-name-pattern registry/name-pattern)

(def ^:private top-keys #{:stores :pipelines :serve :notify :export :allow-shared-keys :exec :on-failure})
(def ^:private store-keys #{:root :org :actor :key :mcp-token-file :mcp-origin :board :limits})
(def ^:private serve-keys #{:host :port :limits :trusted-proxies})
(def ^:private notify-keys #{:socket :state-dir :poll :window :rate :sinks})
(def ^:private pipeline-keys #{:id :store :run :every :watch :on-change :quiet :period :as :key :config :jitter :timeout})
(def ^:private on-failure-keys #{:run :repeat})

(defn- duration-ms
  "Milliseconds of an ISO-8601 duration string, or nil."
  [x]
  (when (string? x)
    (try (.toMillis (java.time.Duration/parse x)) (catch Exception _ nil))))

(def ^:private verbs-the-backend-owns
  "Verbs a multi-store pipeline may not run: the backend itself serves the
  board and MCP (`:serve`) and the notifier (`:notify`) for every store,
  each inside that store's context, and a nested backend or stdio MCP
  server has nobody to talk to."
  #{"serve" "backend" "mcp" "notify"})

(def ^:private flags-the-store-decides
  "Flags a multi-store pipeline may not pass: the store context decides
  the signing key, and `:as` decides the actor."
  #{:key :actor})

(def period-kinds #{:iso-week :month :quarter :day :year})

(defn- probe-selector-problem
  "What is wrong with the --where selector of a pipeline running
  `probe`, or nil when it runs no probe, passes no selector or a sound
  one. Checked when the backend starts, so a typo stops it there rather
  than failing every scheduled run, and a blank selector, which matches
  every ticket, cannot quietly widen a one-process schedule to the whole
  store."
  [run]
  (when (and (sequential? run) (every? string? run))
    (let [{:keys [pos opts]} (args/parse-args run)
          where (:where opts)]
      (when (and (= "probe" (first pos)) (contains? opts :where))
        (if (or (not (string? where)) (str/blank? where))
          "runs probe --where with a blank selector, which would probe every open ticket"
          (try (select/compile where)
               nil
               (catch clojure.lang.ExceptionInfo e
                 (str "runs probe --where " where ": " (ex-message e)))))))))

(defn pipeline-problems
  "What is wrong with one pipeline's schedule and verb, as strings; empty
  when it may run. Shared by the single-store and the multi-store
  backend."
  [{:keys [id run watch every period on-change] :as p}]
  (let [selector-problem (probe-selector-problem run)]
    (cond-> []
      (not id) (conj "missing :id")
      (not (and (sequential? run) (seq run))) (conj "needs a non-empty :run vector")
      (not (or watch every on-change))
      (conj "needs :every <ISO-8601 duration> or :watch true, or :on-change true for a probe")
      (and (contains? p :on-change) (not (true? on-change)))
      (conj ":on-change must be true")
      (and on-change (or watch every))
      (conj "names more than one of :every, :watch and :on-change")
      (and every (not watch)
           (not (try (java.time.Duration/parse every) (catch Exception _ nil))))
      (conj (str ":every " (pr-str every) " is not an ISO-8601 duration (e.g. PT5M, PT1H, P1D)"))
      (and period (not (period-kinds period)))
      (conj (str ":period must be one of " period-kinds))
    ;; rollout mints tickets; without a period each replica claims its own
    ;; wall clock, and concurrent backends mint duplicate children (ADR 0021)
      (and (sequential? run) (= "rollout" (str (first run))) (not watch) (not period))
      (conj "runs rollout, which needs a :period so every replica mints the same events")

      selector-problem (conj selector-problem))))

(defn with-registry-stores
  "cfg with a :stores vector of names replaced by the entries the host's
  store registry `reg` gives those names, so each store is described once
  per host. Returns {:cfg …} or {:problems […]}; a :stores map passes
  through unchanged. Pure."
  [cfg reg]
  (let [names (:stores cfg)]
    (if-not (and (map? cfg) (sequential? names))
      {:cfg cfg}
      (let [entries (:stores reg)
            problems (cond-> []
                       (empty? names)
                       (conj ":stores names no store")

                       (nil? reg)
                       (conj (str ":stores names stores of the registry, and there is none at " (registry/path)))

                       (not= (count names) (count (distinct names)))
                       (conj ":stores names a store twice")

                       reg
                       (into (for [n names
                                   :let [e (get entries n)]
                                   :when (or (nil? e) (:url e))]
                               (if (nil? e)
                                 (str ":stores names " (pr-str n) ", which " (registry/path) " does not name")
                                 (str "store " (name n) " is served at " (:url e)
                                      "; a backend serves only stores on this host's disk")))))]
        (if (seq problems)
          {:problems problems}
          {:cfg (assoc cfg :stores (into {} (for [n names] [n (get entries n)])))})))))

(defn multi-store?
  "Does this parsed backend config name several stores?"
  [cfg]
  (and (map? cfg) (contains? cfg :stores)))

(defn- key-spec?
  "Whether x names a signing key: a path, or a secret spec reading a file, a credential or a command."
  [x]
  (or (and (string? x) (not (str/blank? x)))
      (and (secret/spec? x) (some #{:file :credential :command} (keys x)))))

(defn- unknown
  "The keys of m outside allowed, printed and sorted, or nil."
  [allowed m]
  (seq (sort (map pr-str (remove allowed (keys m))))))

(defn- check-store
  "problems with those of the store sname, configured as s."
  [problems sname s]
  (let [p (str "store " (name sname))]
    (cond-> problems
      (not (and (keyword? sname) (re-matches store-name-pattern (name sname))))
      (conj (str p ": a store name is a keyword of lower-case letters, digits and ._- (it becomes the URL path /s/<name>/)"))

      (not (map? s))
      (conj (str p ": must be a map"))

      (and (map? s) (unknown store-keys s))
      (conj (str p ": unknown key(s) " (str/join ", " (unknown store-keys s))))

      (and (map? s) (not (and (string? (:root s)) (not (str/blank? (:root s))))))
      (conj (str p ": needs :root, the store's directory"))

      (and (map? s) (not (and (string? (:org s)) (not (str/blank? (:org s))))))
      (conj (str p ": needs :org, the organisation whose key signs it"))

      (and (map? s) (not (identity/principal? (:actor s))))
      (conj (str p ": needs :actor, a principal of letters, digits and ._@+-, or a canonical"
                   " SPIFFE ID spiffe://<trust domain>/<path>, at most 1022 bytes"))

      (and (map? s) (not (key-spec? (:key s))))
      (conj (str p ": needs :key, a file path, {:file …}, {:credential …} or {:command …}"
                 (when (and (map? (:key s)) (contains? (:key s) :env))
                   "; {:env …} is refused for a key")))

      (and (map? s) (some? (:mcp-token-file s))
           (not (and (string? (:mcp-token-file s)) (not (str/blank? (:mcp-token-file s))))))
      (conj (str p ": :mcp-token-file must be a path"))

      (and (map? s) (some? (:mcp-origin s)) (not (origin? (:mcp-origin s))))
      (conj (str p ": :mcp-origin must be an http(s) URL with a host and no query or fragment"))

      (and (map? s) (contains? s :board) (not (boolean? (:board s))))
      (conj (str p ": :board must be true or false"))

      (and (map? s) (contains? s :limits))
      (into (map #(str p " :limits: " %) (limits/problems (:limits s))))

      (and (map? s) (map? (:limits s)) (contains? (:limits s) :address/requests))
      (conj (str p " :limits: :address/requests is the listener's, set in :serve :limits,"
                 " so a source cannot multiply its rate by the number of stores")))))

(def ^:private default-quiet-ms 10000)

(defn- on-change-problems
  "What is wrong with an :on-change pipeline beyond what every pipeline is
  checked for. It can only run the probe of each ticket its selector
  picks, so its :run is held to that one form, and the settings of a
  schedule or a config file would be read by nothing."
  [{:keys [run quiet] :as pl}]
  (let [{:keys [pos opts]} (when (and (sequential? run) (every? string? run)) (args/parse-args run))
        quiet-ms (duration-ms quiet)]
    (cond-> []
      (not (and (= ["probe"] pos) (contains? opts :where) (empty? (dissoc opts :where :reclaim))))
      (conj ":on-change runs [\"probe\" \"--where\" SELECTOR], optionally with \"--reclaim\" ROLE, and nothing else")
      (and (contains? opts :reclaim) (nil? (reclaim/role-named (:reclaim opts))))
      (conj (str "runs probe --reclaim " (pr-str (:reclaim opts)) ", which names no role"))
      (some #(contains? pl %) [:period :jitter :config])
      (conj (str (str/join ", " (filter #(contains? pl %) [:period :jitter :config]))
                 " is not for an :on-change pipeline"))
      (and (contains? pl :quiet) (not (and quiet-ms (<= 1000 (long quiet-ms) 60000))))
      (conj (str ":quiet " (pr-str quiet) " is not an ISO-8601 duration from PT1S to PT1M")))))

(defn- check-pipeline
  "problems with those of the i-th pipeline pl, whose :store must be one of stores."
  [problems stores i pl]
  (let [p (str "pipeline " (if (and (map? pl) (:id pl)) (pr-str (:id pl)) (str "#" i)))]
    (if-not (map? pl)
      (conj problems (str p ": must be a map"))
      (let [run (:run pl)
            parsed (when (and (sequential? run) (every? string? run)) (args/parse-args run))]
        (cond-> (into problems (map #(str p ": " %) (pipeline-problems pl)))
          (:on-change pl)
          (into (map #(str p ": " %) (on-change-problems pl)))

          (and (contains? pl :quiet) (not (:on-change pl)))
          (conj (str p ": :quiet is for an :on-change pipeline"))

          (unknown pipeline-keys pl)
          (conj (str p ": unknown key(s) " (str/join ", " (unknown pipeline-keys pl))))

          (not (contains? stores (:store pl)))
          (conj (str p ": needs :store naming one of " (str/join ", " (sort (map pr-str (keys stores))))))

          (and (sequential? run) (not (every? string? run)))
          (conj (str p ": :run must be a vector of strings"))

          (and parsed (verbs-the-backend-owns (first (:pos parsed))))
          (conj (str p ": runs " (first (:pos parsed)) ", which the backend serves itself for every store"
                     " (use :serve or :notify)"))

          (and parsed (some flags-the-store-decides (keys (:opts parsed))))
          (conj (str p ": :run may not pass "
                     (str/join ", " (map #(str "--" (name %)) (filter flags-the-store-decides (keys (:opts parsed)))))
                     "; the store decides the key and :as the actor"))

          (and (contains? pl :as) (not (identity/principal? (:as pl))))
          (conj (str p ": :as must be a principal of letters, digits and ._@+-, or a canonical"
                       " SPIFFE ID spiffe://<trust domain>/<path>, at most 1022 bytes"))

          (and (contains? pl :key) (not (key-spec? (:key pl))))
          (conj (str p ": :key must be a file path, {:file …}, {:credential …} or {:command …}"))

          (and parsed (contains? (:opts parsed) :config))
          (conj (str p ": :run may not pass --config, which would resolve against the backend's"
                     " working directory; name the file with :config, relative to the store"))

          (and (contains? pl :config) (not (and (string? (:config pl)) (not (str/blank? (:config pl))))))
          (conj (str p ": :config must be a path, relative to the store's root or absolute"))

          (and (contains? pl :jitter) (nil? (duration-ms (:jitter pl))))
          (conj (str p ": :jitter " (pr-str (:jitter pl)) " is not an ISO-8601 duration"))

          (and (contains? pl :jitter) (:watch pl))
          (conj (str p ": :jitter is for a scheduled pipeline; a :watch pipeline runs continuously"))

          (and (duration-ms (:jitter pl)) (duration-ms (:every pl))
               (<= (duration-ms (:every pl)) (duration-ms (:jitter pl))))
          (conj (str p ": :jitter must be shorter than :every"))

          (and (contains? pl :timeout) (:watch pl))
          (conj (str p ": :timeout is for a scheduled pipeline; a :watch pipeline runs until it exits"))

          (and (contains? pl :timeout) (not (pos? (or (duration-ms (:timeout pl)) 0))))
          (conj (str p ": :timeout " (pr-str (:timeout pl)) " is not a positive ISO-8601 duration"))

          (and (not (:watch pl)) (some? (duration-ms (:every pl))) (not (pos? (duration-ms (:every pl)))))
          (conj (str p ": :every must be a positive duration")))))))

(defn- check-exec
  "problems with that of :exec, the command that runs this build's tik CLI."
  [problems exec]
  (cond-> problems
    (not (and (vector? exec) (seq exec) (every? #(and (string? %) (not (str/blank? %))) exec)))
    (conj ":exec must be a non-empty vector of strings: the command that runs this build's tik CLI")))

(defn- unknown-report-keys
  "The lowercase placeholders the :on-failure command run names beyond
  `tik.pipeline-run/report-keys`, sorted. Text such as the `${HOME}` of a
  `sh -c` script names no report key and stays as written, so only a key
  shaped like the report keys counts as a typo."
  [run]
  (->> run
       (mapcat #(template/placeholders % {:max-chars Integer/MAX_VALUE}))
       (filter #(re-matches #"[a-z][a-z0-9-]*" (name %)))
       (remove run/report-keys)
       sort))

(defn- check-on-failure
  "problems with that of :on-failure."
  [problems of]
  (cond-> problems
    (not (map? of))
    (conj ":on-failure must be a map such as {:run [\"notify-send\" \"tik: {store}/{pipeline} failed\"]}")

    (and (map? of) (seq (remove on-failure-keys (keys of))))
    (conj (str ":on-failure has unknown key(s) " (str/join ", " (sort (map pr-str (remove on-failure-keys (keys of)))))))

    (and (map? of) (not (and (vector? (:run of)) (seq (:run of)) (every? string? (:run of)))))
    (conj ":on-failure needs :run, a vector of strings run without a shell")

    (and (map? of) (vector? (:run of)) (every? string? (:run of)) (seq (unknown-report-keys (:run of))))
    (conj (str ":on-failure :run names unknown placeholder(s) "
               (str/join ", " (map #(str "{" (name %) "}") (unknown-report-keys (:run of))))
               "; it may name {store}, {pipeline}, {exit} and {reason}"))

    (and (map? of) (contains? of :repeat) (nil? (duration-ms (:repeat of))))
    (conj ":on-failure :repeat must be an ISO-8601 duration (PT0S reports every failure)")))

(defn- check-export
  "problems with those of :export, which maps names of `stores` to the
  settings of their git export (tik.export-plan)."
  [problems stores export]
  (if-not (and (map? export) (seq export))
    (conj problems ":export must map store names to their git export, such as {:metio {:every \"PT1M\"}}")
    (reduce-kv (fn [ps sname x]
                 (cond-> (into ps (export-plan/problems sname x key-spec?))
                   (not (contains? stores sname))
                   (conj (str "export " (pr-str sname) ": names no store of :stores"))))
               problems export)))

(defn- check-shared-keys
  "problems with that of :allow-shared-keys, pairs of the names in stores."
  [problems stores allowed]
  (cond-> problems
    (not (and (sequential? allowed)
              (every? #(and (sequential? %) (= 2 (count %)) (every? stores %)) allowed)))
    (conj ":allow-shared-keys must be a vector of pairs of store names, such as [[:a :b]]")))

(defn check
  "Every problem in a multi-store backend config, as strings; empty when
  it may start. Pure: it reads no file and resolves no secret."
  [cfg]
  (if-not (map? cfg)
    ["the backend config must be a map"]
    (let [stores (:stores cfg)
          stores-map (if (map? stores) stores {})
          pipelines (:pipelines cfg [])
          serve (:serve cfg)
          notify (:notify cfg)]
      (as-> [] problems
        (cond-> problems
          (unknown top-keys cfg)
          (conj (str "unknown key(s) " (str/join ", " (unknown top-keys cfg))))
          (not (and (map? stores) (seq stores)))
          (conj ":stores must map at least one store name to its settings"))
        (reduce-kv check-store problems stores-map)
        (let [roots (keep #(let [r (:root (val %))] (when (string? r) [(key %) r])) stores-map)
              dupes (for [[r ns] (group-by second roots) :when (< 1 (count ns))] [r (map first ns)])]
          (into problems (for [[r ns] dupes]
                           (str "stores " (str/join " and " (map name ns)) " share the root " r))))
        (let [tokens (keep #(let [t (:mcp-token-file (val %))] (when (string? t) [(key %) t])) stores-map)
              dupes (for [[t ns] (group-by second tokens) :when (< 1 (count ns))] [t (map first ns)])]
          (into problems (for [[t ns] dupes]
                           (str "stores " (str/join " and " (map name ns))
                                " share the MCP token file " t "; a token opens exactly one store"))))
        (let [origins (keep #(let [o (:mcp-origin (val %))] (when (string? o) [(key %) o])) stores-map)
              dupes (for [[o ns] (group-by second origins) :when (< 1 (count ns))] [o (map first ns)])]
          (into problems (for [[o ns] dupes]
                           (str "stores " (str/join " and " (map name ns))
                                " share the MCP origin " o "; an assertion opens exactly one store"))))
        (if (sequential? pipelines)
          (let [ps (reduce (fn [acc [i pl]] (check-pipeline acc stores-map i pl))
                           problems (map-indexed vector pipelines))
                ids (keep #(when (map? %) (:id %)) pipelines)
                dupes (for [[id n] (frequencies ids) :when (< 1 n)] id)]
            (into ps (for [id dupes] (str "pipeline " (pr-str id) " is named twice"))))
          (conj problems ":pipelines must be a vector"))
        (cond-> problems
          (and (some? serve) (not (map? serve)))
          (conj ":serve must be a map such as {:host \"127.0.0.1\" :port 7777}")

          (and (map? serve) (unknown serve-keys serve))
          (conj (str ":serve has unknown key(s) " (str/join ", " (unknown serve-keys serve))))

          (and (map? serve) (contains? serve :port)
               (not (and (int? (:port serve)) (< 0 (:port serve) 65536))))
          (conj ":serve :port must be a port number")

          (and (map? serve) (contains? serve :host) (not (string? (:host serve))))
          (conj ":serve :host must be a string")

          (and (map? serve) (contains? serve :limits))
          (into (map #(str ":serve :limits: " %) (limits/problems (:limits serve))))

          (and (map? serve) (map? (:limits serve)) (seq (disj (set (keys (:limits serve))) :address/requests)))
          (conj ":serve :limits holds only :address/requests; a store's own :limits hold the others")

          (and (map? serve) (contains? serve :trusted-proxies)
               (not (and (sequential? (:trusted-proxies serve))
                         (every? limits/address-literal? (:trusted-proxies serve)))))
          (conj ":serve :trusted-proxies must be a vector of IP address literals")

          (and (nil? serve) (some #(or (:mcp-token-file %) (:mcp-origin %)) (vals stores-map)))
          (conj "a store has :mcp-token-file or :mcp-origin but the backend has no :serve to answer MCP on")

          (and (some? notify) (not (map? notify)))
          (conj ":notify must be a map of notify.edn settings")

          (and (map? notify) (unknown notify-keys notify))
          (conj (str ":notify has unknown key(s) " (str/join ", " (unknown notify-keys notify))
                     (when (contains? notify :stores) "; the notifier watches the backend's :stores"))))
        (if (contains? cfg :allow-shared-keys)
          (check-shared-keys problems stores-map (:allow-shared-keys cfg))
          problems)
        (if (contains? cfg :export) (check-export problems stores-map (:export cfg)) problems)
        (if (contains? cfg :exec) (check-exec problems (:exec cfg)) problems)
        (if (contains? cfg :on-failure) (check-on-failure problems (:on-failure cfg)) problems)
        (cond-> problems
          (and (empty? pipelines) (nil? serve) (nil? notify) (nil? (:export cfg)))
          (conj "nothing to run: no :pipelines, no :serve, no :notify and no :export"))))))

;; ------------------------------------------------------------ opening stores

(defn- expand-home
  "The path s with a leading ~ expanded."
  [s]
  (paths/expand-home (str s)))

(defn private-runtime-dir!
  "A fresh directory only this user can enter, below XDG_RUNTIME_DIR when
  there is one: resolved keys live there while the backend runs. It is
  removed with everything in it when the JVM exits."
  ^File []
  (io/file (bfs/private-temp-dir! {:dir (or (paths/runtime-dir) (System/getProperty "java.io.tmpdir"))
                                   :prefix "tik-backend."})))

(defn- store-root?
  "Is `r` a store root: a .tik directory, or one holding tickets/ or tik.db?"
  [^File r]
  (and (.isDirectory r)
       (or (= ".tik" (.getName r))
           (.isDirectory (io/file r "tickets"))
           (.isFile (io/file r "tik.db")))))

(defn- fingerprint-of
  "The fingerprint of the composite public key of the composite key at
  key-path, or nil when it holds none or cannot be read."
  [key-path]
  (try (ck/fingerprint (ck/public-key-of key-path))
       (catch Exception _ nil)))

(defn- ssh-fingerprint-of
  "The fingerprint of the OpenSSH public key of the private key at
  key-path, or nil when it holds none or cannot be read. Git reaches an
  export's remote over ssh, so its deploy key is an OpenSSH key."
  [key-path]
  (try (sign/fingerprint (sign/pubkey key-path))
       (catch Exception _ nil)))

(defn signs-as?
  "Does `key-path` hold a composite key that the actors file at `root`
  lets prove `actor` (tik.actor-proof)? The key signs a challenge under
  `tik-actor-proof`, verified under the registered public key, so a store
  whose key its own registry does not grant to its actor never starts,
  and the proof is no event signature."
  [root key-path actor]
  (try
    (let [challenge (.getBytes (str "tik backend: " actor " signs for " root) "UTF-8")
          sig (actor-proof/sign key-path challenge)
          registry (event-signature/registry (slurp (io/file root "actors")))
          fpr (ck/fingerprint (ck/public-key-of key-path))]
      (= fpr (actor-proof/prover registry actor challenge sig)))
    (catch Exception _ false)))

(defn- token-of
  "The MCP token in the first line of `f`, read by
  briko.loopback/read-token-file, or a problem string: a file that is
  missing, that its group or others may access, or that holds no RFC 6750
  bearer token of at least 32 characters."
  [sname f]
  (let [file (io/file (expand-home f))
        p (str "store " (name sname) ": :mcp-token-file " f)]
    (if-not (.isFile file)
      {:problem (str p " does not exist")}
      (try {:token (loopback/read-token-file (str file))}
           (catch clojure.lang.ExceptionInfo e
             {:problem (case (:type (ex-data e))
                         ::loopback/insecure-token-file (str p " is readable by others; chmod 600 it")
                         ::loopback/invalid-token (str p " must hold an RFC 6750 bearer token"
                                                       " (letters, digits and -._~+/) of at least 32 characters")
                         (str p ": " (ex-message e)))})))))

(defn- open-store
  "Open one store: its root, its resolved key and what it is checked
  against. Returns {:ctx … :fingerprint … :token … :origin …} or
  {:problems […]}."
  [dir sname {:keys [root org actor key mcp-token-file mcp-origin board limits]}]
  (let [p (str "store " (name sname))
        r (.getCanonicalFile (io/file (expand-home root)))
        key-path (try (secret/materialize-file (str p " :key") key dir (str (name sname) ".key"))
                      (catch clojure.lang.ExceptionInfo e {:problem (ex-message e)}))
        key-problem (when (map? key-path) (:problem key-path))
        fpr (when-not key-problem (fingerprint-of key-path))
        tok (when mcp-token-file (token-of sname mcp-token-file))
        problems (cond-> []
                   (not (store-root? r)) (conj (str p ": " r " is not a tik store"))
                   (and (store-root? r) (not (.isFile (io/file r "actors"))))
                   (conj (str p ": " r " has no actors file, so nothing it signs could be credited"))
                   key-problem (conj key-problem)
                   (and (not key-problem) (nil? fpr))
                   (conj (str p ": its :key is not a composite key; make one with `tik key generate <file>`"))
                   (and fpr (.isFile (io/file r "actors")) (not (signs-as? r key-path actor)))
                   (conj (str p ": its key is not granted to " actor " in " (io/file r "actors")))
                   (:problem tok) (conj (:problem tok)))]
    (if (seq problems)
      {:problems problems}
      {:ctx {:name (name sname) :root (str r) :key (str key-path) :actor actor :org org}
       :fingerprint fpr
       :token (:token tok)
       :origin mcp-origin
       :board? (if (some? board) board true)
       :limits limits})))

(defn- shared-key-problems
  "Stores that resolve to one key but declare different organisations:
  refused unless :allow-shared-keys names the pair."
  [opened allowed]
  (let [ok (set (map set allowed))]
    (for [[fpr group] (group-by (comp :fingerprint val) opened)
          :when fpr
          [a b] (for [x group y group :when (neg? (compare (name (key x)) (name (key y))))] [x y])
          :when (and (not= (:org (:ctx (val a))) (:org (:ctx (val b))))
                     (not (ok #{(key a) (key b)})))]
      (str "stores " (name (key a)) " (" (:org (:ctx (val a))) ") and " (name (key b))
           " (" (:org (:ctx (val b))) ") resolve to the same key; one organisation's key"
           " never signs another's store unless :allow-shared-keys names [" (key a) " " (key b) "]"))))

(defn config-path
  "Where a pipeline's `:config` lies: an absolute path or `~/…` as
  written, anything else relative to its store's root. nil when the
  pipeline names none, and the verb then reads its default file at the
  store's root."
  [root config]
  (when config
    (let [e (expand-home config)
          f (io/file e)]
      (str (if (.isAbsolute f) f (io/file root e))))))

(defn- bridge-of
  "The mail bridge a pipeline runs, \"imap\" or \"pimdir\", or nil."
  [{:keys [run]}]
  (let [[verb bridge] (:pos (args/parse-args (mapv str run)))]
    (when (and (= "bridge" verb) (#{"imap" "pimdir"} bridge))
      bridge)))

(defn- mailbox-problems
  "What keeps an IMAP pipeline's mailboxes from running under this
  backend: its config must exist and hold to the strict mailbox rules,
  and the pipeline's key must sign as every actor a mailbox may record
  mail as, or what it ingests would not verify."
  [p root cfg-path key-path]
  (let [f (io/file (or cfg-path (str (io/file root "imap.edn"))))]
    (if-not (.isFile f)
      [(str p ": its mailbox config " f " does not exist")]
      (let [cfg (try (args/read-edn-file f) (catch Exception e {::unreadable (ex-message e)}))]
        (if (::unreadable cfg)
          [(str p ": cannot read " f ": " (::unreadable cfg))]
          (let [problems (mailbox/problems cfg true)]
            (if (seq problems)
              (mapv #(str p ": " f ": " %) problems)
              (vec (for [mb (mailbox/mailboxes cfg)
                         a (mailbox/attributed-actors mb)
                         :when (not (signs-as? root key-path a))]
                     (str p ": mailbox " (:id mb) " records mail as " a
                          ", but the pipeline's key is not granted to " a " in " (io/file root "actors")))))))))))

(defn- pimdir-problems
  "What keeps a pimdir pipeline from running under this backend: its
  config must exist and hold to the strict rules (DKIM pinned, a default
  actor), and the pipeline's key must sign as every actor it may record
  mail as."
  [p root cfg-path key-path]
  (let [f (io/file (or cfg-path (str (io/file root "pimdir.edn"))))]
    (if-not (.isFile f)
      [(str p ": its pimdir config " f " does not exist")]
      (let [cfg (try (args/read-edn-file f) (catch Exception e {::unreadable (ex-message e)}))]
        (if (::unreadable cfg)
          [(str p ": cannot read " f ": " (::unreadable cfg))]
          (let [problems (pimdir/problems cfg true)]
            (if (seq problems)
              (mapv #(str p ": " f ": " %) problems)
              (vec (for [a (mailbox/attributed-actors cfg)
                         :when (not (signs-as? root key-path a))]
                     (str p ": " f " records mail as " a
                          ", but the pipeline's key is not granted to " a " in " (io/file root "actors")))))))))))

(defn schedule-settings
  "The milliseconds a checked pipeline runs by: what the scheduler works
  with, or an :on-change pipeline's quiet time and timeout."
  [{:keys [every jitter timeout watch on-change quiet]}]
  (cond
    watch nil
    on-change {:quiet-ms (or (duration-ms quiet) default-quiet-ms)
               :timeout-ms (duration-ms timeout)}
    :else (let [every-ms (duration-ms every)]
            {:every-ms every-ms
             :jitter-ms (schedule/jitter-ms every-ms (duration-ms jitter))
             :timeout-ms (duration-ms timeout)})))

(defn pipeline-key-problems
  "Pipelines of stores with different organisations that resolve to one
  key: one organisation's delegate key never signs for another's, unless
  :allow-shared-keys names the pair of stores."
  [pipelines opened orgs allowed]
  (let [ok (set (map set allowed))
        rows (for [[pl {:keys [fingerprint]}] (map vector pipelines opened) :when fingerprint]
               {:id (:id pl) :store (:store pl) :fpr fingerprint})]
    (distinct
     (for [[_ group] (group-by :fpr rows)
           a group b group
           :when (and (neg? (compare (str (:id a)) (str (:id b))))
                      (not= (orgs (:store a)) (orgs (:store b)))
                      (not (ok #{(:store a) (:store b)})))]
       (str "pipelines " (pr-str (:id a)) " (" (orgs (:store a)) ") and " (pr-str (:id b))
            " (" (orgs (:store b)) ") sign with the same key; give each organisation its own"
            " delegate key, or name [" (:store a) " " (:store b) "] in :allow-shared-keys")))))

(defn- reclaim-problem
  "Why an :on-change pipeline may not reclaim for the role its :run names,
  when the role source of the store `ctx` is refused or names the role, or
  nil. A role only definitions name is judged ticket by ticket when a
  probe runs."
  [{:keys [on-change run]} ctx actor]
  (when-let [role (when on-change (some-> (:reclaim (:opts (args/parse-args run))) reclaim/role-named))]
    (try
      (let [bindings (context/with-store ctx
                       (membership/bindings
                        (membership/resolve (core/the-store)
                                            {:root (:root ctx) :pin (core/register-pin) :now core/now})))]
        (when (contains? bindings role) (reclaim/refusal role actor bindings [])))
      (catch clojure.lang.ExceptionInfo e
        (if (membership/refusal? e) (ex-message e) (throw e))))))

(defn- open-pipeline
  "A pipeline's context: its store's, with :as as the actor and its own
  :key when it names one, checked against that store's actors file."
  [dir stores {:keys [id store as config] pkey :key :as pl}]
  (let [{:keys [ctx]} (get stores store)
        actor (or as (:actor ctx))
        p (str "pipeline " (pr-str id))
        key-path (if pkey
                   (try (secret/materialize-file (str p " :key") pkey dir (str "pipeline-" (name id) ".key"))
                        (catch clojure.lang.ExceptionInfo e {:problem (ex-message e)}))
                   (:key ctx))
        cfg-path (config-path (:root ctx) config)]
    (cond
      (map? key-path) {:problems [(:problem key-path)]}
      (not (signs-as? (:root ctx) key-path actor))
      {:problems [(str p ": its key is not granted to " actor " in store " (:name ctx) "'s actors file")]}
      (and cfg-path (not (.isFile (io/file cfg-path))))
      {:problems [(str p ": its :config " cfg-path " does not exist")]}
      :else
      (let [role-problem (reclaim-problem pl ctx actor)
            mail (case (bridge-of pl)
                   "imap" (mailbox-problems p (:root ctx) cfg-path key-path)
                   "pimdir" (pimdir-problems p (:root ctx) cfg-path key-path)
                   nil)]
        (if (or role-problem (seq mail))
          {:problems (if role-problem [(str p ": " role-problem)] mail)}
          {:pipeline (merge (assoc pl :as actor
                                   :tik/store (assoc ctx :actor actor :key (str key-path)))
                            (when cfg-path {:config-path cfg-path})
                            (schedule-settings pl))
           :fingerprint (fingerprint-of key-path)})))))

(defn environment-problems
  "A multi-store backend refuses to start with a store variable in its
  environment, since code that runs outside a store context would read
  it, or with a bridge's secret variable, which every store's pipelines
  would inherit."
  [env]
  (concat
   (for [n (sort context/store-variables) :when (some? (get env n))]
     (str n " is set; a multi-store backend takes every store, key and actor from its config,"
          " so unset it"))
   (for [n (sort context/bridge-secret-variables) :when (some? (get env n))]
     (str n " is set; every store's pipelines would inherit it, so name the secret in the"
          " bridge's config ({:command …} or {:credential …}) and unset it"))))

(defn open-stores!
  "Open every store and pipeline of a checked config. Returns
  {:stores {name {:ctx :token :board?}} :pipelines [...]} or
  {:problems [...]}: one store that cannot open refuses them all."
  [cfg env]
  (let [env-problems (environment-problems env)]
    (if (seq env-problems)
      {:problems (vec env-problems)}
      (let [dir (private-runtime-dir!)
            opened (into (sorted-map) (for [[sname s] (:stores cfg)] [sname (open-store dir sname s)]))
            store-problems (mapcat (comp :problems val) opened)]
        (if (seq store-problems)
          {:problems (vec store-problems)}
          (let [pls (mapv #(open-pipeline dir opened %) (:pipelines cfg []))
                orgs (into {} (for [[n {:keys [ctx]}] opened] [n (:org ctx)]))
                key-problems (concat
                              (shared-key-problems opened (:allow-shared-keys cfg []))
                              ;; a pipeline key belongs to its store's organisation as well
                              (for [[pl {:keys [fingerprint]}] (map vector (:pipelines cfg) pls)
                                    :when fingerprint
                                    [n {other :fingerprint}] opened
                                    :when (and (= fingerprint other)
                                               (not= (orgs n) (orgs (:store pl))))]
                                (str "pipeline " (pr-str (:id pl)) " signs with the key of store "
                                     (name n) ", another organisation's"))
                              (pipeline-key-problems (:pipelines cfg) pls orgs (:allow-shared-keys cfg [])))
                problems (concat (mapcat :problems pls) key-problems)]
            (if (seq problems)
              {:problems (vec problems)}
              {:stores (into {} (for [[n o] opened] [(name n) (select-keys o [:ctx :token :origin :board? :limits])]))
               :pipelines (mapv :pipeline pls)})))))))

;; ------------------------------------------------------------ git export

(defn- checkout-top
  "The top directory of the git checkout holding `root`, or nil."
  [root]
  (try
    (let [r (bgit/git ["-C" (str root) "rev-parse" "--show-toplevel"] {:timeout-ms 30000})]
      (when (zero? (long (:exit r)))
        (.getCanonicalFile (io/file (str/trim (:out r))))))
    (catch Exception _ nil)))

(defn open-exports
  "The git export jobs of a checked config whose stores `opened` opened:
  {:jobs [{:ctx :settings :ssh-key :checkout}]} or {:problems [...]}.
  The export commits in the top of a git checkout: the :checkout the
  block names, which the store of any backend is written into, or else
  the store's own root, which must then be a file store. The checkout is
  never the root of the store it exports, since the file store's
  tickets/ beside a tik.db would make the store's shape ambiguous. A
  deploy :key must be an OpenSSH private key; it is resolved into the
  private runtime directory `dir`."
  [cfg opened dir]
  (let [rows (for [[sname x] (sort-by key (:export cfg))
                   :let [{:keys [ctx]} (get opened (name sname))
                         p (str "export " (name sname))
                         root (.getCanonicalFile (io/file (str (:root ctx))))
                         checkout (when (contains? x :checkout)
                                    (.getCanonicalFile (io/file (expand-home (:checkout x)))))
                         target (or checkout root)
                         top (checkout-top target)
                         key-path (when (contains? x :key)
                                    (try (secret/materialize-file (str p " :key") (:key x) dir
                                                                  (str "export-" (name sname) ".key"))
                                         (catch clojure.lang.ExceptionInfo e {:problem (ex-message e)})))
                         problems (cond-> []
                                    (and (nil? checkout) (.isFile (io/file root "tik.db")))
                                    (conj (str p ": " root " holds a tik.db, which has no files of its own"
                                               " to commit; name the git checkout to export it into as :checkout"))
                                    (= checkout root)
                                    (conj (str p ": :checkout names the store's own root; leave it out"
                                               " to export a file store from its own checkout"))
                                    (nil? top)
                                    (conj (str p ": " target " is not in a git checkout"))
                                    (and top (not= top target))
                                    (conj (str p ": " target " is not the top of its git checkout (" top ")"))
                                    (map? key-path) (conj (:problem key-path))
                                    (and (string? key-path) (nil? (ssh-fingerprint-of key-path)))
                                    (conj (str p ": its :key is not an OpenSSH private key")))]]
               (if (seq problems)
                 {:problems problems}
                 {:job (cond-> {:ctx ctx :settings (export-plan/settings x (:actor ctx))}
                         key-path (assoc :ssh-key (str key-path))
                         checkout (assoc :checkout (str checkout)))}))]
    (if-let [ps (seq (mapcat :problems rows))]
      {:problems (vec ps)}
      {:jobs (mapv :job rows)})))
