;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store-registry
  "The stores of one host, by name: `$XDG_CONFIG_HOME/tik/stores.edn`
  (`~/.config/tik/stores.edn` by default).

    {:stores
     {:metio {:root \"~/git/github.com/metio/.tik\" :org \"metio\" :actor \"claude\"
              :key {:command [\"pasejo\" \"secret\" \"show\" \"tik/metio/claude\"]}}
      :hosted {:url \"https://tik.example.org/s/metio\" :org \"metio\" :actor \"seb\"}}}

  Each entry names a store on this host's disk (`:root`, the store root
  itself: a `.tik` directory or one holding `tickets/` or `tik.db`) or a
  store a tik server serves (`:url`), the organisation it belongs to and
  the actor this host acts as in it. `:key`, `:mcp-token-file` and
  `:board` are read only by `tik backend`, which serves the stores its
  config names from here.

  The CLI picks its store in this order: TIK_ROOT; then the store named by
  `tik --store <name>` or TIK_STORE, the flag first; then the upward
  directory walk. The registry is read only when a name is given, so a
  host without one, or a command run without a name, behaves as if the
  registry did not exist. A malformed registry refuses every lookup by
  name rather than resolving a name it may have misread."
  (:require [briko.loopback :as loopback]
            [briko.paths :as paths]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.context :as context]
            [tik.identity :as identity])
  (:import (java.net URI)))

(def name-pattern
  "A store name: it becomes the URL path /s/<name>/ of a backend."
  #"[a-z0-9][a-z0-9._-]{0,62}")

(def ^:private entry-keys #{:root :url :org :actor :key :mcp-token-file :board})

(defn path
  "Where this host's registry lies."
  []
  (str (io/file (paths/config-home) "tik" "stores.edn")))

(defn- text? [x] (and (string? x) (not (str/blank? x))))

(defn url-problem
  "Why `s` cannot name a store on a tik server, or nil: it must be an
  absolute https URL, or http to a loopback address, where `tik serve`
  listens, with no credentials, query or fragment."
  [s]
  (let [^URI u (try (URI. (str s)) (catch Exception _ nil))
        scheme (some-> u .getScheme str/lower-case)]
    (cond
      (not (text? s)) "is not a URL"
      (or (nil? u) (not (.isAbsolute u)) (str/blank? (.getHost u)))
      "is not an absolute URL with a host"
      (not (#{"https" "http"} scheme)) "must use https"
      (and (= "http" scheme) (not (loopback/loopback-literal? (.getHost u))))
      "must use https; http is accepted only to a loopback address"
      (.getRawUserInfo u) "may not carry credentials"
      (or (.getRawQuery u) (.getRawFragment u)) "may not carry a query or fragment")))

(defn- unknown [allowed m]
  (seq (sort (map pr-str (remove allowed (keys m))))))

(defn- entry-problems
  "Problems with the entry e named sname."
  [sname e]
  (let [p (str "store " (if (keyword? sname) (name sname) (pr-str sname)))]
    (if-not (map? e)
      [(str p ": must be a map")]
      (cond-> []
        (not (and (keyword? sname) (re-matches name-pattern (name sname))))
        (conj (str p ": a store name is a keyword of lower-case letters, digits and ._-"))

        (unknown entry-keys e)
        (conj (str p ": unknown key(s) " (str/join ", " (unknown entry-keys e))))

        (= (contains? e :root) (contains? e :url))
        (conj (str p ": needs exactly one of :root, the store's directory, and :url, the server that serves it"))

        (and (contains? e :root) (not (text? (:root e))))
        (conj (str p ": :root must be a path"))

        (and (contains? e :url) (url-problem (:url e)))
        (conj (str p ": :url " (pr-str (:url e)) " " (url-problem (:url e))))

        (not (text? (:org e)))
        (conj (str p ": needs :org, the organisation the store belongs to"))

        (not (identity/principal? (:actor e)))
        (conj (str p ": needs :actor, a principal of letters, digits and ._@+-"))))))

(defn canonical-root
  "The canonical path of a store root as written, with a leading ~ expanded."
  [root]
  (.getCanonicalPath (io/file (paths/expand-home (str root)))))

(defn check
  "Every problem with a parsed registry, as strings; empty when it may be
  used. Pure apart from canonicalising roots to find two names for one
  store."
  [reg]
  (cond
    (not (map? reg)) ["the registry must be a map {:stores {…}}"]
    (unknown #{:stores} reg) [(str "unknown key(s) " (str/join ", " (unknown #{:stores} reg)))]
    (not (map? (:stores reg))) [":stores must map store names to their entries"]
    :else
    (let [stores (:stores reg)
          problems (vec (mapcat (fn [[n e]] (entry-problems n e)) (sort-by (comp str key) stores)))
          named-twice (fn [k f]
                        (for [[v ns] (group-by second
                                               (for [[n e] stores
                                                     :when (and (map? e) (text? (get e k)))]
                                                 [n (f (get e k))]))
                              :when (< 1 (count ns))]
                          (str "stores " (str/join " and " (sort (map (comp name first) ns)))
                               " name the same " (name k) " " v)))]
      (-> problems
          (into (named-twice :root canonical-root))
          (into (named-twice :url identity))))))

(def ^:private cache
  "The last registry read, with the path and modification time it was
  read at, so a long-running process sees an edited file."
  (atom nil))

(defn read-registry
  "The registry at `(path)`, checked: nil when the file does not exist.
  Throws an ex-info naming the file and every problem when it is
  malformed."
  []
  (let [f (io/file (path))]
    (when (.isFile f)
      (let [stamp [(str f) (.lastModified f)]
            hit @cache]
        (if (= stamp (:stamp hit))
          (:registry hit)
          (let [reg (try (canonical/parse (slurp f))
                         (catch Exception e
                           (throw (ex-info (str "malformed EDN in " f " — " (ex-message e))
                                           {:reason :registry/malformed :path (str f)}))))
                problems (check reg)]
            (when (seq problems)
              (throw (ex-info (str "the store registry " f " is malformed:\n  " (str/join "\n  " problems))
                              {:reason :registry/malformed :path (str f) :problems problems})))
            (reset! cache {:stamp stamp :registry reg})
            reg))))))

(def ^:dynamic *selected*
  "The store name `tik --store <name>` gave this invocation, or nil."
  nil)

(defn selected-name
  "The store name this invocation asks for: --store, else TIK_STORE."
  []
  (let [n (or *selected* (context/env "TIK_STORE"))]
    (when-not (str/blank? n) n)))

(defn lookup
  "The entry named `n` in `reg`, with :name added and :root canonical.
  Throws when the registry is absent, the name unknown, or the entry a
  remote store, which this tik cannot open."
  [reg n]
  (let [f (path)]
    (when-not (re-matches name-pattern (str n))
      (throw (ex-info (str "store name " (pr-str n) " is not a store name (lower-case letters, digits and ._-)")
                      {:reason :registry/bad-name :name n})))
    (when-not reg
      (throw (ex-info (str "no store registry at " f "; --store and TIK_STORE name a store in it")
                      {:reason :registry/absent :name n :path f})))
    (let [e (get-in reg [:stores (keyword n)])]
      (cond
        (nil? e)
        (throw (ex-info (str "no store named " n " in " f " (it names "
                             (str/join ", " (sort (map name (keys (:stores reg))))) ")")
                        {:reason :registry/unknown-store :name n :path f}))

        (:url e)
        (throw (ex-info (str "store " n " is served at " (:url e)
                             "; this tik has no remote mode to open it with (ADR 0050 part 10, step 4)")
                        {:reason :registry/remote-store :name n :url (:url e)}))

        :else (assoc e :name n :root (canonical-root (:root e)))))))

(defn named-entry
  "The registry entry the store name selects, when TIK_ROOT does not
  already decide the store; nil when no name is given or TIK_ROOT is set."
  []
  (when-not (context/env "TIK_ROOT")
    (when-let [n (selected-name)]
      (lookup (read-registry) n))))

(defn entry-for-root
  "The name and entry of the registered local store whose root is `root`,
  or nil when the registry names none (or does not exist)."
  [reg root]
  (when (and reg root)
    (let [r (canonical-root root)]
      (first (for [[n e] (sort-by (comp name key) (:stores reg))
                   :when (and (:root e) (= r (canonical-root (:root e))))]
               (assoc e :name (name n) :root r))))))
