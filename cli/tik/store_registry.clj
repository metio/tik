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
  the actor this host acts as in it. For a store on disk, `:key`,
  `:mcp-token-file` and `:board` are read only by `tik-server backend`, which
  serves the stores its config names from here. `:anchor`, the hex SHA-256
  of the store's migration anchor (ADR 0055 point 9), pins that anchor for
  `tik verify` as `--expect-anchor` does. `:register-root`, a vector of
  the composite key fingerprints that root the store's role register
  (ADR 0039), pins that register for every reader of this host; `tik
  register pin` writes it.

  A store named by `:url` is opened through its replica, the same
  directory a URL in TIK_ROOT stands for (tik.replica-store
  `url-replica-dir`), cloned on first use (tik.remote). Its `:actor` and
  `:key` sign the connection assertions this host sends to the server and
  the events it writes, unless --actor, TIK_ACTOR, --key or TIK_KEY name
  others. `:key` is a file path or a secret spec reading a file, a
  credential or a command (briko.secret).

  `:mode :direct` on a `:url` entry keeps no replica (ADR 0062): every
  verb asks the server (tik.direct), and the entry has no `:root`. Two
  names may share one `:url` only when every entry of it is direct and
  each names an `:actor` and a `:key` of its own: one host acting as
  several actors in one store, selected by name or by --actor/TIK_ACTOR.
  `:mode :replica`, the default, is the replica above.

  The CLI picks its store in this order: TIK_ROOT; then the store named by
  `tik --store <name>` or TIK_STORE, the flag first; then the upward
  directory walk. The registry is read only when a name is given, so a
  host without one, or a command run without a name, behaves as if the
  registry did not exist. A malformed registry refuses every lookup by
  name rather than resolving a name it may have misread."
  (:require [briko.edn :as bedn]
            [briko.fs :as bfs]
            [briko.net :as net]
            [briko.paths :as paths]
            [briko.secret :as secret]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.context :as context]
            [tik.identity :as identity]
            [tik.register :as register]
            [tik.replica-store :as replica])
  (:import (java.net URI)))

(def name-pattern
  "A store name: it becomes the URL path /s/<name>/ of a backend."
  #"[a-z0-9][a-z0-9._-]{0,62}")

(def ^:private entry-keys #{:root :url :mode :org :actor :key :mcp-token-file :board :anchor :register-root})

(defn path
  "Where this host's registry lies."
  []
  (str (io/file (paths/config-home) "tik" "stores.edn")))

(defn- text? [x] (and (string? x) (not (str/blank? x))))

(defn url-problem
  "Why `s` cannot name a store on a tik server, or nil: it must be an
  absolute https URL, or http to a loopback address, where `tik-server serve`
  listens, with no credentials, query or fragment."
  [s]
  (let [^URI u (try (URI. (str s)) (catch Exception _ nil))
        scheme (some-> u .getScheme str/lower-case)]
    (cond
      (not (text? s)) "is not a URL"
      (or (nil? u) (not (.isAbsolute u)) (str/blank? (.getHost u)))
      "is not an absolute URL with a host"
      (not (#{"https" "http"} scheme)) "must use https"
      (and (= "http" scheme) (not (net/loopback-host? (.getHost u))))
      "must use https; http is accepted only to a loopback address"
      (.getRawUserInfo u) "may not carry credentials"
      (or (.getRawQuery u) (.getRawFragment u)) "may not carry a query or fragment")))

(defn- key-spec?
  "Whether x names a signing key: a path, or a secret spec reading a
  file, a credential or a command."
  [x]
  (or (text? x)
      (and (secret/spec? x) (some #{:file :credential :command} (keys x)))))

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

        (and (contains? e :mode) (not (#{:replica :direct} (:mode e))))
        (conj (str p ": :mode must be :replica, a verified replica of the store (the default), or :direct, no local copy of it"))

        (and (= :direct (:mode e)) (not (contains? e :url)))
        (conj (str p ": :mode :direct needs :url, the server that holds the store"))

        (and (contains? e :url) (contains? e :key) (not (key-spec? (:key e))))
        (conj (str p ": :key must be a file path, {:file …}, {:credential …} or {:command …}"))

        (not (text? (:org e)))
        (conj (str p ": needs :org, the organisation the store belongs to"))

        (not (identity/principal? (:actor e)))
        (conj (str p ": needs :actor, a principal of letters, digits and ._@+-, or a canonical"
                   " SPIFFE ID spiffe://<trust domain>/<path>, at most 1022 bytes"))

        (and (contains? e :anchor) (not (and (string? (:anchor e)) (re-matches #"[0-9a-f]{64}" (:anchor e)))))
        (conj (str p ": :anchor must be the migration anchor's SHA-256, 64 lower-case hex characters"))

        (and (contains? e :register-root)
             (not (let [r (:register-root e)]
                    (and (vector? r) (seq r) (every? register/fingerprint? r) (apply distinct? r)))))
        (conj (str p ": :register-root must be a vector of distinct root fingerprints, each 64 lower-case hex characters"))))))

(defn canonical-root
  "The canonical path of a store root as written, with a leading ~ expanded."
  [root]
  (.getCanonicalPath (io/file (paths/expand-home (str root)))))

(defn- direct-actors-apart
  "Whether the entries `es`, which name one :url, may share it: each is
  in direct mode, acts as an actor of its own and names a key of its own.
  Direct mode keeps no replica, so the entries share no directory, and
  each is one actor's connection to the server."
  [es]
  (and (every? #(= :direct (:mode %)) es)
       (apply distinct? (map (comp str :actor) es))
       (every? #(some? (:key %)) es)
       (apply distinct? (map :key es))))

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
          named-twice (fn [k f & [shared?]]
                        (for [[v ns] (group-by second
                                               (for [[n e] stores
                                                     :when (and (map? e) (text? (get e k)))]
                                                 [n (f (get e k))]))
                              :when (and (< 1 (count ns))
                                         (not (and shared? (shared? (map #(get stores (first %)) ns)))))]
                          (str "stores " (str/join " and " (sort (map (comp name first) ns)))
                               " name the same " (name k) " " v)))]
      (-> problems
          (into (named-twice :root canonical-root))
          (into (named-twice :url identity direct-actors-apart))))))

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
  "The entry named `n` in `reg`, with :name added and :root canonical; an
  entry naming a remote store by :url gets the directory of its replica
  as :root. Throws when the registry is absent or the name unknown."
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

        (= :direct (:mode e))
        (assoc e :name n)

        (:url e)
        (assoc e :name n :root (replica/url-replica-dir (:url e)))

        :else (assoc e :name n :root (canonical-root (:root e)))))))

(defn direct-entry-for-actor
  "The direct-mode entry of `reg` that serves the same :url as entry `e`
  and acts as `actor`, with :name added, or nil when the registry names
  none. An actor is chosen per invocation only among these entries, each
  of which holds that actor's key."
  [reg e actor]
  (first (for [[n x] (sort-by (comp name key) (:stores reg))
               :when (and (map? x) (= :direct (:mode x)) (= (:url e) (:url x))
                          (= (str actor) (str (:actor x))))]
           (assoc x :name (name n)))))

(defn named-entry
  "The registry entry the store name selects, when TIK_ROOT does not
  already decide the store; nil when no name is given or TIK_ROOT is set."
  []
  (when-not (context/env "TIK_ROOT")
    (when-let [n (selected-name)]
      (lookup (read-registry) n))))

(defn entry-for-root
  "The name and entry of the registered store whose root is `root`, a
  store on disk or the replica of a store named by :url, or nil when the
  registry names none (or does not exist)."
  [reg root]
  (when (and reg root)
    (let [r (canonical-root root)
          root-of #(if (:url %) (replica/url-replica-dir (:url %)) (:root %))]
      (first (for [[n e] (sort-by (comp name key) (:stores reg))
                   :when (and (map? e) (text? (root-of e)) (= r (canonical-root (root-of e))))]
               (assoc e :name (name n) :root r))))))

(defn pin-register!
  "Write `roots`, the root fingerprints of a role register, as the
  :register-root of the entry that names the store at `root`. Answers the
  entry's name, or nil, with nothing written, when the registry names no
  such store. The file is written anew from what it holds, so a comment in
  it is lost; the former text is kept beside it as stores.edn.bak."
  [root roots]
  (let [f (io/file (path))
        reg (read-registry)]
    (when-let [{n :name} (entry-for-root reg root)]
      (let [changed (assoc-in reg [:stores (keyword n) :register-root] (vec (sort (distinct roots))))]
        (when-let [problems (seq (check changed))]
          (throw (ex-info (str "refusing to write " f ":\n  " (str/join "\n  " problems))
                          {:reason :registry/malformed :path (str f) :problems (vec problems)})))
        (when (not= reg changed)
          (bfs/atomic-write! (str f ".bak") (java.nio.file.Files/readAllBytes (.toPath f)))
          (bfs/atomic-write! (str f) (.getBytes ^String (bedn/write-pretty changed {:width 72 :sort-keys? true})
                                                "UTF-8"))
          (reset! cache nil))
        n))))

(def ^:private remote-keys
  "The key file each :key spec of a remote entry resolved to in this
  process, so a command that signs several times runs a key command once."
  (atom {}))

(defn- private-dir
  "A new directory only its owner can enter, removed when the process
  exits, for a key a command printed."
  ^java.io.File []
  (let [d (.toFile (java.nio.file.Files/createTempDirectory
                    "tik-key"
                    (into-array java.nio.file.attribute.FileAttribute
                                [(java.nio.file.attribute.PosixFilePermissions/asFileAttribute
                                  (java.nio.file.attribute.PosixFilePermissions/fromString "rwx------"))])))]
    (.deleteOnExit d)
    d))

(defn remote-key
  "The key file of the remote store entry `e` (one `lookup` returned), or
  nil when it is no :url entry or names no :key. A path or {:file …} is
  that file, with a leading ~ expanded; {:credential …} the credential's
  file; {:command …} a file holding what the command printed, in a
  private directory removed when the process exits."
  [e]
  (when (and (:url e) (some? (:key e)))
    (let [spec (let [k (:key e)]
                 (cond (string? k) (paths/expand-home k)
                       (and (map? k) (string? (:file k))) (update k :file paths/expand-home)
                       :else k))]
      (or (get @remote-keys spec)
          (let [what (str "store " (:name e) " :key")
                f (if (and (map? spec) (contains? spec :command))
                    (let [d (private-dir)
                          p (secret/materialize-file what spec (str d) "key")]
                      (.deleteOnExit (java.io.File. (str p)))
                      p)
                    (secret/materialize-file what spec nil "key"))]
            (swap! remote-keys assoc spec (str f))
            (str f))))))
