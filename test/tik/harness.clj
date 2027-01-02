;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.harness
  "Shared test plumbing: temp stores, the two ways to run a tik command
  (in this JVM, or as a babashka process), and the
  clean-output predicate. Every integration test builds the same three
  things — a temp dir, an env map carrying TIK_ROOT/TIK_ACTOR, and a
  stack-trace regex — and each had drifted apart across files; one home
  keeps the contract (and especially the forbidden-output token list)
  from skewing between suites."
  (:require [briko.ssh-sign :as ssh-sign]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [tik.composite-key :as ck]
            [tik.event :as event]
            [tik.process :as process]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (clojure.lang LineNumberingPushbackReader)
           (java.io File StringReader)
           (java.nio.file Files LinkOption)
           (java.nio.file.attribute FileAttribute)
           (java.time Instant ZoneOffset)
           (java.time.format DateTimeFormatter)))

(def sample-register
  "Who is in a role, for tests that drive the sample processes.

  The definitions ship their roles EMPTY: who is in one is organisation
  state, not a rule of the process, so it lives in a store's register
  (`roles.edn`) rather than inside the hash a ticket pinned. A test of a
  signature stage therefore supplies the staffing it needs, exactly as
  the register does — taking it from the definition only ever worked by
  accident of the definition also being this store's own copy."
  {:triager    {:members ["seb"]}
   :billing    {:members ["billing"]}
   :maintainer {:members ["seb"]}})

(defn sample-roles
  "`proc`'s roles as this suite staffs them."
  [proc]
  (process/resolve-roles (:process/roles proc {}) sample-register))

;; ---- temp directories: one root per run, removed whatever the outcome ----
;;
;; Every temp directory and file a test makes lives under one root directory
;; per JVM, so a run adds at most one entry to java.io.tmpdir and removing
;; that entry removes everything the run made. The root goes when the JVM
;; exits (a shutdown hook, which runs after a failing or throwing test as
;; well as a passing one) and when kaocha finishes a run (`post-run`, for a
;; REPL that keeps the JVM alive); the next temp-dir! makes a fresh one.
;;
;; A command that `run-tik!` runs in this JVM makes its own temp files in the
;; JVM's java.io.tmpdir, which is fixed when the JVM starts: they land beside
;; the root, and removing them is up to the command. A test of that removal
;; looks where the command put them, or uses `run-tik-process!`, whose
;; process has the root as its temp directory.

(defn delete-tree!
  "Remove `f` and everything below it. Symbolic links are removed, never
  followed, so a test that plants one cannot make this delete its target."
  [^File f]
  (when (.isDirectory f)
    (when-not (Files/isSymbolicLink (.toPath f))
      (doseq [^File c (.listFiles f)] (delete-tree! c))))
  (.delete f))

(defonce ^:private root-state (atom nil))

(defn temp-root!
  "This run's temp root as a File, made on first use. Subprocesses the
  suite starts get it as their temp directory (run-tik-process!)."
  ^File []
  (locking root-state
    (let [^File r @root-state]
      (if (and r (.isDirectory r))
        r
        (let [r (.toFile (Files/createTempDirectory "tik-test-run" (make-array FileAttribute 0)))]
          (reset! root-state r)
          r)))))

(defn delete-temp-root!
  "Remove this run's temp root and everything any test put below it."
  []
  (locking root-state
    (when-let [r @root-state]
      (delete-tree! r)
      (reset! root-state nil))))

(defonce shutdown-hook
  ;; the JVM's exit removes the root whatever the run's outcome
  (let [t (Thread. ^Runnable delete-temp-root!)]
    (.addShutdownHook (Runtime/getRuntime) t)
    t))

(defn post-run
  "kaocha post-run hook: the run is over, so is its temp root."
  [result]
  (delete-temp-root!)
  result)

(defn temp-dir!
  "A fresh temp directory as a File, below this run's temp root."
  (^File [] (temp-dir! "tik-test"))
  (^File [prefix]
   (.toFile (Files/createTempDirectory (.toPath (temp-root!)) prefix
                                       (make-array FileAttribute 0)))))

(defn temp-file!
  "A fresh empty temp file as a File, below this run's temp root."
  ^File [prefix suffix]
  (File/createTempFile prefix suffix (temp-root!)))

(defn keygen!
  "Make an unencrypted key pair at `key-file`, its public half beside it
  as <key-file>.pub, through briko.ssh-sign/generate-key!, and return the
  public key line. `type` is :ed25519 (the default), :ecdsa or :rsa, and
  `comment` ends the public key line (empty when not given)."
  ([key-file] (keygen! key-file nil))
  ([key-file {:keys [type comment]}]
   (let [f (io/file key-file)]
     (:pubkey (ssh-sign/generate-key! (.getParentFile (.getAbsoluteFile f))
                                      {:name (.getName f)
                                       :type (or type :ed25519)
                                       :comment (or comment "")})))))

(defonce ^:private composite-keys (atom {}))

(defn composite-key!
  "The key file of this run's composite test key named `n` (default
  \"test\"), generated with tik.composite-key/generate! below the run's
  temp root on first use and again whenever that file is gone:
  {:file :public-key :line}, where :line is its public key line. Every
  write signs with a composite key (ADR 0055), so the suite's writers
  share these instead of making one per test."
  ([] (composite-key! "test"))
  ([n]
   (locking composite-keys
     (let [k (get @composite-keys n)]
       (if (and k (.isFile (io/file (:file k))))
         k
         (let [dir (.toFile (Files/createTempDirectory (.toPath (temp-root!)) "tik-composite-key"
                                                       (make-array FileAttribute 0)))
               {:keys [file public-key]} (ck/generate! (str (io/file dir n)))
               k {:file file :public-key public-key :line (ck/public-key-line public-key)}]
           (swap! composite-keys assoc n k)
           k))))))

(defn test-key
  "The path of this run's default composite test key (`composite-key!`)."
  []
  (:file (composite-key!)))

(defn composite-actors-line
  "The `actors` line granting the composite test key named `n` (default
  \"test\") to `actor` in `namespaces` (default tik-event)."
  ([actor] (composite-actors-line actor "test"))
  ([actor n] (composite-actors-line actor n ["tik-event"]))
  ([actor n namespaces]
   (ck/actors-line actor namespaces (:public-key (composite-key! n)))))

(defn grant-composite!
  "Append to the actors file of the store at `root` the line granting the
  composite test key named `n` (default \"test\") to `actor` for
  tik-event."
  ([root actor] (grant-composite! root actor "test"))
  ([root actor n]
   (spit (io/file (str root) "actors") (str (composite-actors-line actor n) "\n") :append true)))

(defn- harness-key-of
  "This run's composite key with the fingerprint `fpr`, or nil."
  [fpr]
  (some (fn [[_ k]] (when (= fpr (ck/fingerprint (:public-key k))) k)) @composite-keys))

(defn actor-key!
  "The composite key of this run a write by `actor` into the store at
  `root` signs with, so that derivation credits it (ADR 0055 point 6):

  - the harness key `actors` already registers for `actor`, when it
    registers one;
  - the default test key, when `actors` registers only keys the harness
    does not hold for `actor`, so a fixture that registered a key of its
    own keeps the write it set up;
  - otherwise the key named `actor-<actor>`, registered for `actor` with
    tik-event on the way. One key registered for two actors speaks for
    neither, so every actor gets a key of its own. A store that had no
    `actors` file also gets `definitions.edn` with {:pin :any}, since an
    `actors` file that registers anybody otherwise asks every definition
    to be published (ADR 0054).

  Nothing is registered when `root` is not a directory or `actor` cannot
  stand in an `actors` line; the default test key is returned."
  [root actor]
  (let [dir (io/file (str root))
        f (io/file dir "actors")
        regs (when (.isFile f) (:keys (ck/read-actors (slurp f))))
        own (filter #(= actor (:actor %)) regs)]
    (cond
      (seq own) (or (some #(harness-key-of (:fingerprint %)) own) (composite-key!))
      (not (.isDirectory dir)) (composite-key!)
      :else
      (let [k (composite-key! (str "actor-" actor))
            line (try (ck/actors-line actor ["tik-event"] (:public-key k))
                      (catch Exception _ nil))]
        (if-not line
          (composite-key!)
          (locking composite-keys
            (when-not (.isFile f)
              (let [defs (io/file dir "definitions.edn")]
                (when-not (.exists defs) (spit defs "{:pin :any}\n"))))
            (spit f (str line "\n") :append true)
            k))))))

(def ^:private store-files
  "What `credited-copy!` copies of a store root: its tickets and the
  files a derivation or a verification reads."
  ["tickets" "processes" "templates" "roles.edn" "role-register" "actors" "definitions.edn"
   "oidc.edn" "jwks" "write-policy.edn"])

(defn copy-tree!
  "Copy the file or directory `src` to `dst`, skipping symbolic links."
  [^File src ^File dst]
  (cond
    (Files/isSymbolicLink (.toPath src)) nil
    (.isDirectory src)
    (do (.mkdirs dst)
        (doseq [^File f (.listFiles src)]
          (copy-tree! f (io/file dst (.getName f)))))
    :else
    (do (io/make-parents dst)
        (io/copy src dst))))

(defonce ^:private credited-copies (atom {}))

(defn credited-copy!
  "A copy of the store at `src` below the run's temp root in which every
  event carries a composite signature by its own actor's key from
  `actor-key!`, registered in the copy's `actors`: a checked-in store,
  such as the repository's own or a conformance corpus case, holds
  events no composite key signed, and derivation credits none of them
  (ADR 0055 point 6). Made once per run and `src`; treat it as read-only."
  ^File [src]
  (let [k (str (.getCanonicalFile (io/file (str src))))]
    (locking credited-copies
      (or (get @credited-copies k)
          (let [dst (temp-dir! "tik-credited")
                s (fstore/file-store (str dst))
                sign (requiring-resolve 'tik.event-signature/signed)]
            (doseq [n store-files
                    :let [f (io/file k n)]
                    :when (.exists f)]
              (copy-tree! f (io/file dst n)))
            (doseq [id (store/ticket-ids s)
                    e (store/events s id)
                    :let [bytes (store/event-bytes s id (:event/id e))
                          key-file (:file (actor-key! dst (:event/actor e)))
                          {:keys [name signature]} (sign key-file (:event/id e) bytes)]]
              (store/put-sidecar! s id name signature))
            (swap! credited-copies assoc k dst)
            dst)))))

(defn own-files-by-uid!
  "Make briko.fs compare file owners by uid where /proc/self is missing,
  as it does on Linux.

  briko learns its own uid from /proc/self and otherwise compares the
  owner's name with the user.name property. Tests set that property to
  choose the acting name, after which every key file of this run would
  count as foreign and the refused write would end the JVM. This process
  created the run's temp root, so the uid owning it is this process's."
  []
  (let [v (or (requiring-resolve 'briko.fs/real-user)
              (throw (ex-info "briko.fs/real-user does not resolve" {:var 'briko.fs/real-user})))]
    (when-not (or (.exists (io/file "/proc/self")) (::by-uid (meta @v)))
      (let [uid (Files/getAttribute (.toPath (temp-root!)) "unix:uid" (make-array LinkOption 0))]
        (alter-var-root v (fn [given]
                            (with-meta (fn [] (assoc (given) :uid uid)) {::by-uid true})))))))

(defn subprocess-env
  "This process's environment with TMPDIR pointing at the run's temp root,
  so `mktemp`, ssh-keygen and the shell scripts a test starts leave their
  temp files where the run removes them, and XDG_STATE_HOME below it."
  []
  (assoc (into {} (System/getenv))
         "TMPDIR" (str (temp-root!))
         "XDG_STATE_HOME" (str (io/file (temp-root!) "state"))))

;; ---- running a command in this JVM: what a process would not share ----
;;
;; A babashka process starts with its own environment, no bindings and empty
;; caches. `run-tik!` gives a command the same inside the test JVM: the
;; environment through *invocation* and the seams below, the bindings through
;; a thread of its own, the caches through `empty-caches!`.

(def ^:dynamic *invocation*
  "The environment {name value} of the command `run-tik!` runs on this
  thread, or nil outside one. Futures and `pmap` of the command inherit
  it, so two commands on two threads each see their own."
  nil)

(def cli-entry
  "The entry namespace of the shipped CLI. The harness loads it, so a
  command in this JVM finds every namespace the binary holds loaded,
  cheshire's among them, whatever the test run loaded before."
  'tik.main.cli)

(def emptied-atoms
  "The atoms a command keeps readings in, with the value a process starts
  with. `empty-caches!` puts it back around every call."
  '{tik.cli-core/cache-state {}
    tik.credit/caches {}
    tik.credit/contexts {}
    tik.derivation-cache/state {}
    tik.dispatching/named-in {}
    tik.remote/assertions {}
    tik.role-source/answers {}
    tik.store-registry/cache nil
    tik.store-registry/remote-keys {}
    tik.store.sqlite/ensured {}})

(def closed-pools
  "The atom of open SQLite connections, with the function that closes and
  forgets them."
  '{tik.store.sqlite-jdbc/pools tik.store.sqlite-jdbc/close-kept!})

(def kept-atoms
  "The atoms of the CLI that outlive a command run in this JVM, each with
  the reason it carries nothing from one call into the next."
  '{tik.cli-core/last-now "a clock that only moves forward"
    tik.context/strict "the seam on tik.context/env answers a call itself"
    tik.bridge-commit/claimed "the locks held at this moment"
    tik.self/configured-exec "only a server reads it, and server verbs are refused"
    tik.self/verify-cli-build "only a server reads it, and server verbs are refused"})

(defn- resolved
  "The var `sym` names, its namespace loaded; throws when there is none."
  [sym]
  (or (requiring-resolve sym)
      (throw (ex-info (str sym " does not resolve") {:var sym}))))

(defn- empty-caches!
  "Leave every in-memory cache of the CLI as a new process has it."
  []
  (doseq [[sym v] emptied-atoms] (reset! @(resolved sym) v))
  (doseq [close! (vals closed-pools)] ((resolved close!))))

(defn- wrap-once!
  "Replace the root value f of the var `sym` by (wrap f), once per JVM."
  [sym wrap]
  (let [v (resolved sym)]
    (when-not (::seam (meta @v))
      (alter-var-root v (fn [given] (with-meta (wrap given) {::seam true}))))))

(defn- context-env
  "tik.context/env, `given`, answering the store variables from the call;
  inside a store context, that stays the only source."
  [given]
  (let [store (resolved 'tik.context/*store*)
        variables @(resolved 'tik.context/store-variables)]
    (fn [n]
      (if (and *invocation* (not @store) (variables n))
        (get *invocation* n)
        (given n)))))

(defn- context-child-env
  "tik.context/child-env, `given`, giving the programs a command starts the
  call's environment."
  [given]
  (let [store (resolved 'tik.context/*store*)
        variables @(resolved 'tik.context/store-variables)]
    (fn []
      (if (and *invocation* (not @store))
        (merge (apply dissoc (subprocess-env) variables) *invocation*)
        (given)))))

(defn- plain-tint
  "tik.render/tint, `given`, painting nothing in a call, as in a process
  whose stdout is a pipe."
  [given]
  (fn [code s] (if *invocation* s (given code s))))

(def ^:private seam-lock (Object.))

(defn- install-seams!
  "Load the CLI and make it read the environment of the call it runs for.
  Each wrapper acts only while *invocation* is bound."
  []
  (locking seam-lock
    (require cli-entry)
    (wrap-once! 'tik.context/env context-env)
    (wrap-once! 'tik.context/child-env context-child-env)
    (wrap-once! 'tik.render/tint plain-tint)))

(defn- state-below-temp-root!
  "Keep tik's state home below the run's temp root, so no test reads or
  leaves a cursor, a record or a lock in the account's own."
  []
  (let [v (requiring-resolve 'briko.paths/state-home)]
    (when-not (::test-state (meta @v))
      (alter-var-root v (constantly (with-meta (fn [] (str (io/file (temp-root!) "state")))
                                      {::test-state true}))))))

(defn pre-load
  "kaocha pre-load hook: an in-process write that names no key signs as
  if the test JVM ran with TIK_KEY set (every write needs one, ADR 0055).
  An event signs with its actor's key from `actor-key!`, registered in
  the store's `actors` when it names none, so derivation credits it; any
  other signature uses this run's composite test key. Inside a store
  context the store's own key stays the only one, and --key and TIK_KEY
  still win. Before that, file owners compare by uid (`own-files-by-uid!`).
  A command `run-tik!` runs gets none of this: its key is the one its
  call names, so a write without one is refused as in a process."
  [config]
  (own-files-by-uid!)
  (install-seams!)
  (state-below-temp-root!)
  (let [v (requiring-resolve 'tik.cli-core/signing-key)
        sig (requiring-resolve 'tik.cli-core/event-signature)
        root (requiring-resolve 'tik.cli-core/root)
        env (requiring-resolve 'tik.context/env)
        store (requiring-resolve 'tik.context/*store*)]
    (when-not (::test-key (meta @v))
      (alter-var-root v (fn [given]
                          (with-meta (fn [opts] (or (given opts) (when-not (or @store *invocation*) (test-key))))
                            {::test-key true}))))
    (when-not (::test-key (meta @sig))
      (alter-var-root sig (fn [given]
                            (with-meta
                              (fn [event bytes opts]
                                (if (or *invocation* (:key opts) (not (str/blank? (@env "TIK_KEY"))) @store)
                                  (given event bytes opts)
                                  (let [k (try (actor-key! (@root) (:event/actor event))
                                               (catch Exception _ (composite-key!)))]
                                    (given event bytes (assoc opts :key (:file k))))))
                              {::test-key true})))))
  config)

(defn temp-store!
  "A fresh file store in a temp dir: {:root File :store EventStore}."
  []
  (let [root (temp-dir! "tik-store")]
    {:root root :store (fstore/file-store (str root))}))

(defn signs-no-definitions!
  "Declare in definitions.edn that the store at `root` pins unsigned
  process definitions ({:pin :any}, ADR 0054), for a fixture that
  registers actors and is about something other than publication."
  [root]
  (spit (io/file root "definitions.edn") "{:pin :any}\n"))

(defn sign-event!
  "Put a composite signature by its actor's `actor-key!` beside the event
  `e` the file store `s` holds, as a write through the CLI does, so that
  derivation credits it; returns `e`. A store with no root directory, such
  as a SQLite one, is left as it is."
  [s e]
  (let [root (:root s)]
    (when (and root (.isDirectory (io/file (str root))))
      (let [t (:event/ticket e)
            id (:event/id e)
            {:keys [name signature]} ((requiring-resolve 'tik.event-signature/signed)
                                      (:file (actor-key! root (:event/actor e)))
                                      id (store/event-bytes s t id))]
        (store/put-sidecar! s t name signature))))
  e)

(defn seed-ticket!
  "Append a create event (and nothing else) for a new ticket, signed by
  its actor (`sign-event!`) unless :sign? is false; returns the created
  event. `opts` may carry :ticket :actor :at :title :process :sign?."
  [s {:keys [ticket actor at title process sign?]
      :or {actor "seb" title "seeded" process :track sign? true}}]
  (cond->> (store/append! s (event/create-ticket
                             {:ticket (or ticket (random-uuid)) :actor actor
                              :at at :title title :process process}))
    sign? (sign-event! s)))

(defn openssl-without-ml-dsa-env
  "`subprocess-env` with an `openssl` first on PATH that knows no ML-DSA,
  as the LibreSSL of macOS does not: {:env :version :pkeyutl}. `list` leaves
  ML-DSA out, `version` answers :version, and `pkeyutl` fails and leaves the
  file :pkeyutl behind, so a test can tell that nobody called it. Every
  other command goes to the host's openssl."
  []
  (let [dir (temp-dir! "tik-openssl-shim")
        shim (io/file dir "openssl")
        called (io/file dir "pkeyutl-called")
        version "LibreSSL 3.3.6"
        real (str/trim (:out (sh/sh "sh" "-c" "command -v openssl")))
        env (subprocess-env)]
    (spit shim (str "#!/bin/sh\n"
                    "case $1 in\n"
                    "  list) '" real "' \"$@\" 2>/dev/null | grep -vi 'ml-dsa'; exit 0 ;;\n"
                    "  version) echo '" version "' ;;\n"
                    "  pkeyutl) : > '" called "'; exit 1 ;;\n"
                    "  *) exec '" real "' \"$@\" ;;\n"
                    "esac\n"))
    (.setExecutable shim true)
    {:env (assoc env "PATH" (str dir File/pathSeparator (get env "PATH")))
     :version version
     :pkeyutl called}))

(defn path-without-env
  "`subprocess-env` whose PATH is one directory of links to every program on
  this process's PATH except `program`."
  [program]
  (let [dir (temp-dir! "tik-path-without")
        env (subprocess-env)]
    (doseq [d (str/split (get env "PATH") (re-pattern File/pathSeparator))
            ^File f (.listFiles (io/file d))
            :let [link (io/file dir (.getName f))]
            :when (and (not= program (.getName f)) (.isFile f) (.canExecute f)
                       (not (Files/exists (.toPath link) (into-array [LinkOption/NOFOLLOW_LINKS]))))]
      (Files/createSymbolicLink (.toPath link) (.toPath (.getAbsoluteFile f))
                                (make-array FileAttribute 0)))
    (assoc env "PATH" (str dir))))

(defn bb-command
  "The argv that starts babashka with `args`. babashka reads its temp
  directory from java.io.tmpdir and ignores TMPDIR, so the run's temp root
  goes in as a system property."
  [& args]
  (into ["bb" (str "-Djava.io.tmpdir=" (temp-root!))] args))

(defn- discovered-store
  "The store the CLI finds from cwd `dir` with no TIK_ROOT, as
  tik.cli-core/discover-root walks: the nearest ancestor's `.tik`, else
  the nearest ancestor holding `tickets/`, `tik.db` or `remote.edn`. Only
  directories below the run's temp root are considered, so a test never
  registers a key in a store outside it, such as the repository's own."
  [dir]
  (when dir
    (let [top (str (.getCanonicalFile ^File (temp-root!)))]
      (loop [^File d (.getCanonicalFile (io/file (str dir)))]
        (when (and d (str/starts-with? (str d) top))
          (cond
            (.isDirectory (io/file d ".tik")) (io/file d ".tik")
            (or (.isDirectory (io/file d "tickets"))
                (.isFile (io/file d "tik.db"))
                (.isFile (io/file d "remote.edn"))) d
            :else (recur (.getParentFile d))))))))

(defn- with-writer
  "Call `f` with the {\"TIK_ACTOR\" \"TIK_KEY\"} a command with `args` and
  the run options `opts` gets by default, and return its result.

  TIK_ACTOR is :actor (default \"fuzz\"). TIK_KEY is the key `actor-key!`
  gives the actor the command writes as (--actor, TIK_ACTOR in :env,
  :actor, else \"fuzz\") in :root, or without one in the store discovered
  from :dir, registering it there when `actors` names none. Where no
  store exists yet, the actor's own key signs and is registered in the
  store the command made. A key that :env or --key names is registered
  nowhere, so a test can write with a key only something besides `actors`
  grants."
  [{:keys [root actor dir env]} args f]
  (let [writer (str (or (second (drop-while #(not= "--actor" %) args))
                        (get env "TIK_ACTOR")
                        actor
                        "fuzz"))
        own-key? (not (or (contains? env "TIK_KEY") (some #{"--key"} args)))
        store-root (or root (discovered-store dir))
        key-file (:file (cond
                          (not own-key?) (composite-key!)
                          store-root (try (actor-key! store-root writer)
                                          (catch Exception _ (composite-key!)))
                          :else (composite-key! (str "actor-" writer))))
        r (f {"TIK_ACTOR" (str (or actor "fuzz")) "TIK_KEY" (str key-file)})]
    (when-not store-root
      (when-let [made (and own-key? (discovered-store dir))]
        (actor-key! made writer)))
    r))

(def ^:private delivered-variables
  "The environment variables a command in this JVM reads from its call;
  every other one it would read from the JVM's own environment."
  #{"TIK_ROOT" "TIK_STORE" "TIK_KEY" "TIK_PQ_KEY" "TIK_ACTOR" "NO_COLOR"})

(defn- needs-a-process
  "What of the call (`opts`, `args`) a command in this JVM cannot be given
  or do as a process would, as words, or nil when there is nothing."
  [{:keys [root env] :as opts} args]
  (let [[_ [verb :as command]] ((resolved 'tik.cli/store-prefix) args)
        options (remove #{:root :actor :env :in} (keys opts))
        variables (remove delivered-variables (keys env))]
    (cond
      (seq options) (str "the option " (first options))
      (seq variables) (str "the environment variable " (first variables))
      (= "init" verb) "init, which makes its store in the working directory"
      ((resolved 'tik.self/server-form) command) (str "the server verb " verb)
      (and (nil? root) (not (#{"lint" "test"} verb)))
      "a call without :root, whose store the working directory decides")))

(defn- run-in-thread
  "The result of the thunk `f`, run on a new thread, which starts with the
  root value of every dynamic var; what f throws is thrown here."
  [f]
  (let [result (promise)]
    (.join (doto (Thread. ^Runnable (fn [] (deliver result (try [:returned (f)]
                                                                (catch Throwable t [:threw t]))))
                          "tik-test-command")
             (.start)))
    (let [[how v] @result]
      (if (= :threw how) (throw v) v))))

(defn run-tik!
  "Run `tik <args>` in this JVM against a store and return
  {:exit :out :err}. This is how a test calls the CLI; a test about the
  process itself uses `run-tik-process!`.

  The command shares nothing with the test or with the call before it: it
  runs on a thread of its own without the test's bindings, reads the
  environment of this call, and finds every in-memory cache empty.

  opts: :root  the TIK_ROOT; required, except for `lint` and `test`,
               which need no store
        :actor TIK_ACTOR (default \"fuzz\")
        :env   more variables: TIK_ROOT, TIK_STORE, TIK_KEY, TIK_PQ_KEY,
               TIK_ACTOR and NO_COLOR (output is never coloured)
        :in    stdin for the command, a string
  `with-writer` says which key signs. Args are str-coerced, so ids and
  files can be passed as-is; a relative path starts at the repository.

  Throws an ex-info of :type ::needs-a-process, before anything runs, for
  what only a process can do: any other option (a JVM cannot change its
  working or temp directory), any other variable, a call without a store,
  `init` and the server verbs."
  [{:keys [root env in] :as opts} & args]
  (install-seams!)
  (let [args (mapv str args)]
    (when-let [what (needs-a-process opts args)]
      (throw (ex-info (str "run-tik! runs the command in this JVM and cannot serve " what
                           "; use tik.harness/run-tik-process!")
                      {:type ::needs-a-process :needs what :args args})))
    (with-writer
      opts args
      (fn [writer]
        (let [inherited (select-keys (into {} (System/getenv))
                                     (disj @(resolved 'tik.context/store-variables) "TIK_ROOT"))
              invocation (merge inherited
                                (when root {"TIK_ROOT" (str root)})
                                writer
                                env)]
          (empty-caches!)
          (try
            (run-in-thread
             #(binding [*invocation* invocation
                        *in* (LineNumberingPushbackReader. (StringReader. (str in)))]
                (let [r ((resolved 'tik.cli/run-argv) args)]
                  ;; what a process writes when it exits
                  ((resolved 'tik.credit/flush!))
                  r)))
            (finally (empty-caches!))))))))

(defn run-tik-process!
  "Run `bb tik <args>` as a process of its own and return the raw sh/sh
  map {:exit :out :err}. A start costs more than a second, so only a test
  whose subject is the process uses it, and says why: the working
  directory, the temp directory, what outlives an exit, a server, or
  babashka as a runtime. Every other test uses `run-tik!`.

  Always passes --config with the repo's bb.edn, so :dir may point
  anywhere (store-discovery tests cd INTO stores).

  opts: :root   the TIK_ROOT (nil scrubs it from the env: discovery tests
                must find stores without it)
        :actor  TIK_ACTOR (default \"fuzz\")
        :dir    cwd for the process (default the repo)
        :env    extra env entries (merged last)
        :in     stdin for the process
        :tmpdir its temp directory (default the run's temp root)
  `with-writer` says which key signs. Args are str-coerced, so ids and
  files can be passed as-is."
  [{:keys [root dir env in tmpdir] :as opts} & args]
  (let [repo (System/getProperty "user.dir")
        tmp (str (or tmpdir (temp-root!)))
        args (mapv str args)]
    (with-writer
      opts args
      (fn [writer]
        (apply sh/sh (concat ["bb" (str "-Djava.io.tmpdir=" tmp)
                              "--config" (str repo "/bb.edn") "tik"]
                             args
                             (when in [:in in])
                             [:dir (str (or dir repo))
                              :env (merge (cond-> (dissoc (assoc (subprocess-env) "TMPDIR" tmp) "TIK_ROOT")
                                            root (assoc "TIK_ROOT" (str root)))
                                          writer
                                          env)]))))))

(defn tik-runner
  "A curried run-tik!: (tik-runner root) -> (fn [& args] …). The shape
  every suite's local `run` fn had."
  [root]
  (fn [& args] (apply run-tik! {:root root} args)))

(defn- succeeded!
  "The result `r` of the command `args`, or a throw when it exited
  non-zero."
  [r args]
  (when-not (zero? (:exit r))
    (throw (ex-info (str "tik " (first args) " failed")
                    {:args args :exit (:exit r) :err (:err r)})))
  r)

(defn tik!
  "run-tik! that THROWS on a non-zero exit — for test setup steps whose
  failure should abort the test, not silently produce an empty store."
  [opts & args]
  (succeeded! (apply run-tik! opts args) args))

(defn tik-process!
  "run-tik-process! that throws on a non-zero exit, as `tik!` does."
  [opts & args]
  (succeeded! (apply run-tik-process! opts args) args))

(defn sshsig!
  "Sign every event of ticket `id` in the file store at `root` with the
  OpenSSH key `ssh-key` too, as each event's own actor, through `tik
  sign`, for a fixture about the SSHSIG checks that `tik verify`, `tik
  rederive` and the bundle's verify.sh still run beside the composite
  ones. Given `actor`, only that actor's events are signed."
  ([root id ssh-key]
   (doseq [a (distinct (keep :event/actor (store/events (fstore/file-store (str root))
                                                        (parse-uuid (str id)))))]
     (sshsig! root id ssh-key a)))
  ([root id ssh-key actor]
   (tik! {:root root :actor actor :env {"TIK_PQ_KEY" ""}} "sign" (str id) "--key" (str ssh-key))))

;; ---- addressing tickets in a store WITHOUT depending on listing order ----
;;
;; `.listFiles`/`.list` return entries in filesystem order, which is arbitrary
;; and OS-dependent — so `(first (.listFiles tickets))` picks a NON-deterministic
;; ticket. That is a real bug when a test plants a bomb/sidecar meaning to hit a
;; SPECIFIC ticket in a multi-ticket store (it once corrupted the healthy
;; neighbor on some filesystems). Address tickets by id, or assert there is
;; exactly one, so the assumption is checked rather than silently violated.

(defn events-dir
  "The events/ directory of a ticket, built from its id — no directory
  listing, so it never depends on filesystem order."
  ^File [root id]
  (io/file (str root) "tickets" (str id) "events"))

(defn new-ticket!
  "Run `tik new …` via a tik-runner `run` and return the CREATED ticket's id
  (the UUID new prints on its first line). The deterministic way to target a
  SPECIFIC ticket in a multi-ticket store — never `(first (.listFiles …))`."
  [run & args]
  (-> (apply run "new" args) :out str/split-lines first str/trim))

(defn- sole-ticket-dir
  "The one ticket directory of the store root."
  ^File [root]
  (let [dirs (filter #(.isDirectory ^File %)
                     (.listFiles (io/file (str root) "tickets")))]
    (when-not (= 1 (count dirs))
      (throw (ex-info (str "expected exactly one ticket in the store, found "
                           (count dirs))
                      {:count (count dirs)})))
    (first dirs)))

(defn sole-ticket-events-dir
  "The events/ dir of the store's ONLY ticket, asserting exactly one exists —
  so a test relying on it fails LOUDLY the moment it grows a second ticket,
  instead of silently picking an arbitrary one."
  ^File [root]
  (io/file (sole-ticket-dir root) "events"))

(defn sole-ticket-fingerprint
  "[<ticket-dir-name> <sorted event filenames>] for a store with exactly one
  ticket — the deterministic identity two independent stores are compared on.
  Asserts one ticket (the comparison is meaningless otherwise) and sorts the
  event names so the result never depends on listing order."
  [root]
  (let [^File d (sole-ticket-dir root)]
    [(.getName d)
     (sort (map #(.getName ^File %) (.listFiles (io/file d "events"))))]))

(def forbidden-output
  "Tokens that must never reach a user, whatever the input: raw stack
  frames, JVM class names, cast/overflow leakage, and the CLI's own
  'this is a bug' apology. One audited list — the per-file copies had
  drifted (some checked ClassCast, others StackOverflow, few both)."
  #"Exception in thread|\tat |clojure\.lang\.|StackTrace|StackOverflow|ClassCast|DateTimeParse|bug in tik|----- Error")

(defn clean-output?
  "No forbidden token anywhere in the string (typically (str out err))."
  [s]
  (not (re-find forbidden-output (str s))))

(defn received-header
  "A Received: header stamped one minute ago, without a line end, for a
  mail whose Date a test leaves out: the bridge refuses a mail that states
  no time."
  []
  (str "Received: from relay.example by mx.example; "
       (.format DateTimeFormatter/RFC_1123_DATE_TIME
                (.atOffset (.minusSeconds (Instant/now) 60) ZoneOffset/UTC))))

(defn with-cli-root
  "Run f with tik.cli's store root pinned to `root` — the in-process
  (run-argv) analogue of TIK_ROOT."
  [root f]
  (with-redefs-fn {(requiring-resolve 'tik.cli-core/root) (constantly (str root))}
    f))

(defn in-process-cli
  "A tik.mcp :run that runs the CLI in this JVM through tik.cli/run-argv
  instead of a child process, under the server's lock: a test's store is
  pinned by with-cli-root, which a child would not see."
  [argv cancelled?]
  ((requiring-resolve 'tik.mcp/run-cli)
   #((requiring-resolve 'tik.cli/run-argv) (mapv str %)) argv cancelled?))

(defn mcp-handle
  "tik's MCP answer to the JSON-RPC message `line`, unwritten, or nil for
  a notification: from a server whose manifests are unsigned, whose CLI
  runs in process (in-process-cli) and whose `overrides` replace any of
  tik.mcp/options."
  ([line] (mcp-handle line nil))
  ([line overrides]
   (let [options (requiring-resolve 'tik.mcp/options)
         server (requiring-resolve 'tik.mcp/server)
         handle-line (requiring-resolve 'briko.mcp/handle-line)
         unsigned ((requiring-resolve 'briko.skill-manifest/unsigned) "test")]
     (:response (handle-line (server (merge (options nil) {:sign (constantly unsigned) :run in-process-cli} overrides))
                             line {:max-message-bytes @(requiring-resolve 'tik.mcp/max-message-bytes)})))))
