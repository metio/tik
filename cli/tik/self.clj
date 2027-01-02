;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.self
  "How a tik process names the two executables of its build (ADR 0048):
  `tik`, the command line, and `tik-server`, the listeners. The server
  starts `tik` for every write and every pipeline run, and the CLI's
  deprecation shim starts `tik-server` for a server verb, so each needs
  the other's command line.

  A command is [prefix suffix]: the program and what goes before the
  verb, split where a JVM takes its `-D` options, so a caller can put
  forwarded system properties between the two. The decision is a pure
  function of the runtime's properties, a `file?` predicate and the
  PATH, all passed in; `runtime-properties` and `command!` read them
  from this process."
  (:require [briko.process :as process]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [tik.args :as args]
            [tik.build-info :as build-info]
            [tik.context :as context]
            [tik.tls-groups :as tls-groups])
  (:import (java.io File)))

(def binary-names
  "The file name of each role's native executable."
  {:cli "tik" :server "tik-server"})

(def server-verbs
  "The verbs tik-server runs: each listens, or holds connections open for
  others. Every other verb belongs to the tik CLI."
  #{"serve" "backend" "notify" "mcp" "webhook"})

(def ^:private main-namespaces
  "The entry point of each role on a JVM."
  {:cli "tik.main.cli" :server "tik.main.server"})

(defn- sibling
  "The path of `file-name` in the directory of `exe`."
  [^String exe file-name]
  (if-let [dir (.getParent (File. exe))]
    (str (File. dir ^String file-name))
    file-name))

(defn- on-path
  "The first `file-name` in the PATH value `path` that `file?` accepts."
  [path file-name file?]
  (some (fn [dir]
          (let [f (str (File. ^String dir ^String file-name))]
            (when (file? f) f)))
        (remove str/blank? (str/split (str path) (re-pattern File/pathSeparator)))))

(def ^:private java-programs
  "The file names of a JVM launcher, whose `-D` options go before -jar."
  #{"java" "java.exe"})

(defn- exec-command
  "The [prefix suffix] of a configured `exec`: split after a JVM launcher,
  which hands everything behind its -jar to the program, and whole for
  any other program, which takes `-D` options as its first arguments."
  [[program & more :as exec]]
  (if (java-programs (.getName (File. ^String program)))
    [[program] (vec more)]
    [(vec exec) []]))

(defn command
  "The command that runs `role` (:cli or :server) of this build, as
  [prefix suffix], or nil when it cannot be named.

  `exec` (a vector, from a server's config) names the CLI and wins for
  :cli. babashka runs its checkout's `tik` task, which dispatches every
  verb. A native image runs itself when its file name is the role's, else
  the role's executable beside it, else the one on `path`. A JVM runs the
  role's entry point on its own class path. `props` are the keys
  `runtime-properties` reads; `file?` says whether a path is an
  executable file."
  [role {:keys [exec props path file?] :or {file? (constantly false)}}]
  (let [exe (get props "tik.self.exe")
        bin (binary-names role)]
    (cond
      (and (= :cli role) (seq exec)) (exec-command exec)

      ;; babashka is a native image too, so it is asked first
      (get props "babashka.version")
      (when (and (get props "babashka.config") exe)
        [[exe] ["--config" (get props "babashka.config") "tik"]])

      (= "runtime" (get props "org.graalvm.nativeimage.imagecode"))
      (cond
        (and exe (= bin (.getName (File. ^String exe)))) [[exe] []]
        (and exe (file? (sibling exe bin))) [[(sibling exe bin)] []]
        :else (when-let [found (on-path path bin file?)] [[found] []]))

      (and (get props "java.home") (get props "java.class.path"))
      [[(str (File. (File. ^String (get props "java.home") "bin") "java"))]
       ["-cp" (get props "java.class.path") "clojure.main" "-m" (main-namespaces role)]])))

(defn- own-executable
  "This process's executable: the /proc link on Linux, and the process
  table's command where there is no /proc, as on macOS."
  []
  (or (try (str (java.nio.file.Files/readSymbolicLink (.toPath (File. "/proc/self/exe"))))
           (catch Exception _ nil))
      (try (let [^java.util.Optional c (.command (.info (java.lang.ProcessHandle/current)))]
             (.orElse c nil))
           (catch Exception _ nil))))

(def forwarded-properties
  "System properties a child inherits as `-D` arguments: the trust store
  a private CA needs, and the TLS named groups an operator asks for. A
  native child ignores the groups, and gets them so that its own start
  check (tik.tls-groups) can say so."
  ["javax.net.ssl.trustStore" "javax.net.ssl.trustStorePassword" "javax.net.ssl.trustStoreType"
   tls-groups/property])

(defn runtime-properties
  "The properties `command` reads, and the forwarded ones, from this
  process. Read per call, never at load time: the native image
  initializes namespaces when it is built."
  []
  (cond-> (into {} (for [k (concat ["org.graalvm.nativeimage.imagecode" "babashka.version" "babashka.config"
                                    "java.home" "java.class.path"]
                                   forwarded-properties)
                         :let [v (System/getProperty k)] :when v] [k v]))
    (own-executable) (assoc "tik.self.exe" (own-executable))))

(defn executable-file?
  "Is `path` a regular file this process may execute?"
  [path]
  (let [f (File. (str path))]
    (and (.isFile f) (.canExecute f))))

(defn command!
  "`command` for `role` in this process, with `exec` from a config."
  ([role] (command! role nil))
  ([role exec]
   (command role {:exec exec :props (runtime-properties)
                  :path (System/getenv "PATH") :file? executable-file?})))

(defn argv
  "The full argv of `command` [prefix suffix] running `args`, with the
  forwarded properties of `props` between prefix and suffix."
  [[prefix suffix] props args]
  (vec (concat prefix
               (for [k forwarded-properties :let [v (get props k)] :when v] (str "-D" k "=" v))
               suffix
               args)))

;; ------------------------------------------------------------ running the CLI

(defonce ^:private configured-exec
  ;; The CLI command a server's config names (`:exec`), set once when the
  ;; server starts and read by every child it starts after.
  (atom nil))

(defn use-exec!
  "Make `exec`, a vector naming the tik CLI, the command every later
  `cli-command!` returns; nil goes back to finding it. Returns the
  previous value, for a caller that hands it back when it is done."
  [exec]
  (first (reset-vals! configured-exec (when (seq exec) (vec exec)))))

(defn cli-command!
  "The command that runs this build's tik CLI in this process: the
  configured `:exec`, else what `command` finds."
  []
  (command! :cli @configured-exec))

(def max-output-bytes
  "The most stdout one captured CLI run may print: a board of every open
  ticket fits many times over. A longer output is an error rather than a
  silently shortened answer."
  (* 64 1024 1024))

(def default-timeout-ms
  "How long a captured run whose caller names no :timeout-ms may take."
  60000)

(defn- timeout-line
  "What a run of `program` stopped at its deadline of `timeout-ms` says
  on stderr: the deadline in seconds when it is a whole number of them,
  else in milliseconds."
  [program timeout-ms]
  (let [ms (long timeout-ms)]
    (str program " ran longer than "
         (if (zero? (rem ms 1000)) (str (quot ms 1000) " s") (str ms " ms"))
         " and was stopped\n")))

(defn run-captured
  "Run `argv` with `opts` (briko.process options, such as the
  :extra-env and :unset-env of tik.context/child-env-options) and return
  {:exit :out :err}, both outputs whole. A program that cannot start is
  exit 127, one stopped at its deadline exit 124 and an output past
  max-output-bytes exit 1, each saying so on :err; a stopped program's
  :out and :err also hold what it had printed. The deadline is the
  :timeout-ms of `opts`, default-timeout-ms without one."
  [argv opts]
  (let [bounded (merge {:max-out-bytes max-output-bytes :max-err-bytes max-output-bytes
                        :timeout-ms default-timeout-ms}
                       opts)
        r (process/run argv bounded)]
    (cond
      (not (:launched? r)) {:exit 127 :out "" :err (str "cannot start " (first argv) ": " (:err r))}
      (:timed-out? r)
      (let [err (str (:err r))]
        {:exit 124 :out (str (:out r))
         :err (str err
                   (when-not (or (str/blank? err) (str/ends-with? err "\n")) "\n")
                   (timeout-line (first argv) (:timeout-ms bounded)))})
      (or (:out-truncated? r) (:err-truncated? r))
      {:exit 1 :out "" :err (str (first argv) " printed more than " max-output-bytes " bytes")}
      :else {:exit (:exit r) :out (str (:out r)) :err (str (:err r))})))

;; ------------------------------------------------------------ the two binaries

(defn server-form
  "The tik-server argv that runs the CLI argv `args`, or nil when the tik
  CLI runs it itself: a server verb as it is (but `notify desktop`, a
  subscriber that signs reviews), `rederive --serve` as `rederive`, and
  `bridge github --webhook` as `webhook github`."
  [args]
  (let [[verb & more] args
        {:keys [pos]} (args/parse-args (vec more))]
    (cond
      (and (= "notify" verb) (= "desktop" (first pos))) nil
      (server-verbs verb) (vec args)
      (and (= "rederive" verb) (some #{"--serve"} more)) (into ["rederive"] (remove #{"--serve"} more))
      (and (= "bridge" verb) (= "github" (first pos)) (some #{"--webhook"} more))
      (into ["webhook"] (remove #{"--webhook"} more)))))

(defonce ^:private verify-cli-build
  ;; Set once by tik-server's entry point: only a server built as one of
  ;; the two binaries refuses a CLI of another build. A runtime that loads
  ;; sources (babashka, the tests) runs its own checkout.
  (atom false))

(defn verify-cli-build!
  "Make `cli-build-problem` compare the CLI's build with this one."
  []
  (reset! verify-cli-build true))

(defn cli-build-problem
  "Why this server refuses the tik CLI it would run, or nil: the CLI's
  `version --edn` names another build than this one (ADR 0048), or names
  none. nil when no CLI can be named, which the verb that needs one
  refuses itself, and when verify-cli-build! was never called."
  []
  (when @verify-cli-build
    (when-let [cmd (cli-command!)]
      (let [{:keys [exit out]} (run-captured (argv cmd (runtime-properties) ["version" "--edn"])
                                             (context/child-env-options))
            theirs (when (zero? (long exit))
                     (try (edn/read-string out) (catch Exception _ nil)))
            ours (build-info/build-identity)
            exe (str/join " " (apply concat cmd))]
        (cond
          (nil? theirs)
          (str exe " prints no build identity (`version --edn` exited " exit
               "); install tik and tik-server from one release")
          (not (build-info/same-build? ours theirs))
          (str exe " is build " (pr-str theirs) " and this tik-server is build " (pr-str ours)
               "; install tik and tik-server from one release"))))))
