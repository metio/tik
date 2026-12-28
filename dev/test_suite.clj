;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns test-suite
  "The `test` and `test-shard` tasks of bb.edn.

  A shard is cut by CI's own script: the step `partition` of metio/ci's
  clojure.yml, taken from the commit .github/workflows/verify.yml pins and
  run with the inputs verify.yml gives it. A copy of the algorithm here
  could drift from what CI runs, so there is none, and a cut that cannot
  be read is an error, never a reason to cut some other way."
  (:require [babashka.classpath :as classpath]
            [babashka.deps :as deps]
            [babashka.fs :as fs]
            [babashka.process :as process]
            [babashka.tasks :as tasks]
            [cheshire.core :as json]
            [clj-yaml.core :as yaml]
            [clojure.string :as str]))

(def ^:private verify-yml ".github/workflows/verify.yml")

(def ^:private usage
  "usage: bb test-shard <i> <n> | bb test-shard --print <n>")

(defn- refuse!
  "Throw the refusal `test-shard` reports as one line before it exits with
  `exit`: 64 for arguments it cannot serve, 70 for a cut it cannot read."
  [exit message]
  (throw (ex-info message {::exit exit})))

(defn run-suite
  "Run kaocha with `args` in one JVM and end with its exit code.

  The suite's JVM and every process it starts get one fresh temp directory
  as java.io.tmpdir and TMPDIR, removed when the run ends whatever its
  outcome, so even temp files made outside the test harness (a command
  under test, ssh-keygen, mktemp) cannot outlive it."
  [args]
  (let [tmp (str (fs/create-temp-dir {:prefix "tik-test-"}))]
    (try
      (apply tasks/shell {:extra-env {"TMPDIR" tmp}}
             "clojure" (str "-J-Djava.io.tmpdir=" tmp) "-M:test" args)
      (finally (fs/delete-tree tmp)))))

(defn- read-yaml
  "The YAML file `f` with its keys as strings."
  [f]
  (when-not (fs/regular-file? f)
    (refuse! 70 (str "there is no " f)))
  (yaml/parse-string (slurp (str f)) :keywords false))

(defn- pinned-workflow
  "What verify.yml says about metio/ci's clojure.yml: the commit it pins
  as :sha and the inputs it passes as :with."
  []
  (or (some (fn [job]
              (when-let [[_ sha] (re-matches #"metio/ci/\.github/workflows/clojure\.yml@([0-9a-f]{40})"
                                             (str (get job "uses")))]
                {:sha sha :with (get job "with")}))
            (vals (get (read-yaml verify-yml) "jobs")))
      (refuse! 70 (str verify-yml " has no job that uses"
                       " metio/ci/.github/workflows/clojure.yml at a full commit id"))))

(defn- ci-checkout
  "The directory of metio/ci at `sha`, fetched as a git dependency.
  metio/ci has no deps.edn, so the manifest kind is given."
  [sha]
  (deps/add-deps {:deps {'io.github.metio/ci {:git/sha sha :deps/manifest :deps}}})
  (or (->> (classpath/split-classpath (classpath/get-classpath))
           (mapcat #(take-while some? (iterate fs/parent (fs/path %))))
           (some #(when (= sha (fs/file-name %)) %)))
      (refuse! 70 (str "metio/ci " sha " is not on the classpath after fetching it"))))

(defn- partition-step
  "CI's cut as {:script :env :focus} for `n` shards. Every env value of
  the step must be one plain input, which is all this can evaluate."
  [n]
  (let [{:keys [sha with]} (pinned-workflow)
        workflow (read-yaml (fs/path (ci-checkout sha) ".github" "workflows" "clojure.yml"))
        broken! #(refuse! 70 (str "clojure.yml of metio/ci " sha " " %))
        ;; YAML 1.1 reads the key `on` as true
        triggers (or (get workflow "on") (get workflow true))
        inputs (merge (update-vals (get-in triggers ["workflow_call" "inputs"]) #(get % "default"))
                      with
                      {"test-shards" n})
        step (or (->> (vals (get workflow "jobs"))
                      (mapcat #(get % "steps"))
                      (some #(when (= "partition" (get % "id")) %)))
                 (broken! "has no step with the id partition"))
        script (get step "run")
        input (fn [k v]
                (let [[_ named] (re-matches #"\$\{\{\s*inputs\.([A-Za-z0-9_-]+)\s*\}\}" (str v))
                      value (get inputs named)]
                  (if (some? value)
                    (str value)
                    (broken! (str "sets " k " of the step partition to " v
                                  ", expected one known input")))))]
    (when (or (str/blank? script) (str/includes? script "${{"))
      (broken! "has a step partition whose run is empty or holds an expression"))
    {:sha sha
     :script script
     :env (into {} (map (fn [[k v]] [k (input k v)])) (get step "env"))
     :focus (or (get inputs "test-focus-option")
                (broken! "has no input test-focus-option"))}))

(defn plan
  "CI's cut of the test namespaces into `n` shards: {:focus, the option
  that selects one namespace, and :shards, a vector of namespace-name
  vectors}. It holds fewer than `n` shards when there are fewer
  namespaces."
  [n]
  (let [{:keys [sha script env focus]} (partition-step n)]
    (fs/with-temp-dir [tmp {:prefix "tik-shards-"}]
      (let [output (fs/file tmp "output")
            _ (spit output "")
            {:keys [exit out err]}
            (process/shell {:out :string :err :string :continue true
                            :extra-env (merge env {"TMPDIR" (str tmp)
                                                   "GITHUB_OUTPUT" (str output)
                                                   "GITHUB_STEP_SUMMARY" (str (fs/path tmp "summary"))})}
                           "bash" "-c" script)
            matrix (some #(second (re-matches #"matrix=(.*)" %)) (str/split-lines (slurp output)))]
        (when-not (and (zero? exit) matrix)
          (refuse! 70 (str "the step partition of metio/ci " sha " exited " exit
                           (if matrix "" " without a matrix") ": "
                           (str/join " " (str/split-lines (str/trim (str out err)))))))
        {:focus focus
         :shards (->> (get (json/parse-string matrix) "include")
                      (sort-by #(get % "shard"))
                      (mapv #(str/split (get % "namespaces") #" ")))}))))

(defn- positive
  "The positive whole number `s` spells, or a refusal calling it `what`."
  [what s]
  (let [n (when (re-matches #"[0-9]+" s) (parse-long s))]
    (if (and n (pos? n))
      n
      (refuse! 64 (str what " must be a positive whole number, not " (pr-str s) "; " usage)))))

(defn- readable-plan
  "`plan`, with any failure to read the cut as a refusal with 70."
  [n]
  (try
    (plan n)
    (catch Exception e
      (if (::exit (ex-data e))
        (throw e)
        (refuse! 70 (str "CI's cut cannot be read: "
                         (first (str/split-lines (str (or (ex-message e) (class e)))))))))))

(defn- shard-args
  "The kaocha arguments that run shard `i` of `n`. A shard no namespace
  fills is refused: kaocha without a focus would run the whole suite."
  [i n]
  (when (> i n)
    (refuse! 64 (str "there is no shard " i " of " n "; " usage)))
  (let [{:keys [focus shards]} (readable-plan n)]
    (when (> i (count shards))
      (refuse! 64 (str "shard " i " of " n " is empty: the test namespaces fill only "
                       (count shards) " shards")))
    (mapcat #(vector focus %) (nth shards (dec i)))))

(defn- print-plan
  "Print every shard of the cut into `n`, a line of shard number, tab and
  namespace for each namespace."
  [n]
  (doseq [[i namespaces] (map-indexed vector (:shards (readable-plan n)))
          test-ns namespaces]
    (println (str (inc i) "\t" test-ns))))

(defn test-shard
  "Run shard i of n in one JVM (`<i> <n>`), or print the cut into n shards
  without running it (`--print <n>`)."
  [args]
  (when-let [kaocha-args
             (try
               (let [[a b] args]
                 (cond
                   (not= 2 (count args)) (refuse! 64 usage)
                   (= "--print" a) (print-plan (positive "n" b))
                   :else (shard-args (positive "i" a) (positive "n" b))))
               (catch clojure.lang.ExceptionInfo e
                 (if-let [exit (::exit (ex-data e))]
                   (do (binding [*out* *err*] (println (str "test-shard: " (ex-message e))))
                       (System/exit exit))
                   (throw e))))]
    (run-suite kaocha-args)))
