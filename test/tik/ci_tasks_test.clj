;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.ci-tasks-test
  "The commands ci-local and ci-full of .breto.edn against the jobs of
  .github/workflows/verify.yml. CI keeps jobs of its own, so nothing but
  this test keeps the two from drifting apart."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.java.shell :as shell]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]))

(def ^:private project (edn/read-string (slurp ".breto.edn")))

(def ^:private commands (:commands project))

(def ^:private lean-project (edn/read-string (slurp "formal/lean/.breto.edn")))

(def ^:private workflow (str/split-lines (slurp ".github/workflows/verify.yml")))

(defn- reached
  "The commands `command` runs: itself and everything its :depends reach,
  in the order breto runs them."
  [command]
  (conj (vec (mapcat reached (:depends (get commands command)))) command))

(defn- command-lines
  "The lines of the :run of `command` in `commands`, without the `set -e` a
  command of several lines starts with."
  [commands command]
  (let [run (:run (get commands command))]
    (remove #{"set -e"} (if (string? run) (str/split-lines run) [(str/join " " run)]))))

(defn- from-the-root
  "A line of a formal/lean command as the repository root runs it. Only a call
  of check.sh has a known spelling there; any other line becomes
  [:unreadable line], which equals no step."
  [line]
  (if-let [[_ args] (re-matches #"bash check\.sh((?: [a-z]+)?)" line)]
    (str "bash formal/lean/check.sh" args)
    [:unreadable line]))

(defn- run-lines
  "The lines a root command runs, with a call of a formal/lean command
  replaced by the lines of that command."
  [command]
  (mapcat (fn [line]
            (if-let [[_ nested] (re-matches #"breto run --dir formal/lean (\S+)" line)]
              (or (seq (map from-the-root (command-lines (:commands lean-project) nested)))
                  [[:unreadable line]])
              [line]))
          (command-lines commands command)))

(defn- jobs
  "The jobs of the workflow, parsed by lines since the test classpath holds
  no YAML parser: the id of each job to the lines below it. A job id is a
  key indented by two spaces under `jobs:`, whatever its spelling, so that
  no job disappears into the lines of the one above it."
  []
  (let [body (rest (drop-while #(not= "jobs:" %) workflow))]
    (loop [lines body id nil acc (array-map)]
      (if-let [line (first lines)]
        (if-let [[_ job] (re-matches #"  ([^\s#][^:]*):.*" line)]
          (recur (rest lines) job (assoc acc job []))
          (recur (rest lines) id (if id (update acc id conj line) acc)))
        acc))))

(defn- step-run
  "What the step of `lines` runs: the command of its one-line `run:`, nil
  for a step that uses an action, and [:unreadable lines] for anything else,
  a `run:` over several lines included. The lines start with the `- ` of the
  step, whose keys all stand at the same column."
  [lines]
  (let [lines (remove #(re-matches #"\s*(?:#.*)?" %) lines)
        lines (cons (str/replace-first (first lines) "- " "  ") (rest lines))
        keyed (map #(re-matches #" {8}([a-z-]+):(?: (.*))?" %) lines)
        nested? #(re-matches #" {9,}.*" %)
        [[_ _ command] & after] (drop-while #(not= "run" (second %)) keyed)]
    (cond
      (some nil? (map #(or %1 (nested? %2)) keyed lines)) [:unreadable lines]
      (some #(= "uses" (second %)) keyed) nil
      (and command (re-matches #"[A-Za-z].*" command)
           (or (empty? after) (first after)))
      command
      :else [:unreadable lines])))

(defn- run-steps
  "What the steps of a job run, in order; a step nobody can read stays in
  the list as [:unreadable lines], which equals no command."
  [job]
  (let [below (rest (drop-while #(not= "    steps:" %) (get (jobs) job)))
        ;; a comment or an item at a column of its own belongs to the steps
        steps (take-while #(not (re-matches #" {4}[^\s#-].*" %)) below)
        [stray items] (split-with #(not (re-matches #" {6}- .*" %)) steps)
        stray (remove #(re-matches #"\s*(?:#.*)?" %) stray)]
    (concat (when (seq stray) [[:unreadable stray]])
            (keep step-run
                  (reduce (fn [found line]
                            (if (re-matches #" {6}- .*" line)
                              (conj found [line])
                              (conj (pop found) (conj (peek found) line))))
                          [] items)))))

;; Every job of the workflow is either run by commands ci-full reaches or
;; left to CI for the reason given here.
(def ^:private job-commands
  {"clojure" ["ci-kondo" "ci-format" "ci-analyze" "ci-fast-tests" "ci-slow-tests"]
   "tla" ["ci-tla"]
   "lean" ["ci-lean"]
   "process-tests" ["ci-process-tests"]
   "native-smoke" ["ci-native-smoke"]
   "lint" ["ci-lint"]})

(def ^:private ci-only
  {"changes" "chooses the jobs a pull request needs"
   "verify" "collects the results of the other jobs"
   "evidence" "installs the released tik and reads release files from GitHub"
   "native-builds" "builds per platform on runners of that platform"
   "image" "needs a container engine"})

(deftest the-workflow-is-read
  (is (every? (set (keys (jobs))) ["clojure" "tla" "lint"])
      "the line parser finds the jobs it is known to hold"))

(deftest ci-full-runs-ci-local-and-only-defined-commands
  (is (some #{"ci-local"} (:depends (get commands "ci-full"))))
  (doseq [command (concat (reached "ci-local") (reached "ci-full"))]
    (is (or (= "ci-lint" command) (contains? commands command))
        (str command " is defined in .breto.edn or comes from the @lint group")))
  (doseq [[command {:keys [description]}] commands]
    (is (not (str/blank? description)) (str command " has a description"))))

(deftest every-job-is-mapped-or-left-to-ci-with-a-reason
  (let [full (set (reached "ci-full"))]
    (doseq [job (keys (jobs))]
      (testing job
        (is (not= (contains? job-commands job) (contains? ci-only job))
            "a job is mapped to commands or listed as CI-only, never both and never neither")
        (doseq [command (get job-commands job)]
          (is (contains? full command) (str "ci-full reaches " command)))
        (when (contains? ci-only job)
          (is (not (str/blank? (get ci-only job)))))))
    (is (= (set (keys (jobs))) (set (concat (keys job-commands) (keys ci-only))))
        "no job is named here that the workflow lacks")))

(deftest the-steps-of-a-job-are-the-lines-of-its-command
  (doseq [[job command] {"tla" "ci-tla" "lean" "ci-lean"
                         "process-tests" "ci-process-tests" "native-smoke" "ci-native-smoke"}]
    (is (= (run-steps job) (run-lines command)) (str job " and " command)))
  (is (= ["breto run ci-lint"] (run-steps "lint"))))

(defn- tracked-files
  "Every file git tracks outside the ticket logs and prose."
  []
  (let [{:keys [exit out err]} (shell/sh "git" "ls-files" "-z")]
    (when-not (zero? exit)
      (throw (ex-info "git ls-files failed" {:exit exit :err err})))
    (->> (str/split out #"\x00")
         (remove #(or (str/starts-with? % "tickets/") (str/ends-with? % ".md")))
         (filter #(.isFile (io/file %))))))

(deftest one-lean-version-in-the-toolchain-file-and-the-lean-project
  (let [named (for [file (tracked-files)
                    [_ version] (re-seq #"lean4[@:]v?(\d[\w.+-]*)" (slurp file))]
                [file version])]
    (is (= ["formal/lean/.breto.edn" "formal/lean/lean-toolchain"] (sort (map first named)))
        "no other file names a version of Lean")
    (is (= 1 (count (set (map second named))))
        (str "the versions are the same: " (pr-str named))))
  (is (not-any? #(str/starts-with? % "lean4") (:packages project))
      "the root project does not install Lean"))

(deftest clj-kondo-lints-the-paths-ci-lints
  (let [ci (some #(second (re-matches #"\s+kondo-paths: (.+)" %)) (get (jobs) "clojure"))
        bb (second (re-find #"clj-kondo --lint ([^\"]+)\"" (slurp "bb.edn")))]
    (is (some? ci))
    (is (= ci bb))
    (is (= ["bb lint"] (run-lines "ci-kondo")))))

(deftest the-two-test-commands-split-the-suite-on-one-marker
  (let [[_ skipped] (re-matches #"bb test --skip-meta (\S+)" (str/join "\n" (run-lines "ci-fast-tests")))
        [_ focused] (re-matches #"bb test --focus-meta (\S+)" (str/join "\n" (run-lines "ci-slow-tests")))]
    (is (= "ci-full" skipped focused))))

(deftest every-marker-gives-its-reason
  ;; The key is put together here, so that this file, which is searched like
  ;; any other, holds it only where it marks a test.
  (let [marker-key (str ":" "ci-full")
        with-reason (re-pattern (str "\\^\\{" marker-key "\\s+\"[^\"]*[^\"\\s][^\"]*\"\\}"))
        sources (for [^java.io.File f (file-seq (io/file "test"))
                      :when (and (.isFile f) (re-find #"\.cljc?$" (.getName f)))]
                  [(str f) (slurp f)])]
    (is (some #(re-find with-reason (second %)) sources) "the markers are found")
    (doseq [[file text] sources]
      (is (not (str/includes? (str/replace text with-reason "") marker-key))
          (str file " uses " marker-key " only as ^{" marker-key " \"<reason>\"}")))))
