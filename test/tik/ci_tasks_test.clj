;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.ci-tasks-test
  "The commands ci-local and ci-full of .breto.edn against the jobs of
  .github/workflows/verify.yml. CI keeps jobs of its own, so nothing but
  this test keeps the two from drifting apart."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]))

(def ^:private commands (:commands (edn/read-string (slurp ".breto.edn"))))

(def ^:private workflow (str/split-lines (slurp ".github/workflows/verify.yml")))

(defn- reached
  "The commands `command` runs: itself and everything its :depends reach,
  in the order breto runs them."
  [command]
  (conj (vec (mapcat reached (:depends (get commands command)))) command))

(defn- run-lines
  "The lines of a command's :run, without the `set -e` a command of several
  lines starts with."
  [command]
  (let [run (:run (get commands command))]
    (remove #{"set -e"} (if (string? run) (str/split-lines run) [(str/join " " run)]))))

(defn- jobs
  "The jobs of the workflow, parsed by lines since the test classpath holds
  no YAML parser: the id of each job to the lines below it. A job id is a
  key indented by two spaces under `jobs:`."
  []
  (let [body (rest (drop-while #(not= "jobs:" %) workflow))]
    (loop [lines body id nil acc (array-map)]
      (if-let [line (first lines)]
        (if-let [[_ job] (re-matches #"  ([a-z][a-z0-9-]*):\s*" line)]
          (recur (rest lines) job (assoc acc job []))
          (recur (rest lines) id (if id (update acc id conj line) acc)))
        acc))))

(defn- run-steps
  "The one-line `run:` steps of a job, in order."
  [job]
  (keep #(second (re-matches #"\s+- run: (.+)" %)) (get (jobs) job)))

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
  (is (= ["breto run ci-lint"]
         (keep #(second (re-matches #"\s+run: (breto run .+)" %)) (get (jobs) "lint")))))

(deftest clj-kondo-lints-the-paths-ci-lints
  (let [ci (some #(second (re-matches #"\s+kondo-paths: (.+)" %)) (get (jobs) "clojure"))
        bb (second (re-find #"clj-kondo --lint ([^\"]+)\"" (slurp "bb.edn")))]
    (is (some? ci))
    (is (= ci bb))
    (is (= ["bb lint"] (run-lines "ci-kondo")))))

(defn- marker-reasons
  "Every value a :ci-full marker under test/ carries, read as text: a
  marker is `^{:ci-full <value>}` on a namespace or a test."
  []
  (for [^java.io.File f (file-seq (io/file "test"))
        :when (and (.isFile f) (re-find #"\.cljc?$" (.getName f))
                   (not= "ci_tasks_test.clj" (.getName f)))
        [_ value] (re-seq #"\^\{:ci-full\s+([^}]*)\}" (slurp f))]
    [(str f) value]))

(deftest the-two-test-commands-split-the-suite-on-one-marker
  (is (= ["bb test --skip-meta ci-full"] (run-lines "ci-fast-tests")))
  (is (= ["bb test --focus-meta ci-full"] (run-lines "ci-slow-tests")))
  (let [markers (marker-reasons)]
    (is (seq markers))
    (doseq [[file value] markers]
      (is (re-matches #"\"[^\"]*\S[^\"]*\"" value)
          (str file " gives its :ci-full marker a reason")))))
