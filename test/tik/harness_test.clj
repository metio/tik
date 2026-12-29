;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.harness-test
  "The contract of the two ways a test runs a tik command: `h/run-tik!`
  runs it in this JVM, sharing nothing with the test or the call before,
  and refuses what only a process can do; `h/run-tik-process!` starts
  babashka, for the few files that say why they need it."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli-core :as cli-core]
            [tik.context :as context]
            [tik.harness :as h]
            [tik.module-closure-test :as modules]
            [tik.pq-keys :as pq-keys])
  (:import (java.io File)
           (java.nio.file Files)))

(defn- events
  "The file names below the events directory of ticket `id` in `root`."
  [root id]
  (map #(.getName ^File %) (.listFiles (h/events-dir root id))))

(defn- new!
  "Make a track ticket in `root` as `actor` and return its id."
  [root actor]
  (h/new-ticket! (partial h/tik! {:root root :actor actor}) "track" "--title" "a ticket"))

(deftest a_command_starts_no_process
  (let [root (h/temp-dir! "tik-inproc")]
    (with-redefs [sh/sh (fn [& args] (throw (ex-info "a process was started" {:args args})))]
      (let [id (new! root "seb")
            set* (h/run-tik! {:root root :actor "seb"} "set" id "outcome=done")
            refused (h/run-tik! {:root root :actor "seb"} "status" "deadbeef")]
        (is (zero? (:exit set*)) (:err set*))
        (is (str/includes? (:out (h/run-tik! {:root root} "status" id)) "[:outcome] = \"done\""))
        (is (str/includes? (:out (h/run-tik! {:root root} "ls" "--all")) "a ticket"))
        (is (= 1 (:exit refused)))
        (is (= "" (:out refused)))
        (is (str/includes? (:err refused) "tik ls"))))))

(defn- without-task-warning
  "`r` without the line babashka prints on stderr about bb.edn's tasks."
  [r]
  (update r :err #(str/join "\n" (remove (fn [l] (str/starts-with? l "[babashka] WARNING: task(s)"))
                                         (str/split-lines %)))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} both_runners_answer_alike
  ;; none of these commands signs, so a host whose openssl lacks ML-DSA-87
  ;; runs them under babashka too
  (let [dir (h/temp-dir! "tik-alike")
        broken (io/file dir "broken.edn")
        template (io/file dir "t.tmpl.edn")
        adopting (fn [run]
                   (let [root (h/temp-dir! "tik-alike-store")]
                     (.mkdirs (io/file root "processes"))
                     (update (run {:root root :in ":adopted\n"} "adopt" template)
                             :out str/replace (str root) "ROOT")))]
    (spit broken "{:process/id :broken :process/version 1 :process/guard-vocab 1 :process/stages [{:stage/id :a :after [:gone] :guards []}]}")
    (spit template (str "{:tik/params [:map [:name :keyword]]"
                        " :tik/template {:process/id [:tik/param :name] :process/version 1"
                        " :process/guard-vocab 1 :lint {:runbooks :off}"
                        " :process/stages [{:stage/id :a :guards []}]}}"))
    (doseq [[opts & args] [[{} "lint" "processes/track.edn"]
                           [{} "lint" broken]
                           [{:root dir} "nwe"]
                           [{:root dir} "set"]]]
      (is (= (without-task-warning (apply h/run-tik-process! opts args))
             (without-task-warning (apply h/run-tik! opts args)))
          (pr-str args)))
    (is (= (without-task-warning (adopting h/run-tik-process!))
           (without-task-warning (adopting h/run-tik!)))
        "adopt reads its answers from :in")))

(deftest the_environment_of_a_call_ends_with_it
  (testing "a call without a key is refused, and the next one signs"
    (let [root (h/temp-dir! "tik-env")
          refused (h/run-tik! {:root root :actor "seb" :env {"TIK_KEY" ""}} "new" "track" "--title" "x")]
      (is (= 1 (:exit refused)))
      (is (str/includes? (:err refused) "no signing key") (:err refused))
      (is (some #(str/includes? % ".csig.") (events root (new! root "seb"))))))
  (testing "a post-quantum key signs in its own call only"
    (let [root (h/temp-dir! "tik-env-pq")
          {:keys [pem public-key-b64]} (pq-keys/jdk-key)
          pq (io/file root "seb.pem")
          opts {:root root :actor "seb"}
          pqsigs #(count (filter (fn [n] (str/includes? n ".pqsig")) (events root %)))]
      (spit pq pem)
      (spit (io/file root "pq-signers")
            (str "seb namespaces=\"tik-*\" ml-dsa-65 " public-key-b64 "\n"))
      (let [id (h/new-ticket! (partial h/tik! (assoc opts :env {"TIK_PQ_KEY" (str pq)}))
                              "track" "--title" "x")]
        (is (= 1 (pqsigs id)))
        (h/tik! opts "set" id "outcome=done")
        (is (= 1 (pqsigs id))))))
  (testing "two calls at once each write as their own actor"
    (let [root (h/temp-dir! "tik-env-two")
          ids (->> ["ana" "bob"]
                   (mapv (fn [who] (future [who (doall (repeatedly 4 #(new! root who)))])))
                   (mapv deref))]
      (doseq [[who made] ids, id made
              :let [create (first (filter #(str/ends-with? % ".edn") (events root id)))]]
        (is (str/includes? (slurp (io/file (h/events-dir root id) create))
                           (str ":event/actor \"" who "\"")))))))

(deftest a_cache_of_one_call_does_not_reach_the_next
  ;; the cached credit context is stamped with the size and time of the
  ;; trust files; one replaced under the same stamp shows whether the next
  ;; call read it again. The caches on disk hold the same stamp, and a
  ;; process would believe them too, so they go
  (let [root (h/temp-dir! "tik-cache")
        id (new! root "seb")
        actors (io/file root "actors")
        stamp (Files/getLastModifiedTime (.toPath actors) (make-array java.nio.file.LinkOption 0))
        ;; a call that names its key registers none, so actors stays as it is
        status #(let [r (h/run-tik! {:root root :actor "seb" :env {"TIK_KEY" (h/test-key)}} "status" id)]
                  (str (:out r) (:err r)))]
    (is (str/includes? (status) "a ticket"))
    (spit actors (str/replace (slurp actors) #"(?m)^seb " "bob "))
    (Files/setLastModifiedTime (.toPath actors) stamp)
    (doseq [n [".derived-cache.json" ".verdict-cache"]] (.delete (io/file root n)))
    (is (str/includes? (status) "derives nothing"))))

(deftest the_bindings_of_a_test_do_not_reach_the_command
  (let [root (h/temp-dir! "tik-bound")
        other (h/temp-dir! "tik-other")
        tickets #(count (.listFiles (io/file % "tickets")))]
    (binding [context/*store* {:name "other" :root (str other) :actor "bob" :key (h/test-key)}
              cli-core/*root* (str other)]
      (new! root "seb"))
    (is (= [1 0] [(tickets root) (tickets other)]))
    (testing "nor does a process that refuses to read the environment"
      (try
        (context/strict!)
        (new! root "seb")
        (finally (context/strict! false)))
      (is (= [2 0] [(tickets root) (tickets other)])))))

(deftest every_atom_of_the_cli_is_emptied_or_kept
  (require h/cli-entry)
  (let [listed (concat (keys h/emptied-atoms) (keys h/closed-pools) (keys h/kept-atoms))
        found (for [n (modules/closure h/cli-entry #{:static})
                    :when (str/starts-with? (str n) "tik.")
                    [s v] (ns-interns n)
                    :when (and (bound? v) (instance? clojure.lang.IAtom @v))]
                (symbol (str n) (str s)))]
    (is (= (count listed) (count (set listed))) "no atom is listed twice")
    (is (= #{} (set/difference (set found) (set listed)))
        "a new atom of the CLI is listed in tik.harness: emptied around a call, or kept for a reason")
    (is (= #{} (set/difference (set listed) (set found))) "every listed atom exists")))

(deftest what_needs_a_process_is_refused_before_it_runs
  (let [root (h/temp-dir! "tik-refused")]
    (doseq [[opts args what]
            [[{:root root :dir root} ["ls"] ":dir"]
             [{:root root :tmpdir root} ["ls"] ":tmpdir"]
             [{} ["new" "track" "--title" "x"] ":root"]
             [{:root nil} ["ls"] ":root"]
             [{:root root :env {"TIK_OFFLINE" "1"}} ["ls"] "TIK_OFFLINE"]
             [{:root root} ["init"] "init"]
             [{:root root} ["--store" "x" "init"] "init"]
             [{:root root} ["serve" "--port" "abc"] "serve"]
             [{:root root} ["rederive" "--serve"] "rederive"]]
            :let [e (try (apply h/run-tik! opts args) nil
                         (catch clojure.lang.ExceptionInfo e e))]]
      (is (= ::h/needs-a-process (:type (ex-data e))) (pr-str opts args))
      (is (str/includes? (str (:needs (ex-data e))) what) (pr-str opts args)))
    (is (= [] (vec (.list root))) "nothing ran, and no key was registered")))

(def ^:private babashka-files
  "The test files that start babashka, each with the reason."
  {"api_test.clj" "babashka loads tik.api"
   "canonical_depth_test.clj" "the depth limit under babashka's own stack"
   "cross_runtime_test.clj" "babashka agrees with the JVM"
   "fuzz_test.clj" "hostile working directories, and the servers"
   "harness_test.clj" "both runners answer alike"
   "key_cli_test.clj" "babashka makes keys and signs through openssl"
   "multi_store_test.clj" "a backend starts its CLI as a child"
   "pipeline_run_test.clj" "names a babashka argv and starts none"
   "probe_test.clj" "a tik that a probe starts in its repository"
   "review_test.clj" "a temp directory that does not exist"
   "store_discovery_test.clj" "discovery from the working directory"
   "store_registry_test.clj" "the working directory and XDG_CONFIG_HOME"
   "temp_cleanup_test.clj" "what a process leaves in its temp directory"
   "test_shard_test.clj" "bb test-shard is a babashka task"})

(deftest only_the_listed_files_start_babashka
  (is (= (set (keys babashka-files))
         (set (for [^File f (.listFiles (io/file "test" "tik"))
                    :when (and (str/ends-with? (.getName f) ".clj")
                               (not= "harness.clj" (.getName f))
                               (re-find #"run-tik-process!|tik-process!|bb-command|\"bb\"" (slurp f)))]
                (.getName f))))
      "a test runs tik through h/run-tik! unless its subject is the process; then its file is listed here"))
