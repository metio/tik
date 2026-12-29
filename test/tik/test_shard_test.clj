;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.test-shard-test
  "The `test-shard` task of bb.edn, run as a child babashka: its cut holds
  every test namespace once, a shard starts one JVM, and a cut or an
  argument it cannot serve starts none. A stub `clojure` stands in for the
  suite, so no test here runs it."
  (:require [briko.fs :as bfs]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [kaocha.config :as config]
            [kaocha.load :as load]
            [tik.harness :as h]))

(def ^:private repo (System/getProperty "user.dir"))

(defn- stub-clojure!
  "A directory holding a `clojure` that writes its arguments, its TMPDIR
  and whether that directory exists to files beside it, then exits 7."
  []
  (let [dir (h/temp-dir! "tik-stub-clojure")
        f (io/file dir "clojure")]
    (spit f (str "#!/bin/sh\n"
                 "echo call >> '" dir "/calls'\n"
                 "printf '%s\\n' \"$@\" > '" dir "/args'\n"
                 "printf '%s' \"$TMPDIR\" > '" dir "/tmpdir'\n"
                 "[ -d \"$TMPDIR\" ] && : > '" dir "/tmpdir-existed'\n"
                 "exit 7\n"))
    (.setExecutable f true)
    dir))

(defn- bb
  "Run bb with `args` in `dir`, the directory `stub` first on PATH."
  [dir stub & args]
  (apply sh/sh (concat (apply h/bb-command args)
                       [:dir (str dir)
                        :env (update (h/subprocess-env) "PATH" #(str stub java.io.File/pathSeparator %))])))

(defn- calls
  "How often the stub in `stub` ran."
  [stub]
  (let [f (io/file stub "calls")]
    (if (.isFile f) (count (str/split-lines (slurp f))) 0)))

(defn- printed
  "The [shard namespace] pairs `bb test-shard --print n` lists."
  [n]
  (let [stub (stub-clojure!)
        {:keys [exit out err]} (bb repo stub "test-shard" "--print" (str n))]
    (is (zero? exit) err)
    (is (zero? (calls stub)))
    (mapv (fn [line] (let [[shard n] (str/split line #"\t")] [(parse-long shard) n]))
          (str/split-lines out))))

(def ^:private four-shards
  "The cut into four. Its first use fetches metio/ci, so everything that
  runs in parallel comes after it."
  (delay (printed 4)))

(defn- discovered
  "The names of the test namespaces kaocha itself finds."
  []
  (mapcat (fn [suite]
            (map str (load/find-test-nss (:kaocha/test-paths suite)
                                         (map re-pattern (:kaocha/ns-patterns suite)))))
          (:kaocha/tests (config/load-config))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} every-namespace-is-in-exactly-one-shard
  (let [expected (set (discovered))
        total (count expected)
        four @four-shards
        others (into {} (pmap (fn [n] [n (printed n)]) [1 3 (+ total 5)]))]
    (is (contains? expected "tik.test-shard-test"))
    (doseq [[n cut] (assoc others 4 four)]
      (testing (str n " shards")
        (is (= (zipmap expected (repeat 1)) (frequencies (map second cut))))
        (is (= (set (range 1 (inc (min n total)))) (set (map first cut))))))))

(defn- recorded-args
  "The arguments the stub in `stub` got, without the temp directory option,
  which must name the stub's TMPDIR: a directory that was there during the
  run and is gone after it."
  [stub]
  (let [[tmp & args] (str/split-lines (slurp (io/file stub "args")))
        dir (slurp (io/file stub "tmpdir"))]
    (is (= (str "-J-Djava.io.tmpdir=" dir) tmp))
    (is (.isFile (io/file stub "tmpdir-existed")))
    (is (not (.exists (io/file dir))))
    args))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} a-shard-is-one-jvm-with-its-namespaces
  (let [stub (stub-clojure!)
        {:keys [exit err]} (bb repo stub "test-shard" "2" "4")]
    (is (= 7 exit) err)
    (is (= 1 (calls stub)))
    (is (= (into ["-M:test"] (mapcat (fn [[shard n]] (when (= 2 shard) ["--focus" n]))) @four-shards)
           (recorded-args stub)))))

(deftest the-whole-suite-passes-its-arguments-and-exit-code-on
  (let [stub (stub-clojure!)
        {:keys [exit err]} (bb repo stub "test" "--focus" "x")]
    (is (= 7 exit) err)
    (is (= 1 (calls stub)))
    (is (= ["-M:test" "--focus" "x"] (recorded-args stub)))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} arguments-it-cannot-serve-are-refused-before-any-jvm-starts
  @four-shards
  (let [beyond (str (+ 5 (count (discovered))))]
    (doseq [[args {:keys [exit err calls]}]
            (pmap (fn [args]
                    (let [stub (stub-clojure!)]
                      [args (assoc (apply bb repo stub "test-shard" args) :calls (calls stub))]))
                  [["0" "4"] ["5" "4"] ["x" "4"] ["1" "0"] ["1"] ["1" "4" "9"] ["--print"]
                   [beyond beyond]])]
      (testing (pr-str args)
        (is (= 64 exit) err)
        (is (= 1 (count (filter #(str/starts-with? % "test-shard: ") (str/split-lines err)))) err)
        (is (zero? calls))))))

(deftest a-pin-it-cannot-follow-is-an-error
  (let [dir (h/temp-dir! "tik-no-pin")
        stub (stub-clojure!)
        verify (io/file dir ".github" "workflows" "verify.yml")]
    (doseq [f ["bb.edn" "dev/test_suite.clj"]]
      (io/make-parents (io/file dir f))
      (io/copy (io/file repo f) (io/file dir f)))
    (io/make-parents verify)
    (spit verify "jobs:\n  lint:\n    runs-on: ubuntu-latest\n")
    (let [{:keys [exit err]} (bb dir stub "test-shard" "1" "4")]
      (is (= 70 exit) err)
      (is (str/includes? err "verify.yml"))
      (is (zero? (calls stub))))))

(deftest a-key-file-stays-ours-whatever-user-name-says
  (let [f (h/temp-file! "tik-owned" ".key")
        before (System/getProperty "user.name")]
    (try
      (System/setProperty "user.name" "somebody-else")
      (is (nil? (bfs/ownership-problem (.toPath f))))
      (finally (System/setProperty "user.name" before)))))
