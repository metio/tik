;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns measure-split
  "Measure native images of tik built from different entry points
  (ADR 0048): size, namespaces compiled, native-image's analysis
  counts and build time, and the start-up of a few verbs.

  Build each image first, with its native-image report:

    TIK_MAIN=tik.main.cli TIK_TARGET=target-split/cli \\
      sh dev/build-native.sh -H:BuildOutputJSONFile=target-split/cli/build.json

  then print one EDN row per image and verb:

    bb dev/measure_split.clj <store> [runs] [dir]

  <store> is the TIK_ROOT `ls` reads (a copy, so nothing writes to a
  real store), [runs] the timed runs per verb (default 15) and [dir]
  the directory holding one subdirectory per image (default
  target-split). Every run is a fresh process. The store's one-shot
  derivation cache (.derived-cache.json) is deleted before the first
  run of each verb, so `:first-ms` derives every ticket and the other
  runs read that cache, as a second `tik ls` at a terminal does."
  (:require [babashka.fs :as fs]
            [cheshire.core :as json]
            [clojure.pprint :as pp]
            [clojure.string :as str]))

(def verbs
  "The argv each image is timed with, by image name. An image that
  refuses a verb is still timed; its exit code is in the row."
  {"combined" [["--help"] ["ls"] ["serve" "--help"]]
   "cli" [["--help"] ["ls"] ["serve" "--help"]]
   "server" [["serve" "--help"] ["--help"]]})

(defn- run-once
  "Run `bin` with `args` under TIK_ROOT `store`, output discarded, under
  /usr/bin/time: {:ms wall-clock :cpu-ms user+system :rss-kb peak :exit}.
  CPU time is the steadier figure on a loaded host."
  [bin args store]
  (let [tf (str (fs/create-temp-file {:prefix "measure-split-"}))
        pb (doto (ProcessBuilder. ^java.util.List
                  (into ["/usr/bin/time" "-f" "%U %S %M" "-o" tf bin] args))
             (.redirectOutput java.lang.ProcessBuilder$Redirect/DISCARD)
             (.redirectError java.lang.ProcessBuilder$Redirect/DISCARD))
        _ (.put (.environment pb) "TIK_ROOT" (str store))
        t0 (System/nanoTime)
        exit (.waitFor (.start pb))
        ms (/ (- (System/nanoTime) t0) 1e6)
        ;; time writes "Command exited with non-zero status N" first
        ;; when the program fails, and its figures on the last line
        [u sy rss] (str/split (last (str/split-lines (slurp tf))) #" ")]
    (fs/delete tf)
    {:ms ms :cpu-ms (* 1000 (+ (parse-double u) (parse-double sy)))
     :rss-kb (parse-long rss) :exit exit}))

(defn- round1 [x] (/ (Math/round (* 10.0 (double x))) 10.0))

(defn- stats
  "min, median and max of `xs` in milliseconds, keyed under `prefix`, rounded to 0.1."
  [prefix xs]
  (let [v (vec (sort xs))
        k #(keyword (str prefix % "-ms"))]
    {(k "min") (round1 (first v))
     (k "median") (round1 (nth v (quot (count v) 2)))
     (k "max") (round1 (peek v))}))

(defn- namespaces
  "Clojure namespaces AOT-compiled into the image's class directory,
  counted by their __init classes: all of them, and tik's own."
  [classes]
  (let [inits (map #(str (fs/relativize classes %))
                   (fs/glob classes "**__init.class"))]
    {:aot-namespaces (count inits)
     :aot-tik-namespaces (count (filter #(.startsWith ^String % "tik/") inits))}))

(defn- analysis
  "The counts native-image's -H:BuildOutputJSONFile report holds."
  [file]
  (when (fs/exists? file)
    (let [j (json/parse-string (slurp (str file)) true)]
      {:reachable-types (get-in j [:analysis_results :types :reachable])
       :reachable-methods (get-in j [:analysis_results :methods :reachable])
       :reachable-fields (get-in j [:analysis_results :fields :reachable])
       :image-bytes (get-in j [:image_details :total_bytes])
       :code-bytes (get-in j [:image_details :code_area :bytes])
       :heap-bytes (get-in j [:image_details :image_heap :bytes])
       :build-secs (get-in j [:resource_usage :total_secs])
       :graalvm (get-in j [:general_info :graalvm_version])})))

(defn rows
  "One row per image and verb under `dir`. The timed runs go round
  robin over every image and verb, so a change in the host's load
  falls on all of them alike."
  [dir store runs]
  (let [cases (vec (for [image (sort (keys verbs))
                         :let [d (fs/path dir image)
                               bin (str (fs/path d "tik"))]
                         :when (fs/exists? bin)
                         args (verbs image)]
                     {:bin bin :argv args
                      :static (merge {:image image :binary-bytes (fs/size bin)}
                                     (namespaces (fs/path d "classes"))
                                     (analysis (fs/path d "build.json")))}))
        firsts (mapv (fn [{:keys [bin argv]}]
                       (fs/delete-if-exists (fs/path store ".derived-cache.json"))
                       (run-once bin argv store))
                     cases)
        ;; one untimed round, so the timed ones all find the disk cache
        ;; the last first run of `ls` left behind
        _ (doseq [{:keys [bin argv]} cases] (run-once bin argv store))
        timed (apply map vector
                     (for [_ (range runs)]
                       (mapv #(run-once (:bin %) (:argv %) store) cases)))]
    (mapv (fn [{:keys [static argv]} first-run samples]
            (merge static
                   {:argv argv :exit (:exit first-run) :runs runs
                    :first-ms (round1 (:ms first-run))
                    :first-cpu-ms (round1 (:cpu-ms first-run))}
                   (stats "" (map :ms samples))
                   (stats "cpu-" (map :cpu-ms samples))
                   {:max-rss-kb (apply max (map :rss-kb samples))}))
          cases firsts timed)))

(defn -main
  "Print the rows as EDN."
  [store & [runs dir]]
  (pp/pprint (rows (or dir "target-split") (fs/absolutize store)
                   (if runs (parse-long runs) 15))))

(when (= *file* (System/getProperty "babashka.file"))
  (apply -main *command-line-args*))
