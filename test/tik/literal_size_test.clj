;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.literal-size-test
  "A class file holds a string constant of at most 65535 bytes, so a longer
  literal loads from source and fails the compilation of the uberjar, which
  the native binaries are built from."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]])
  (:import (clojure.lang LispReader$Resolver)
           (java.io File PushbackReader)))

(def ^:private longest 65535)

(def ^:private resolver
  "Reads ::alias/name without loading the namespace the alias names."
  (reify LispReader$Resolver
    (currentNS [_] 'user)
    (resolveClass [_ sym] sym)
    (resolveAlias [_ sym] sym)
    (resolveVar [_ sym] sym)))

(defn- forms [source]
  (binding [*reader-resolver* resolver
            *default-data-reader-fn* (fn [_ v] v)]
    (with-open [r (PushbackReader. (io/reader source))]
      (doall (take-while #(not= ::end %)
                         (repeatedly #(read {:eof ::end :read-cond :allow :features #{:clj}} r)))))))

(defn- too-long
  "The start of every string of `form` that no class file holds."
  [form]
  (for [s (tree-seq coll? seq form)
        :when (and (string? s) (< (long longest) (alength (.getBytes ^String s "UTF-8"))))]
    (subs s 0 60)))

(deftest every-string-literal-fits-a-class-file
  (let [sources (for [dir ["src" "cli"]
                      ^File f (file-seq (io/file dir))
                      :when (re-find #"\.cljc?$" (.getName f))]
                  f)]
    (is (< 100 (count sources)))
    (doseq [f sources]
      (is (empty? (mapcat too-long (forms f))) (str f))))
  (testing "a literal over the limit is found"
    (let [literal #(.getBytes (pr-str (list 'def 'x (str/join (repeat % "a")))) "UTF-8")]
      (is (empty? (mapcat too-long (forms (literal longest)))))
      (is (= 1 (count (mapcat too-long (forms (literal (inc (long longest)))))))))))
