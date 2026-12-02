;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ns-closure
  "Which tik namespaces an entry point loads.

  Reads the `ns` form of every namespace under src/ and cli/, takes its
  :require edges and the `requiring-resolve` calls in its body, and
  prints, for each root given, the namespaces it reaches. Static edges
  are what AOT compilation and the native image follow; a
  `requiring-resolve` edge loads only when its verb runs, so the closure
  is reported twice, with and without those edges.

  bb dev/ns_closure.clj tik.main [tik.main.cli ...]"
  (:require [babashka.fs :as fs]
            [edamame.core :as e]
            [clojure.pprint :as pp]
            [clojure.string :as str]))

(defn- read-forms
  "Every top-level form of `file`, reader conditionals resolved for :clj
  and `::alias/kw` read without resolving the alias."
  [file]
  (e/parse-string-all (slurp (fs/file file))
                      {:all true :read-cond :allow :features #{:clj}
                       :auto-resolve (constantly 'unresolved)}))

(defn- require-names
  "The namespace symbols a :require clause names. A libspec is `[lib & opts]`
  with keyword options; a prefix list is `(prefix lib [lib :as x] ...)`."
  [clause]
  (mapcat (fn [spec]
            (cond (symbol? spec) [spec]
                  (not (sequential? spec)) []
                  (or (= 1 (count spec)) (keyword? (second spec))) [(first spec)]
                  :else (for [s (rest spec)]
                          (symbol (str (first spec) "." (if (sequential? s) (first s) s))))))
          (rest clause)))

(defn- dynamic-names
  "The namespaces `(requiring-resolve 'a.b/c)` calls in `forms` name."
  [forms]
  (->> (tree-seq coll? seq forms)
       (filter #(and (seq? %) (= 'requiring-resolve (first %))))
       (keep (fn [[_ q]]
               (when (and (seq? q) (= 'quote (first q)) (qualified-symbol? (second q)))
                 (symbol (namespace (second q))))))
       set))

(defn graph
  "Map of namespace -> {:file f :static #{..} :dynamic #{..}} for src/ and cli/."
  [root]
  (into {}
        (for [dir ["src" "cli"]
              f (fs/glob (fs/path root dir) "**.{clj,cljc}")
              :let [forms (read-forms f)
                    [_ ns-sym & clauses] (first (filter #(and (seq? %) (= 'ns (first %))) forms))]
              :when ns-sym]
          [ns-sym {:file (str (fs/relativize root f))
                   :static (set (mapcat require-names
                                        (filter #(and (seq? %) (= :require (first %))) clauses)))
                   :dynamic (dynamic-names (rest forms))}])))

(defn closure
  "Namespaces reachable from `roots` along `edge-keys` of graph `g`.
  Library namespaces (not in g) are kept as leaves."
  [g roots edge-keys]
  (loop [seen #{} todo (vec roots)]
    (if-let [n (peek todo)]
      (if (seen n)
        (recur seen (pop todo))
        (recur (conj seen n)
               (into (pop todo) (mapcat #(get-in g [n %]) edge-keys))))
      seen)))

(defn report
  "Per root: own namespaces and library namespaces reached, statically and with dynamic edges."
  [g roots]
  (into (sorted-map)
        (for [r roots
              :let [st (closure g [r] [:static])
                    dy (closure g [r] [:static :dynamic])
                    own #(into (sorted-set) (filter g) %)
                    lib #(into (sorted-set) (remove g) %)]]
          [r {:static-own (own st) :static-lib (lib st)
              :dynamic-only (own (remove st dy))
              :counts {:static-own (count (own st)) :static-lib (count (lib st))
                       :with-dynamic-own (count (own dy))}}])))

(defn -main [& roots]
  (let [g (graph (fs/cwd))]
    (when-let [missing (seq (remove g (map symbol roots)))]
      (binding [*out* *err*] (println "unknown namespace:" (str/join " " missing)))
      (System/exit 1))
    (pp/pprint (report g (map symbol roots)))))

(when (= *file* (System/getProperty "babashka.file"))
  (apply -main *command-line-args*))
