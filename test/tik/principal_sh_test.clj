;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.principal-sh-test
  "verify.sh cannot call tik.identity/principal?, so its principal_ok states
  the same grammar in shell. The two must give one verdict on every name, or
  a bundle passes in one reader and fails in the other."
  (:require [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.generators :as gen]
            [tik.audit :as audit]
            [tik.harness :as h]
            [tik.identity :as identity]
            [tik.principal-cases :as cases]))

(defn- shell-fn
  "The `principal_ok` function as the bundle's verify.sh defines it."
  []
  (when-let [start (str/index-of audit/bundle-verify-sh "principal_ok() {")]
    (subs audit/bundle-verify-sh start
          (+ 2 (str/index-of audit/bundle-verify-sh "\n}\n" start)))))

(defn- script-verdicts
  "What principal_ok says about each of `names`, none of which holds a line
  break, in the locale `locale`."
  [locale names]
  (let [r (sh/sh "sh" "-c"
                 (str (shell-fn)
                      "\nwhile IFS= read -r n; do"
                      " if principal_ok \"$n\"; then echo yes; else echo no; fi; done")
                 :in (str (str/join "\n" names) "\n") :in-enc "UTF-8"
                 :env (assoc (h/subprocess-env) "LC_ALL" locale))]
    (mapv #(= "yes" %) (str/split-lines (:out r)))))

(defn- utf-8-locale
  "A UTF-8 locale of this host, or nil. One of a language, not C.UTF-8, is
  preferred, since its collation is what a character range would follow."
  []
  (let [found (filter #(re-find #"(?i)utf-?8$" %)
                      (str/split-lines (:out (sh/sh "locale" "-a"))))]
    (or (first (remove #(re-find #"^(C|POSIX)\." %) found)) (first found))))

(def ^:private piece
  "A fragment of a name, biased toward what the grammar turns on."
  (gen/frequency
   [[8 (gen/elements ["a" "z" "0" "9" "td" "agent" "-" "_"])]
    [4 (gen/elements ["/" "." ".." "//" "/./" "/../"])]
    [1 (gen/elements ["A" "Z" "%" "%2F" ":" "@" "+" "*" "?" "," "!" "#" " " "\"" "\\"
                      "[" "]" "$" "`" "'" "é" "ß" "spiffe://"])]]))

(def ^:private a-name
  "A name near the grammar's edges."
  (gen/let [prefix (gen/frequency [[6 (gen/return "spiffe://td/")]
                                   [3 (gen/return "spiffe://")]
                                   [2 (gen/return "")]
                                   [1 (gen/return "Spiffe://")]])
            pieces (gen/vector piece 0 8)
            length (gen/frequency [[5 (gen/return nil)] [1 (gen/choose 1020 1024)]])]
    (let [s (str prefix (str/join pieces))]
      (if length
        (str s (str/join (repeat (- length (count s)) "a")))
        s))))

(deftest verify-sh-and-the-kernel-agree-on-every-principal
  (is (some? (shell-fn)) "verify.sh defines principal_ok")
  (when (shell-fn)
    (let [names (into (mapv second (concat cases/accepted cases/refused))
                      (gen/sample a-name 400))
          ours (mapv identity/principal? names)]
      (testing "the sample holds names of both kinds"
        (is (< 40 (count (filter true? ours))))
        (is (< 40 (count (filter false? ours)))))
      (doseq [locale (remove nil? ["C" (utf-8-locale)])]
        (testing (str "in the locale " locale)
          (let [theirs (script-verdicts locale names)]
            (is (= (count names) (count theirs)))
            (is (empty? (for [[n o t] (map vector names ours theirs)
                              :when (not= o t)]
                          {:name n :kernel o :script t})))))))))
