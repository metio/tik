;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.tls-groups-test
  "The start check for a -Djdk.tls.namedGroups that has no effect, where
  the two entry points run it, and the one list the binaries are built
  with."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.server :as server]
            [tik.tls-groups :as tls-groups]))

(def ^:private offered ["X25519MLKEM768" "x25519" "secp384r1"])

(defn- problem [value] (tls-groups/problem value (constantly offered)))

(deftest the-list-in-effect-is-no-problem
  (doseq [value ["X25519MLKEM768,x25519,secp384r1"
                 "x25519mlkem768,X25519,SECP384R1"
                 " X25519MLKEM768 , x25519,secp384r1 "
                 "\"X25519MLKEM768,x25519,secp384r1\""]]
    (is (nil? (problem value)) value)))

(deftest any-other-list-is-a-problem-naming-both
  (doseq [[what value] {"a name the process lacks" "SecP384r1MLKEM1024,X25519MLKEM768,x25519,secp384r1"
                        "a narrower list" "X25519MLKEM768"
                        "another order" "x25519,X25519MLKEM768,secp384r1"
                        "no name at all" " , "}]
    (testing what
      (is (str/includes? (str (problem value)) (str/join "," offered)))))
  (is (str/includes? (problem "secp384r1") "asks for secp384r1 but")))

(deftest a-list-jsse-refuses-is-a-problem-with-its-reason
  (is (str/includes? (tls-groups/problem "x25519,x25519" #(throw (IllegalArgumentException. "Duplicate group")))
                     "Duplicate group"))
  (is (str/includes? (tls-groups/problem "nope" #(throw (ExceptionInInitializerError. (IllegalArgumentException. "no supported group"))))
                     "no supported group")))

(deftest nothing-asked-for-reads-no-tls-class
  (doseq [value [nil "" "\"\""]]
    (is (nil? (tls-groups/problem value #(throw (AssertionError. "asked for the groups")))))))

(deftest this-process-answers-for-its-own-groups
  (let [own (@#'tls-groups/default-groups)]
    (is (some #{"x25519"} own))
    (is (nil? (tls-groups/problem (str/join "," own) (constantly own))))))

(defn- outcome
  "What `f` prints and the code it exits with, nil when it returns."
  [f]
  (let [out (java.io.StringWriter.) err (java.io.StringWriter.) code (atom nil)]
    (binding [*out* out *err* err
              core/*exit-fn* (fn [c] (reset! code c) (throw (ex-info "exit" {:tik.cli/exit c})))]
      (try (f)
           (catch clojure.lang.ExceptionInfo e
             (when-not (contains? (ex-data e) :tik.cli/exit) (throw e)))))
    {:exit @code :out (str out) :err (str err)}))

(deftest the-server-refuses-and-the-cli-warns
  (with-redefs [tls-groups/problem (constantly "the groups differ")]
    (testing "tik-server refuses a verb that runs, and still says its version"
      (is (= {:exit 2 :out "" :err "tik-server: refusing to start: the groups differ\n"}
             (outcome #(server/run ["mcp"]))))
      (let [r (outcome #(server/run ["version"]))]
        (is (= [nil ""] [(:exit r) (:err r)]))))
    (testing "tik warns and runs a verb of its own"
      (let [r (outcome #(cli/-main "version"))]
        (is (nil? (:exit r)))
        (is (= "tik: warning: the groups differ\n" (:err r)))
        (is (seq (:out r)))))
    (testing "tik refuses a server verb it would run in process"
      (doseq [argv [["serve"] ["--store" "s" "serve"]]]
        (is (= {:exit 2 :out "" :err "tik: refusing to start: the groups differ\n"}
               (outcome #(apply cli/-main argv))))))
    (testing "an embedded run says nothing"
      (is (= "" (:err (cli/run-argv ["version"])))))))

(deftest one-list-in-the-build-the-page-and-the-decision
  (let [built (second (re-find #"(?m)^tls_groups=(\S+)$" (slurp "dev/build-native.sh")))]
    (is (str/starts-with? (str built) "SecP384r1MLKEM1024,"))
    (doseq [file ["docs/content/integrations/local-service.md"
                  "kb/decisions/0057-a-hosted-tik-server-listens-off-loopback-only-behind-tls.md"
                  "docs/content/get-started/install.md"
                  "dev/native-tls-smoke.sh"]]
      (is (= #{built} (set (re-seq #"SecP384r1MLKEM1024,[A-Za-z0-9,]+" (slurp file)))) file))))
