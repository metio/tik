;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.server-test
  "tik-server's own dispatch: it runs the server verbs and refuses the
  CLI's, and the build check refuses a tik of another build."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.build-info :as build-info]
            [tik.cli-core :as core]
            [tik.server :as server]
            [tik.self :as self]))

(defn- run
  "tik-server's answer to `args`: {:exit :out :err}, every exit trapped."
  [args]
  (let [out (java.io.StringWriter.) err (java.io.StringWriter.)
        code (atom nil)]
    (binding [*out* out *err* err
              core/*exit-fn* (fn [c] (reset! code c) (throw (ex-info "exit" {:tik.cli/exit c})))]
      (try (server/run args)
           (catch clojure.lang.ExceptionInfo e
             (when-not (contains? (ex-data e) :tik.cli/exit) (throw e)))))
    {:exit @code :out (str out) :err (str err)}))

(deftest a-cli-verb-is-refused-naming-the-cli
  (let [r (run ["ls" "--edn"])]
    (is (= 2 (:exit r)))
    (is (str/includes? (:err r) "the tik CLI runs it: tik ls"))))

(deftest an-unknown-flag-runs-nothing
  (let [r (run ["serve" "--frobnicate" "x"])]
    (is (= 1 (:exit r)))
    (is (str/includes? (:err r) "--frobnicate"))))

(deftest help-and-version
  (is (zero? (:exit (run ["help"]))))
  (is (str/includes? (:out (run ["help"])) "tik-server webhook github"))
  (is (= 2 (:exit (run []))) "no verb is a usage error")
  (let [r (run ["version" "--edn"])]
    (is (nil? (:exit r)) "version returns without exiting")
    (is (= (build-info/build-identity) (read-string (:out r))))))

(deftest the-server-refuses-a-cli-of-another-build
  (let [dir (java.nio.file.Files/createTempDirectory "tik-self" (make-array java.nio.file.attribute.FileAttribute 0))
        fake (java.io.File. (str dir) "tik")
        script (fn [edn] (spit fake (str "#!/bin/sh\necho '" edn "'\n")) (.setExecutable fake true))]
    (try
      (self/verify-cli-build!)
      (self/use-exec! [(str fake)])
      (testing "another commit"
        (script (pr-str (assoc (build-info/build-identity) :commit "0000000")))
        (is (str/includes? (str (self/cli-build-problem)) "install tik and tik-server from one release")))
      (testing "no identity at all, as a tik from before the split prints"
        (spit fake "#!/bin/sh\nexit 1\n")
        (is (str/includes? (str (self/cli-build-problem)) "prints no build identity")))
      (testing "the positive control: the same build"
        (script (pr-str (build-info/build-identity)))
        (is (nil? (self/cli-build-problem))))
      (finally
        (self/use-exec! nil)
        (reset! @#'self/verify-cli-build false)))))

(deftest an-unknown-word-names-the-server-verbs-not-a-cli-verb
  (testing "a typo of a server verb is no CLI verb, so the answer lists the server verbs"
    (doseq [word ["serv" "srve" "listen"]]
      (let [r (run [word "--port" "7777"])]
        (is (= 2 (:exit r)))
        (is (not (str/includes? (:err r) (str "tik " word))) "names no CLI verb that does not exist")
        (is (str/includes? (:err r) "serve"))
        (is (str/includes? (:err r) "backend")))))
  (testing "the positive control: a verb the CLI dispatches is still sent to the CLI"
    (is (str/includes? (:err (run ["explain" "abc"])) "the tik CLI runs it: tik explain"))))

(deftest the-cli-verbs-are-the-verbs-the-cli-dispatches
  ;; tik-server never links tik.cli, so the verb list it redirects to is
  ;; read here from the source of the CLI's dispatch
  (let [forms (read-string (str "[" (slurp "cli/tik/cli.clj") "]"))
        run-command (some #(when (and (seq? %) (= 'defn- (first %)) (= 'run-command (second %))) %) forms)
        case-form (some #(when (and (seq? %) (= 'case (first %))) %) (tree-seq coll? seq run-command))
        keys-of (fn [k] (if (seq? k) (filter string? k) (when (string? k) [k])))
        dispatched (set (mapcat keys-of (take-nth 2 (drop 2 case-form))))]
    (is (contains? dispatched "explain") "the reader found the dispatch")
    (is (= (disj dispatched "help" "--help" "-h") self/cli-verbs))))

(defn- with-cli
  "Run tik-server `args` with the CLI command resolving to `cmd` and the
  build problem `problem`, every verb's body replaced by :started."
  [cmd problem args]
  (with-redefs [self/cli-command! (constantly cmd)
                self/cli-build-problem (constantly problem)
                server/dispatch (fn [_ _] (println "started"))]
    (run args)))

(deftest the-cli-check-follows-the-surfaces-that-start-tik
  (let [f (java.io.File/createTempFile "tik-token" ".txt")]
    (try
      (testing "no nameable tik: the verbs that serve MCP refuse to start"
        (doseq [args [["mcp"] ["serve" "--mcp-token-file" (str f)] ["serve" "--surfaces" "http,mcp" "--mcp-token-file" (str f)]]]
          (let [r (with-cli nil nil args)]
            (is (= 2 (:exit r)) (pr-str args))
            (is (str/includes? (:err r) "cannot name the tik executable") (pr-str args)))))
      (testing "a tik of another build: the board and sync API run in-process and start"
        (doseq [args [["serve"] ["serve" "--surfaces" "http"] ["serve" "--surfaces" "http,sync" "--mcp-origin" "http://127.0.0.1:7777"]]]
          (let [r (with-cli [["tik"] []] "another build" args)]
            (is (nil? (:exit r)) (pr-str args))
            (is (str/includes? (:out r) "started") (pr-str args)))))
      (testing "the positive control: a tik of another build refuses MCP"
        (let [r (with-cli [["tik"] []] "another build" ["serve" "--mcp-token-file" (str f)])]
          (is (= 2 (:exit r)))
          (is (str/includes? (:err r) "another build"))))
      (finally (.delete f)))))

(deftest notify-verbose-is-a-server-flag
  (let [r (with-cli [["tik"] []] nil ["notify" "run" "--verbose"])]
    (is (nil? (:exit r)) (:err r))
    (is (str/includes? (:out r) "started"))))

(deftest every-flag-a-server-verb-reads-is-known
  (doseq [f ["serve" "notifier" "backend" "webhook_github" "rederive_service" "build_info"]
          [_ k] (re-seq #"\(:([a-z][a-z0-9-]*) opts\)" (slurp (str "cli/tik/" f ".clj")))]
    (is (contains? server/known-flags k) (str f ".clj reads --" k))))
