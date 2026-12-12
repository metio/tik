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
