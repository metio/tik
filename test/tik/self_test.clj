;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.self-test
  "How a tik process names the tik CLI and tik-server of its own build."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.self :as self]))

(def ^:private native {"org.graalvm.nativeimage.imagecode" "runtime"})

(deftest exec-names-the-cli
  (is (= [["/x/tik"] []] (self/command :cli {:exec ["/x/tik"] :props native})))
  (is (= [["/opt/tik-server"] []]
         (self/command :server {:exec ["/x/tik"] :props (assoc native "tik.self.exe" "/opt/tik-server")}))
      ":exec names the CLI only"))

(deftest a-native-image-runs-itself-its-sibling-or-the-path
  (let [files #{"/opt/tik" "/usr/bin/tik-server"}
        opts (fn [exe] {:props (assoc native "tik.self.exe" exe) :path "/usr/bin:/bin" :file? files})]
    (is (= [["/opt/tik"] []] (self/command :cli (opts "/opt/tik"))) "its own file name is the role's")
    (is (= [["/opt/tik"] []] (self/command :cli (opts "/opt/tik-server"))) "the CLI beside the server")
    (is (= [["/usr/bin/tik-server"] []] (self/command :server (opts "/opt/tik")))
        "no server beside the CLI: the one on PATH")
    (is (nil? (self/command :server {:props (assoc native "tik.self.exe" "/opt/tik") :path "/bin" :file? files}))
        "neither beside it nor on PATH")))

(deftest babashka-runs-its-checkout-for-either-role
  (let [props {"babashka.version" "1" "babashka.config" "/r/bb.edn" "tik.self.exe" "/bin/bb"
               "org.graalvm.nativeimage.imagecode" "runtime"}]
    (is (= [["/bin/bb"] ["--config" "/r/bb.edn" "tik"]] (self/command :cli {:props props})))
    (is (= [["/bin/bb"] ["--config" "/r/bb.edn" "tik"]] (self/command :server {:props props})))
    (is (nil? (self/command :cli {:props (dissoc props "babashka.config")}))
        "babashka without a config cannot name the checkout")))

(deftest a-jvm-runs-the-roles-entry-point-on-its-class-path
  (let [props {"java.home" "/jvm" "java.class.path" "a.jar:b"}]
    (is (= [["/jvm/bin/java"] ["-cp" "a.jar:b" "clojure.main" "-m" "tik.main.cli"]]
           (self/command :cli {:props props})))
    (is (= "tik.main.server" (last (second (self/command :server {:props props})))))
    (is (nil? (self/command :cli {:props {}})) "nothing to go on")))

(deftest forwarded-properties-go-between-prefix-and-suffix
  (is (= ["/jvm/bin/java" "-Djavax.net.ssl.trustStore=/ca.p12" "-cp" "x" "clojure.main" "-m" "tik.main.cli" "ls"]
         (self/argv [["/jvm/bin/java"] ["-cp" "x" "clojure.main" "-m" "tik.main.cli"]]
                    {"javax.net.ssl.trustStore" "/ca.p12" "java.home" "/jvm"} ["ls"]))))

(deftest a-captured-run-answers-whole-or-says-why
  (testing "a program's outputs and exit"
    (let [r (self/run-captured ["sh" "-c" "echo out; echo err >&2; exit 3"] {})]
      (is (= {:exit 3 :out "out\n" :err "err\n"} r))))
  (testing "a program that cannot start"
    (let [r (self/run-captured ["/nonexistent/tik"] {})]
      (is (= 127 (:exit r)))
      (is (str/includes? (:err r) "cannot start /nonexistent/tik")))))

(deftest a-server-verb-goes-to-tik-server
  (is (= ["serve" "--port" "7777"] (self/server-form ["serve" "--port" "7777"])))
  (is (= ["mcp"] (self/server-form ["mcp"])))
  (is (= ["notify" "watch" "--store" "s"] (self/server-form ["notify" "watch" "--store" "s"])))
  (is (nil? (self/server-form ["notify" "desktop" "--config" "d.edn"]))
      "the desktop subscriber signs reviews, so the CLI runs it")
  (is (= ["rederive" "--port" "1"] (self/server-form ["rederive" "--serve" "--port" "1"])))
  (is (nil? (self/server-form ["rederive" "b.tgz" "--edn"])) "rederive without --serve is the CLI's")
  (is (= ["webhook" "github" "--config" "g.edn"]
         (self/server-form ["bridge" "github" "--config" "g.edn" "--webhook"])))
  (is (nil? (self/server-form ["bridge" "github" "--config" "g.edn"])) "a poll is the CLI's")
  (is (nil? (self/server-form ["ls" "--edn"])))
  (is (nil? (self/server-form []))))

(deftest a-tik-server-child-runs-the-cli-its-parent-was-configured-with
  (let [prev-prop (System/getProperty "tik.exec")
        prev-exec (self/use-exec! nil)]
    (try
      (System/setProperty "tik.exec" "[\"/x/tik\" \"--flag\"]")
      (is (= [["/x/tik" "--flag"] []] (self/cli-command!))
          "the exec its parent handed it as -Dtik.exec")
      (is (= "[\"/x/tik\" \"--flag\"]" (get (self/server-properties {}) "tik.exec"))
          "and hands on to a tik-server it starts itself")
      (is (nil? (get (self/runtime-properties) "tik.exec")) "a CLI child is never told")
      (self/use-exec! ["/y/tik"])
      (is (= [["/y/tik"] []] (self/cli-command!)) "its own config wins")
      (self/use-exec! nil)
      (doseq [bad ["" "nil" "[]" "[1]" "\"/x/tik\"" "{:a 1}" "[\"/x/tik\""]]
        (System/setProperty "tik.exec" bad)
        (is (not= ["/x/tik"] (first (self/cli-command!))) (str "a malformed value is no exec: " bad)))
      (finally
        (if prev-prop (System/setProperty "tik.exec" prev-prop) (System/clearProperty "tik.exec"))
        (self/use-exec! prev-exec)))))
