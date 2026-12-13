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
  (let [argv (comp :argv self/server-form)]
    (is (= ["serve" "--port" "7777"] (argv ["serve" "--port" "7777"])))
    (is (= ["mcp"] (argv ["mcp"])))
    (is (= ["notify" "watch" "--store" "s"] (argv ["notify" "watch" "--store" "s"])))
    (is (nil? (self/server-form ["notify" "desktop" "--config" "d.edn"]))
        "the desktop subscriber signs reviews, so the CLI runs it")
    (is (= ["rederive" "--port" "1"] (argv ["rederive" "--serve" "--port" "1"])))
    (is (nil? (self/server-form ["rederive" "b.tgz" "--edn"])) "rederive without --serve is the CLI's")
    (is (= ["webhook" "github" "--config" "g.edn"]
           (argv ["bridge" "github" "--config" "g.edn" "--webhook"])))
    (is (nil? (self/server-form ["bridge" "github" "--config" "g.edn"])) "a poll is the CLI's")
    (is (nil? (self/server-form ["ls" "--edn"])))
    (is (nil? (self/server-form [])))))

(deftest a-leading-store-goes-to-tik-server-as-its-environment
  (testing "the verb after the prefix decides, and the store rides in TIK_STORE"
    (is (= {:verb "serve" :argv ["serve"] :env {"TIK_STORE" "x"}}
           (self/server-form ["--store" "x" "serve"])))
    (is (= {:verb "mcp" :argv ["mcp"] :env {"TIK_STORE" "x"}}
           (self/server-form ["--store=x" "mcp"])))
    (is (= {:verb "rederive" :argv ["rederive" "--port" "1"] :env {"TIK_STORE" "x"}}
           (self/server-form ["--store" "x" "rederive" "--serve" "--port" "1"])))
    (is (= {:verb "bridge" :argv ["webhook" "github"] :env {"TIK_STORE" "x"}}
           (self/server-form ["--store" "x" "bridge" "github" "--webhook"])))
    (is (= {:verb "notify" :argv ["notify" "watch"] :env {"TIK_STORE" "x"}}
           (self/server-form ["--store" "x" "notify" "watch"]))))
  (testing "without the prefix the environment is left alone"
    (is (= {:verb "serve" :argv ["serve"] :env {}} (self/server-form ["serve"]))))
  (testing "a CLI verb after the prefix, and a prefix the CLI refuses, stay with the CLI"
    (is (nil? (self/server-form ["--store" "x" "ls"])))
    (is (nil? (self/server-form ["--store" "x" "notify" "desktop"])))
    (is (nil? (self/server-form ["--store"])))
    (is (nil? (self/server-form ["--store" "x"])))
    (is (nil? (self/server-form ["--store" "--edn" "serve"])))
    (is (nil? (self/server-form ["--store=" "serve"])))))
