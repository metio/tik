;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.main.cli-test
  "The tik CLI's deprecation shim: a server verb, with or without a
  leading store selector, runs in tik-server."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.main.cli :as main]
            [tik.self :as self]))

(defn- shim
  "The shim's answer to the CLI argv `args` with `server` as the
  tik-server command: {:exit :err}."
  [args server]
  (let [err (java.io.StringWriter.)]
    (with-redefs [self/command! (fn [_] server)]
      (let [exit (binding [*err* err]
                   (main/shim (self/server-form args)))]
        {:exit exit :err (str err)}))))

(def ^:private checks-its-call
  "A tik-server stand-in that exits 0 only when it runs `serve` with
  TIK_STORE=alpha in its environment."
  [["sh" "-c" "test \"$TIK_STORE\" = alpha && test \"$1\" = serve" "tik-server"] []])

(deftest a-store-prefixed-server-verb-runs-in-tik-server
  (testing "the store reaches tik-server as TIK_STORE"
    (let [{:keys [exit err]} (shim ["--store" "alpha" "serve"] checks-its-call)]
      (is (zero? exit) err)
      (is (str/includes? err "tik: 'serve' moved to tik-server"))))
  (testing "without tik-server the CLI says where the verb runs and exits 2"
    (let [{:keys [exit err]} (shim ["--store" "alpha" "serve"] nil)]
      (is (= 2 exit))
      (is (str/includes? err "tik: 'serve' runs in tik-server")))))
