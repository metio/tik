;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.mcp-child-test
  "The CLI child an MCP tool runs: how long it may take, and what the
  tool learns when it took longer."
  (:require [briko.mcp.inflight :as inflight]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.mcp :as mcp]
            [tik.self :as self])
  (:import (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)))

(deftest a-child-past-its-deadline-is-stopped-and-says-so
  (let [dir (.toFile (Files/createTempDirectory "tik-child" (make-array FileAttribute 0)))
        fake (io/file dir "tik")
        script (fn [& lines]
                 (spit fake (str (str/join "\n" (cons "#!/bin/sh" lines)) "\n"))
                 (.setExecutable fake true))]
    (try
      (self/use-exec! [(str fake)])
      (testing "a child that outlasts the deadline"
        (script "echo begun" "sleep 5")
        (with-redefs [mcp/child-deadline-ms 300]
          (let [r (mcp/child-cli ["ls"])]
            (is (= 124 (:exit r)))
            (is (str/includes? (:err r) (str fake " ran longer than 300 ms and was stopped"))))))
      (testing "the positive control: a child that ends in time"
        (script "echo ok")
        (is (= {:exit 0 :out "ok\n" :err ""} (mcp/child-cli ["ls"]))))
      (finally
        (self/use-exec! nil)
        (io/delete-file fake true)
        (io/delete-file dir true)))))

(deftest the-child-deadline-is-finite-and-below-the-request-deadline
  (is (pos-int? mcp/child-deadline-ms)
      "a child without a deadline could hold the CLI lock for good")
  (is (< mcp/child-deadline-ms (:deadline-ms inflight/defaults))
      "a child that begins at once is stopped before its request is abandoned"))
