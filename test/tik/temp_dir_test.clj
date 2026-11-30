;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.temp-dir-test
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [tik.backend-stores :as backend-stores]
            [tik.bundle :as bundle]
            [tik.cli-core :as cli-core]))

(defn- mode
  "The permissions of f itself, a link not followed, as rwx------."
  [f]
  (java.nio.file.attribute.PosixFilePermissions/toString
   (java.nio.file.Files/getPosixFilePermissions (.toPath (io/file f))
                                                (into-array java.nio.file.LinkOption [java.nio.file.LinkOption/NOFOLLOW_LINKS]))))

(deftest call-with-temp-dir-is-private-and-removed
  (let [seen (atom nil)]
    (is (= :v (cli-core/call-with-temp-dir "tik-test"
                                           (fn [^java.io.File d]
                                             (reset! seen d)
                                             (is (instance? java.io.File d))
                                             (is (= "rwx------" (mode d)))
                                             (spit (io/file d "f") "x")
                                             :v))))
    (is (not (.exists ^java.io.File @seen)))
    (testing "also when the body throws"
      (is (thrown? clojure.lang.ExceptionInfo
                   (cli-core/call-with-temp-dir "tik-test" (fn [d] (reset! seen d) (throw (ex-info "x" {}))))))
      (is (not (.exists ^java.io.File @seen))))))

(deftest delete-tree-removes-links-not-their-targets
  (let [base (.toFile (java.nio.file.Files/createTempDirectory "tik-delete-" (make-array java.nio.file.attribute.FileAttribute 0)))
        outside (io/file base "outside")
        tree (io/file base "tree")]
    (try
      (.mkdirs (io/file outside "keep"))
      (spit (io/file outside "keep" "precious") "p")
      (.mkdirs (io/file tree "sub"))
      (java.nio.file.Files/createSymbolicLink (.toPath (io/file tree "sub" "link")) (.toPath outside)
                                              (make-array java.nio.file.attribute.FileAttribute 0))
      (cli-core/delete-tree! tree)
      (is (not (.exists tree)))
      (is (= "p" (slurp (io/file outside "keep" "precious"))))
      (testing "bundle's own removal too"
        (.mkdirs tree)
        (java.nio.file.Files/createSymbolicLink (.toPath (io/file tree "link")) (.toPath outside)
                                                (make-array java.nio.file.attribute.FileAttribute 0))
        (bundle/delete-tree! tree)
        (is (not (.exists tree)))
        (is (= "p" (slurp (io/file outside "keep" "precious")))))
      (testing "the quiet variant answers nil for nothing there"
        (is (nil? (cli-core/delete-tree-quietly! tree))))
      (finally (cli-core/delete-tree! base)))))

(deftest the-backend-runtime-dir-is-private
  (let [d (backend-stores/private-runtime-dir!)]
    (try
      (is (= "rwx------" (mode d)))
      (is (re-find #"^tik-backend\." (.getName d)))
      (finally (cli-core/delete-tree! d)))))
