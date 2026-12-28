;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.derivation-reuse-test
  "The arities that take an already derived value answer exactly what
  the arities that derive it themselves answer, on every ticket of the
  repository's own store and of the conformance corpus."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.explain :as explain]
            [tik.harness :as h]
            [tik.inspect :as inspect]
            [tik.next :as next-lens]
            [tik.reduce :as red]
            [tik.stage :as stage]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.time Instant)))

(use-fixtures :each (fn [f] (dc/clear!) (f) (dc/clear!)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- fixture-stores
  "The repository's own store and every corpus case that holds tickets,
  each as a copy whose events carry composite signatures derivation
  credits (h/credited-copy!)."
  []
  (map h/credited-copy!
       (concat [(io/file repo)]
               (filter #(.isDirectory (io/file ^File % "tickets"))
                       (.listFiles (io/file repo "corpus"))))))

(defn- derives
  "Call f with the store at `root` and every id it holds whose log derives."
  [^File root f]
  (binding [core/*root* (str root)]
    (let [s (core/the-store)]
      (f s (for [id (sort-by str (store/ticket-ids s))
                 :when (nil? (:error (core/ticket-row s (Instant/now) id)))]
             id)))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} explain-over-a-given-state-is-explain-over-the-log
  (doseq [root (fixture-stores)]
    (testing (str root)
      (derives
       root
       (fn [s ids]
         (let [t (Instant/now)]
           (is (seq ids))
           (doseq [id ids
                   :let [{:keys [events process roles state]} (core/ticket-ctx s id)
                         reached (stage/effective-reached process events t roles)]]
             (is (= state (red/ticket-state events)) (str id))
             (is (= (explain/explain process events t roles reached)
                    (explain/explain process events t roles reached state))
                 (str id)))))))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} contributions-over-given-blocks-are-contributions-over-the-log
  (doseq [root (fixture-stores)]
    (testing (str root)
      (derives
       root
       (fn [s ids]
         (let [t (Instant/now)]
           (doseq [id ids
                   :let [{:keys [events process roles state]} (core/ticket-ctx s id)
                         reached (stage/effective-reached process events t roles)
                         blocks (explain/explain process events t roles reached state)]]
             (is (= (next-lens/contributions id process events t roles)
                    (next-lens/contributions id process events t roles reached blocks)
                    (next-lens/contributions id process events t roles reached (vec blocks)))
                 (str id)))))))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} unmet-deps-over-a-given-state-are-unmet-deps-of-the-ticket
  (doseq [root (fixture-stores)]
    (testing (str root)
      (derives
       root
       (fn [s ids]
         (let [t (Instant/now)]
           (doseq [id ids
                   :let [{:keys [state]} (core/ticket-ctx s id)]]
             (is (= (inspect/unmet-deps s t id)
                    (inspect/unmet-deps s t id state))
                 (str id)))))))))

(deftest a-record-carries-the-blocks-and-contributions-of-a-fresh-derivation
  (doseq [root (fixture-stores)]
    (testing (str root)
      (derives
       root
       (fn [s _]
         (let [t (Instant/now)]
           (doseq [{:keys [id error blocks contributions]} (:rows (dc/records s t))
                   :when (not error)
                   :let [{:keys [events process roles]} (core/ticket-ctx s id)
                         reached (stage/effective-reached process events t roles)]]
             (is (= (explain/explain process events t roles reached) blocks) (str id))
             (is (= (next-lens/contributions id process events t roles) contributions)
                 (str id)))))))))
