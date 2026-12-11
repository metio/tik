;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.roles-rows-test
  "tik roles skips a settled ticket by its derivation cache row and
  answers exactly what deriving every ticket answers: with a warm cache,
  a missing or unreadable one, a row whose ticket has gained an event
  since, and a forged row whose fingerprint does not match."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.harness :as h]
            [tik.next :as next-lens]
            [tik.process :as process])
  (:import (java.io File)
           (java.nio.file Files)))

(defn- forget-rows!
  "Drop every derivation cache row this JVM holds in memory, so the next
  lookup reads the cache file as a fresh command would."
  []
  (reset! core/cache-state {})
  (dc/clear!))

(use-fixtures :each (fn [f] (forget-rows!) (f) (forget-rows!)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- run [root & args]
  (h/with-cli-root root #(cli/run-argv (mapv str args))))

(defn- tik! [root & args]
  (let [r (apply run root args)]
    (when-not (zero? (:exit r))
      (throw (ex-info (str "tik " (first args) " failed: " (:err r)) r)))
    (:out r)))

(defn- new-ticket! [root & args]
  (str/trim (first (str/split-lines (apply tik! root "new" args)))))

(defn- in-store
  "Call f with the store at `root`, bound the way a command binds it."
  [root f]
  (binding [core/*root* (str root)]
    (f (core/the-store))))

(defn- gated-process
  "A process whose ticket settles once a member of `role` signs [:ok]."
  [id role]
  {:process/id id :process/version 1 :process/guard-vocab 2
   :lint {:runbooks :off}
   :process/roles {role {:members ["seb"]}}
   :process/facts {[:ok] :boolean}
   :process/stages [{:stage/id :open}
                    {:stage/id :signed :after [:open] :stage/sticky? true
                     :guards [[:signed-by role [:ok]]]}]})

(defn- roles-store!
  "A store with a settled ticket of process :alpha (role :alpha-signer)
  and an unsettled ticket `open` of process :beta (role :beta-signer)."
  []
  (let [root (h/temp-dir! "tik-roles")]
    (.mkdirs (io/file root "tickets"))
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "alpha.edn") (pr-str (gated-process :alpha :alpha-signer)))
    (spit (io/file root "processes" "beta.edn") (pr-str (gated-process :beta :beta-signer)))
    (let [done (new-ticket! root "alpha" "--title" "done" "--actor" "seb")
          open (new-ticket! root "beta" "--title" "open" "--actor" "seb")]
      (tik! root "set" done "ok=true" "--actor" "seb")
      {:root root :done done :open open})))

(defn- derived-roles
  "The rows tik roles prints, with every ticket derived from its log."
  [s t]
  (vec (distinct
        (for [[p roles] (distinct
                         (for [{:keys [events process roles]} (core/all-ticket-ctx s)
                               :when (not (next-lens/settled? process events t roles))]
                           [process roles]))
              [role {:keys [members stages]}] (process/roles-gating p roles)]
          {:role role :process (:process/id p) :members members :stages stages}))))

(defn- roles-edn [root]
  (edn/read-string (tik! root "roles" "--edn")))

(defn- agrees? [root]
  (forget-rows!)
  (let [expected (in-store root (fn [s] (derived-roles s (core/now))))]
    (forget-rows!)
    (= expected (roles-edn root))))

(defn- cache-file ^File [root]
  (in-store root (fn [_] (core/cache-file))))

(defn- role-names [root]
  (forget-rows!)
  (set (map :role (roles-edn root))))

(defn- copy-tree!
  "Copy `src` (a file or directory) to `dest`, skipping symbolic links."
  [^File src ^File dest]
  (cond
    (Files/isSymbolicLink (.toPath src)) nil
    (.isDirectory src) (do (.mkdirs dest)
                           (doseq [^File c (.listFiles src)]
                             (copy-tree! c (io/file dest (.getName c)))))
    (.isFile src) (do (io/make-parents dest) (io/copy src dest))))

(defn- fixture-copies
  "A temp copy of the repository's own store and of every corpus case
  that holds tickets, so the cache file a command writes stays out of
  the checkout."
  []
  (for [^File root (concat [(io/file repo)]
                           (filter #(.isDirectory (io/file ^File % "tickets"))
                                   (.listFiles (io/file repo "corpus"))))
        :let [dest (h/temp-dir! "tik-roles-copy")]]
    (do (doseq [n ["tickets" "processes" "actors" "roles.edn" "signatures.edn" "pq-signers"]
                :let [src (io/file root n)]
                :when (.exists src)]
          (copy-tree! src (io/file dest n)))
        dest)))

(deftest roles-from-rows-are-roles-derived-on-every-fixture-store
  (doseq [root (fixture-copies)]
    (testing (str root)
      (is (agrees? root))
      (is (agrees? root) "and again from the rows the first command wrote"))))

(deftest roles-skip-a-settled-ticket-by-its-row
  (let [{:keys [root]} (roles-store!)]
    (is (agrees? root))
    (is (= #{:beta-signer} (role-names root)) "rows written by the first command")
    (is (.isFile (cache-file root)))
    (is (agrees? root))))

(deftest roles-agree-without-a-readable-cache
  (let [{:keys [root]} (roles-store!)]
    (tik! root "roles")
    (io/delete-file (cache-file root) true)
    (is (agrees? root))
    (spit (cache-file root) "{not json")
    (is (agrees? root))
    (is (= #{:beta-signer} (role-names root)))))

(deftest roles-read-no-row-once-its-ticket-gained-an-event
  (let [{:keys [root open]} (roles-store!)]
    (tik! root "roles")
    (tik! root "set" open "ok=true" "--actor" "seb")
    (is (agrees? root))
    (is (empty? (role-names root)) "the open ticket settled after its row was written")))

(deftest roles-read-no-forged-row
  (let [{:keys [root open]} (roles-store!)
        parse (requiring-resolve 'cheshire.core/parse-string)
        emit (requiring-resolve 'cheshire.core/generate-string)]
    (tik! root "roles")
    (spit (cache-file root)
          (emit (-> (parse (slurp (cache-file root)))
                    (assoc-in [open "fp"] "0000")
                    (assoc-in [open "row" "settled?"] true))))
    (is (agrees? root))
    (is (= #{:beta-signer} (role-names root))
        "a row claiming settled under another fingerprint is derived again")))
