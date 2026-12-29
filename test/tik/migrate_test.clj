;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.migrate-test
  "ADR 0002 end to end through the CLI: migration is dry-run by default
  and shows consequences; --apply is a signed event; pinning is honored
  on READ — an unmigrated ticket keeps deriving under its archived
  definition after the named file moves on (reproducibility over
  freshness), and verify stays green for both."
  (:require [tik.harness :as h]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.process :as process]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]))

(def ^:private repo (System/getProperty "user.dir"))

(defn- tik! [root & args]
  (:out (apply h/tik! {:root root :actor "seb"} args)))

(defn- tik-full! [root & args]
  (apply h/tik! {:root root :actor "seb"} args))

(deftest migrate-dry-run-then-apply
  (let [root (h/temp-dir! "tik-migrate")
        _ (io/make-parents (io/file root "processes" "x"))
        _ (io/copy (io/file repo "processes/tik-dev.edn")
                   (io/file root "processes/tik-dev.edn"))
        v1 (edn/read-string (slurp (io/file root "processes/tik-dev.edn")))
        ;; v2 adds a review requirement to :landed
        v2 (-> v1
               (assoc :process/version 2)
               (assoc-in [:process/facts [:review]] [:string {:min 4}])
               (update :process/stages
                       (fn [stages]
                         (mapv #(if (= :landed (:stage/id %))
                                  (update % :guards conj [:fact [:review]])
                                  %)
                               stages))))
        v2-file (io/file root "v2.edn")
        _ (spit v2-file (pr-str v2))
        id (str/trim (tik! root "new" "tik-dev" "--title" "migration subject"))
        _ (tik! root "set" id "summary=\"exercise ADR 0002 end to end\""
                "kind=:feature" "commit=\"abc1234\"" "gate=:green")]

    (testing "the ticket landed under v1"
      (is (str/includes? (tik! root "status" id) "landed")))

    (testing "dry run names the regression and records nothing"
      (let [out (tik! root "reprocess" id (str v2-file))]
        (is (str/includes? out ":landed would REGRESS"))
        (is (str/includes? out "dry run — nothing recorded")))
      (is (str/includes? (tik! root "status" id) "v1")))

    (testing "apply is a signed event that re-pins and re-derives"
      (let [out (tik! root "reprocess" id (str v2-file)
                      "--reason" "review requirement introduced" "--apply")]
        (is (str/includes? out "migrated")))
      (let [status (tik! root "status" id)]
        (is (str/includes? status "v2"))
        ;; :landed is sticky and was reached under v1 — it survives the
        ;; migration; the new requirement shows for anything not yet won
        (is (str/includes? status "landed"))))

    (testing "grandfathering: an unmigrated ticket keeps its v1 pin
              after the NAMED definition file moves on"
      (let [other (str/trim (tik! root "new" "tik-dev" "--title" "unmigrated"))]
        (spit (io/file root "processes/tik-dev.edn") (pr-str v2))
        (let [status (tik! root "status" other)]
          (is (str/includes? status "v1")
              "still derives under the archived v1 definition"))
        (is (str/includes? (tik! root "verify" other) "verify: PASS")
            "pinned hash resolves through the archive")
        (is (str/includes? (tik! root "verify" id) "verify: PASS")
            "the migrated ticket verifies under v2")))))

(deftest debug-agrees-with-status-unless-asked-otherwise
  (let [root (h/temp-dir! "tik-debug-pin")
        _ (io/make-parents (io/file root "processes" "x"))
        _ (io/copy (io/file repo "processes/tik-dev.edn")
                   (io/file root "processes/tik-dev.edn"))
        v1 (edn/read-string (slurp (io/file root "processes/tik-dev.edn")))
        ;; v2 drops the :landed requirements, so the two versions reach
        ;; different fixpoints over the same facts
        v2 (-> v1
               (assoc :process/version 2)
               (update :process/stages
                       (fn [stages]
                         (mapv #(if (= :landed (:stage/id %))
                                  (assoc % :guards [])
                                  %)
                               stages))))
        id (str/trim (tik! root "new" "tik-dev" "--title" "debug subject"))
        _ (tik! root "set" id "summary=\"a ticket pinned to v1\"" "kind=:feature")]

    (testing "an id alone debugs the pinned definition — status's answer"
      (let [{:keys [out err]} (tik-full! root "debug" id)]
        (is (not (str/includes? out "fixpoint: [:landed")))
        (is (not (str/includes? err "note: debugging against")))))

    (testing "a named definition that is not the pin says so"
      (spit (io/file root "processes/tik-dev.edn") (pr-str v2))
      (let [{:keys [out err]} (tik-full! root "debug" "tik-dev" id)]
        (is (str/includes? out ":landed"))
        (is (str/includes? err "note: debugging against"))
        (is (str/includes? err "ticket pins"))
        (is (str/includes? err "tik reprocess"))))

    (testing "the pinned view is unchanged by the file moving on"
      (let [{:keys [err]} (tik-full! root "debug" id)]
        (is (not (str/includes? err "note: debugging against")))))

    (testing "a process name alone still debugs the empty ticket"
      (is (str/includes? (tik! root "debug" "tik-dev") "fixpoint:")))))

;; ------------------------------------------------------------ by hash

(defn- hash-store!
  "A store in which alice holds a composite key and minted one
  support-request ticket, with a second definition of support-request
  archived unsigned: {:root :run :id :v2}, `run` running the CLI in this
  JVM as alice."
  []
  (let [root (str (h/temp-dir! "tik-migrate-hash"))
        k (str (:file (h/composite-key! "migrate-alice")))
        run (fn [& argv]
              (binding [core/*root* root]
                (cli/run-argv (into (mapv str argv) ["--actor" "alice" "--key" k]))))
        v2 (-> (canonical/parse (slurp (io/file repo "processes/support-request.edn")))
               (assoc :process/purpose "support requests, as a later definition reads them"))
        hash (process/process-hash v2)]
    (spit (io/file root "actors") (str (h/composite-actors-line "alice" "migrate-alice") "\n"))
    (h/signs-no-definitions! root)
    (io/copy (io/file repo "processes/support-request.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "support-request.edn"))
    (let [f (io/file root "processes" "by-hash" (str hash ".edn"))]
      (io/make-parents f)
      (spit f (canonical/emit v2)))
    {:root root :run run :v2 hash
     :id (first (str/split-lines (:out (run "new" "support-request" "--no-repo" "--title" "re-pin me"))))}))

(defn- event-count [root id]
  (count (store/events (fstore/file-store root) (parse-uuid id))))

(deftest reprocess-accepts-an-archived-hash
  (let [{:keys [root run id v2]} (hash-store!)
        before (event-count root id)
        dry (run "reprocess" id v2)]
    (is (zero? (:exit dry)) (str (:out dry) (:err dry)))
    (is (str/includes? (:out dry) "dry run — nothing recorded"))
    (is (= before (event-count root id)))
    (let [r (run "reprocess" id v2 "--apply")]
      (is (zero? (:exit r)) (str (:out r) (:err r)))
      (is (str/includes? (:out r) "migrated"))
      (is (= (inc before) (event-count root id)))
      (is (str/includes? (:out (run "status" id)) (subs v2 0 19))))))

(deftest reprocess-refuses-a-hash-the-store-has-not-archived
  (let [{:keys [root run id]} (hash-store!)
        before (event-count root id)
        r (run "reprocess" id (str "sha256-" (str/join (repeat 64 "0"))) "--apply")]
    (is (= 1 (:exit r)))
    (is (str/includes? (str (:out r) (:err r)) "tik process sign"))
    (is (= before (event-count root id)))))

(deftest reprocess-refuses-an-archived-file-that-does-not-hash-to-its-name
  (let [{:keys [root run id v2]} (hash-store!)
        f (io/file root "processes" "by-hash" (str v2 ".edn"))
        _ (spit f (canonical/emit (canonical/parse (slurp (io/file repo "processes/support-request.edn")))))
        before (event-count root id)
        r (run "reprocess" id v2 "--apply")]
    (is (= 1 (:exit r)))
    (is (str/includes? (str (:out r) (:err r)) "no archived definition"))
    (is (= before (event-count root id)))))
