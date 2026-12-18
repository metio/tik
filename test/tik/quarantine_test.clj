;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.quarantine-test
  "`tik quarantine` repairs a store that holds a second root of a ticket
  and its descendants, the state two forge bridges with different actors
  left on a server: `tik verify` names what a replica refuses, the
  maintainer moves it into the quarantine after a signed record, and
  nothing brings it back."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.time Instant)))

(def ^:private tid #uuid "12501c51-0000-4000-8000-000000000001")

(defn- at [s] (.plusSeconds (Instant/parse "2026-12-18T00:00:00Z") (long s)))

(defn- incident
  "A file store whose ticket holds the root the prox15 bridge minted, a
  second root by the Mac mini's bridge with a descendant, and a fact on
  the first root. seb is the maintainer and holds a composite key; claude
  holds one and is no maintainer."
  []
  (let [root (h/temp-dir! "tik-quarantine")
        s (fstore/file-store (str root))
        ks (mapv (fn [n] [n (:file (h/composite-key! n))]) ["seb" "claude"])
        a (event/create-ticket {:ticket tid :actor "github" :at (at 0) :title "ci failing" :process :track})
        b (event/create-ticket {:ticket tid :actor "github-mini" :at (at 60) :title "ci failing" :process :track})
        b1 (event/assert-fact {:ticket tid :actor "github-mini" :at (at 61) :parents #{(:event/id b)}
                               :path [:forge :host] :value "github.com"})
        a1 (event/assert-fact {:ticket tid :actor "github" :at (at 62) :parents #{(:event/id a)}
                               :path [:forge :host] :value "github.com"})]
    (doseq [[n _] ks] (h/grant-composite! root n n))
    (spit (io/file root "roles.edn") "{:maintainer {:members [\"seb\"]}}\n")
    (h/signs-no-definitions! root)
    (io/make-parents (io/file root "processes" "track.edn"))
    (io/copy (io/file "processes" "track.edn") (io/file root "processes" "track.edn"))
    ;; what a write path that skipped admission stored
    (doseq [e [a b b1 a1]] (store/append! s e))
    {:root (str root) :store s :key-files (into {} ks)
     :a a :b b :b1 b1 :a1 a1}))

(defn- tik [{:keys [root]} & argv]
  (binding [core/*root* root]
    (cli/run-argv (mapv str argv) {})))

(defn- ids [s] (set (map :event/id (store/events s tid))))

(deftest verify-names-what-a-replica-refuses
  (let [fx (incident)
        r (tik fx "verify" tid)]
    (is (not (zero? (:exit r))))
    (is (str/includes? (:out r) "a replica refuses it: step 2 :parents/second-root") (:out r))
    (is (str/includes? (:out r) (str "tik quarantine " tid)))))

(deftest a-dry-run-names-the-second-root-and-its-descendants-and-moves-nothing
  (let [{:keys [store b b1] :as fx} (incident)
        before (ids store)
        r (tik fx "quarantine" tid)]
    (is (zero? (:exit r)) (:err r))
    (is (str/includes? (:out r) "dry run"))
    (is (str/includes? (:out r) (subs (:event/id b) 0 15)))
    (is (str/includes? (:out r) (subs (:event/id b1) 0 15)))
    (is (= before (ids store)))))

(deftest only-the-maintainer-quarantines
  (let [{:keys [store key-files] :as fx} (incident)
        before (ids store)
        r (tik fx "quarantine" tid "--reason" "a second root of the streak" "--apply"
               "--actor" "claude" "--key" (key-files "claude"))]
    (is (= 1 (:exit r)))
    (is (str/includes? (:err r) "claude is no member of :maintainer") (:err r))
    (is (= before (ids store)))))

(deftest the-maintainer-quarantines-after-a-signed-record-and-nothing-brings-it-back
  (let [{:keys [root store key-files a a1 b b1] :as fx} (incident)
        r (tik fx "quarantine" tid (subs (:event/id b) 0 20)
               "--reason" "a second root the Mac mini's bridge minted" "--apply"
               "--actor" "seb" "--key" (key-files "seb"))]
    (is (zero? (:exit r)) (:err r))
    (let [record (first (filter #(= :attestation/add (:event/type %)) (store/events store tid)))]
      (testing "the live set keeps the first root and its descendants, and the record"
        (is (= #{(:event/id a) (:event/id a1) (:event/id record)} (ids store))))
      (testing "the record says who, when, which and why, and is signed"
        (is (= "seb" (:event/actor record)))
        (is (= {:claim :quarantine
                :events (vec (sort [(:event/id b) (:event/id b1)]))
                :reason "a second root the Mac mini's bridge minted"}
               (:event/body record)))
        (is (some #(str/starts-with? % (str (:event/id record) ".csig.")) (store/sidecar-names store tid))))
      (testing "the quarantine keeps the moved events byte for byte"
        (is (= #{(:event/id b) (:event/id b1)} (store/quarantined-ids store tid)))
        (is (= (:event/id b) (canonical/address-of-bytes (store/quarantined-bytes store tid (:event/id b)))))))
    (testing "verify finds nothing a replica refuses"
      (is (str/includes? (:out (tik fx "verify" tid)) "every event and sidecar is admissible")))
    (testing "an import of the quarantined root refuses it"
      (let [dir (h/temp-dir! "tik-bundle")
            f (io/file dir "tickets" (str tid) "events" (str (:event/id b) ".edn"))]
        (io/make-parents f)
        (spit f (canonical/emit (dissoc b :event/id)))
        (let [r (tik fx "import" (str dir) "--verify")]
          (is (= 3 (:exit r)) (str (:out r) (:err r)))
          (is (str/includes? (:out r) ":parents/quarantined"))
          (is (not (store/has-event? (fstore/file-store root) tid (:event/id b)))))))))

(deftest a-quarantine-that-would-remove-every-root-is-refused
  (let [{:keys [store key-files a b] :as fx} (incident)
        before (ids store)
        r (tik fx "quarantine" tid (:event/id a) (:event/id b) "--reason" "every root at once" "--apply"
               "--actor" "seb" "--key" (key-files "seb"))]
    (is (= 1 (:exit r)))
    (is (str/includes? (:err r) "without its :ticket/create") (:err r))
    (is (= before (ids store)))))
