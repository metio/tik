;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.migrate-composite-test
  "`tik migrate composite` (ADR 0055 point 8): the anchor records each
  event's classical verdict, the dry run lists every ticket whose stages
  change and writes nothing, only a witness key signs, and `tik verify`
  checks the anchor a reader pins (point 9)."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.harness :as h]
            [tik.migration-anchor :as anchor]
            [tik.remote :as remote]
            [tik.sign :as sign]
            [tik.store-registry :as store-registry]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.io File)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- run
  "tik with `args` in this JVM against the store at `root`, as seb, with
  the composite key named `key-name` (seb's unless given)."
  ([root args] (run root args "seb"))
  ([root args key-name]
   (h/with-cli-root root
     #(cli/run-argv (into (mapv str args)
                          ["--actor" "seb" "--key" (:file (h/composite-key! key-name))])))))

(defn- tik!
  "`run`, throwing unless it exits 0."
  [root & args]
  (let [r (run root args)]
    (when-not (zero? (:exit r))
      (throw (ex-info (str "tik " (first args) " failed: " (:out r) (:err r)) r)))
    r))

(defn- new-ticket!
  "A new support-request ticket titled `title` in the store at `root`; its id."
  [root title]
  (str/trim (first (str/split-lines (:out (tik! root "new" "support-request" "--title" title))))))

(defn- create-id
  "The id of ticket `id`'s create event."
  [root id]
  (->> (store/events (fstore/file-store (str root)) (parse-uuid id))
       (filter #(= :ticket/create (:event/type %)))
       first
       :event/id))

(defn- drop-csig!
  "Remove every composite signature of event `eid` of ticket `id`."
  [root id eid]
  (doseq [^File f (.listFiles (h/events-dir root id))
          :when (str/starts-with? (.getName f) (str eid ".csig."))]
    (io/delete-file f)))

(defn- sshsig!
  "Sign event `eid` of ticket `id` with the OpenSSH key `key-file`, as a
  `.sig.` sidecar beside it."
  [root id eid key-file]
  (let [ev (io/file (h/events-dir root id) (str eid ".edn"))
        sig (sign/sign-bytes key-file (java.nio.file.Files/readAllBytes (.toPath ev)))]
    (io/copy sig (io/file (h/events-dir root id)
                          (str eid ".sig." (sign/signature-fingerprint sig))))))

(defn- store!
  "A store whose `actors` registers seb's composite key, seb's Ed25519
  key, and a witness key, with four tickets whose create events are
  covered: by a composite signature (:composite), by seb's SSHSIG
  signature alone (:classical), by nothing (:unsigned), and by an SSHSIG
  signature of a key `actors` does not register (:failed)."
  []
  (let [root (h/temp-dir! "tik-migrate")
        ssh-key (str (io/file (h/temp-dir! "tik-migrate-ssh") "seb"))
        stranger (str (io/file (h/temp-dir! "tik-migrate-ssh") "stranger"))
        seb-pub (h/keygen! ssh-key)]
    (h/keygen! stranger)
    (io/copy (io/file repo "processes" "support-request.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "support-request.edn"))
    (h/grant-composite! root "seb" "seb")
    (spit (io/file root "actors")
          (str (sign/allowed-signers-line "seb" seb-pub) "\n"
               (h/composite-actors-line "witness" "witness" ["tik-anchor" "tik-witness"]) "\n")
          :append true)
    (h/signs-no-definitions! root)
    (let [ids (into {} (for [k [:composite :classical :unsigned :failed]]
                         [k (new-ticket! root (name k))]))
          creates (into {} (for [[k id] ids] [k (create-id root id)]))]
      (doseq [k [:classical :unsigned :failed]]
        (drop-csig! root (ids k) (creates k)))
      (sshsig! root (:classical ids) (:classical creates) ssh-key)
      (sshsig! root (:failed ids) (:failed creates) stranger)
      {:root root :ids ids :creates creates})))

(defn- anchor-files
  "The files under the store's anchors directory."
  [root]
  (sort (map #(.getName ^File %) (or (.listFiles (io/file root anchor/directory)) []))))

(deftest the_dry_run_lists_stage_changes_and_writes_nothing
  (let [{:keys [root ids creates]} (store!)
        r (tik! root "migrate" "composite" "--dry-run" "--edn")
        report (edn/read-string {:readers {'inst #(java.time.Instant/parse %)}} (:out r))
        changed (set (map (comp str :ticket) (:changes report)))]
    (testing "each verdict is counted"
      (is (= {:verified 1 :unsigned 1 :failed 1} (:counts report)))
      (is (= 1 (:covered report)) "only the composite ticket's create is covered"))
    (testing "the tickets whose create is not credited lose every stage, and only they"
      (is (= #{(:unsigned ids) (:failed ids)} changed))
      (is (every? #(some #{:received} (:lost %)) (:changes report))))
    (testing "nothing is written"
      (is (empty? (anchor-files root)))
      (is (nil? (:digest report))))
    (testing "the human report names each changed ticket and stage"
      (let [out (:out (tik! root "migrate" "composite" "--dry-run"))]
        (is (str/includes? out "3 event(s) go into the anchor: 1 verified, 1 unsigned, 1 failed"))
        (is (str/includes? out "2 of 4 ticket(s) change"))
        (is (str/includes? out "- :received would no longer be reached"))
        (is (str/includes? out "dry run: nothing was written"))))
    (is (some? (:classical creates)))))

(deftest only_a_witness_key_signs_the_anchor
  (let [{:keys [root]} (store!)
        r (run root ["migrate" "composite"])]
    (is (not (zero? (:exit r))))
    (is (str/includes? (str (:out r) (:err r)) "only a witness key"))
    (is (empty? (anchor-files root)) "a refused key writes nothing")))

(deftest the_anchor_records_each_classical_verdict_and_readers_pin_it
  (let [{:keys [root creates]} (store!)
        r (run root ["migrate" "composite" "--edn"] "witness")
        _ (is (zero? (:exit r)) (str (:out r) (:err r)))
        report (edn/read-string {:readers {'inst #(java.time.Instant/parse %)}} (:out r))
        [anchor-name] (filter #(str/ends-with? % ".edn") (anchor-files root))
        stem (str/replace anchor-name #"\.edn$" "")
        bytes (java.nio.file.Files/readAllBytes (.toPath (io/file root anchor/directory anchor-name)))
        body (:body (anchor/read-anchor stem bytes))
        events (:anchor/events body)]
    (testing "one anchor and one witness signature, named by the anchor's instant"
      (is (= 2 (count (anchor-files root))))
      (is (some #(str/starts-with? % (str stem ".csig.")) (anchor-files root)))
      (is (= (:digest report) (anchor/digest bytes))))
    (testing "the anchor lists every event no composite signature covers, with its verdict"
      (is (= #{(:classical creates) (:unsigned creates) (:failed creates)} (set (keys events))))
      (is (= :verified (get-in events [(:classical creates) :verdict])))
      (is (= "seb" (get-in events [(:classical creates) :actor])))
      (is (re-matches #"SHA256:[A-Za-z0-9+/]{43}" (get-in events [(:classical creates) :key])))
      (is (= {:verdict :unsigned} (get events (:unsigned creates))))
      (is (= {:verdict :failed} (get events (:failed creates)))))
    (testing "the anchor records the actors file it judged against"
      (is (= (canonical/sha256-hex-bytes (java.nio.file.Files/readAllBytes (.toPath (io/file root "actors")))) (:anchor/actors body))))
    (testing "tik verify checks the pinned anchor"
      (let [ok (run root ["verify" "--expect-anchor" (:digest report)])]
        (is (str/includes? (:out ok) "the anchor you pinned"))
        (is (str/includes? (:out ok) "is in the store and verifies")))
      (let [bad (run root ["verify" "--expect-anchor" (str/join (repeat 64 "b"))])]
        (is (not (zero? (:exit bad))))
        (is (str/includes? (:out bad) "no anchor in this store with that digest verifies")))
      (let [prefix (run root ["verify" "--expect-anchor" "abcd"])]
        (is (not (zero? (:exit prefix))))
        (is (str/includes? (str (:out prefix) (:err prefix)) "full SHA-256"))))
    (testing "an unpinned anchor is named as such"
      (is (str/includes? (:out (run root ["verify"])) "is unpinned")))
    (testing "the store's entry in stores.edn pins it as --expect-anchor does"
      (let [cfg (h/temp-dir! "tik-migrate-config")
            reg (io/file cfg "stores.edn")
            pin! (fn [digest]
                   (spit reg (pr-str {:stores {:metio {:root (str root) :org "metio" :actor "seb"
                                                       :anchor digest}}})))]
        (with-redefs [store-registry/path (constantly (str reg))]
          (pin! (:digest report))
          (is (str/includes? (:out (run root ["verify"])) "the anchor you pinned"))
          (pin! (str/join (repeat 64 "c")))
          (let [bad (run root ["verify"])]
            (is (not (zero? (:exit bad))))
            (is (str/includes? (:out bad) "you pinned the anchor"))))))))

(deftest a_replica_is_refused
  (let [{:keys [root]} (store!)]
    (spit (io/file root "remote.edn") "{}")
    (with-redefs [remote/before-command! (fn [& _])
                  remote/after-command! (fn [& _])]
      (let [r (run root ["migrate" "composite" "--dry-run"])]
        (is (not (zero? (:exit r))))
        (is (str/includes? (str (:out r) (:err r)) "replica"))))))
