;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.registry-scan-test
  "Finding the identity-registry tickets of a store parses one candidate
  file per ticket instead of every event, and finds exactly the tickets a
  parse of every event finds: a registry it missed would drop the
  passkey revocations recorded on it. The counts are calls rather than
  time, so they hold on any host."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.authenticator :as a]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.harness :as h]
            [tik.passkey :as passkey]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.verify :as verify]
            [tik.cose :as cose]))

(def ^:private task-process
  "A ticket settles once it records a result."
  {:process/id :task
   :process/version 1
   :process/guard-vocab 1
   :process/facts {[:result] [:string {:min 1}]
                   [:note] [:string {:min 1}]}
   :process/stages [{:stage/id :open :guards []}
                    {:stage/id :done :after [:open] :stage/sticky? true
                     :guards [[:fact [:result]]]}]})

(defn- run [root & args]
  (h/with-cli-root root #(cli/run-argv (mapv str args))))

(defn- tik! [{:keys [root key]} & args]
  (let [r (apply run root (concat args ["--actor" "alice" "--key" (str key)]))]
    (when-not (zero? (:exit r))
      (throw (ex-info (str "tik " (first args) " failed: " (:err r)) r)))
    (:out r)))

(defn- first-line [out]
  (str/trim (first (str/split-lines out))))

(defn- unusual-create-text
  "The create event `ev`, moved to ticket `ticket` and titled `title`,
  written the way no tik writes it but any EDN reader reads it: namespaced
  map syntax, commas, tabs and newlines, keys out of canonical order."
  [ev ticket title]
  (let [body (assoc (:event/body ev) :ticket/title title)
        emit-entries (fn [m ns-name]
                       (str/join ",\n   "
                                 (for [[k v] (reverse (sort-by str m))]
                                   (do (assert (= ns-name (namespace k)) k)
                                       (str ":" (name k) "\t" (canonical/emit v))))))]
    (str "#:event{:actor " (canonical/emit (:event/actor ev)) " ,\n"
         " :type\n\t:ticket/create ,\n"
         " :ticket #uuid \"" ticket "\"\n"
         " :at " (canonical/emit (:event/at ev)) "\n"
         " :parents #{}\n"
         " :body #:ticket{" (emit-entries body "ticket") "}}\n")))

(defn- registry-store!
  "A signed store holding `n` task tickets of four events each, one
  identity-registry ticket minted by tik, and one whose create event is
  written unusually (`unusual-create-text`). On the unusual one alice
  binds two passkeys and revokes the first. Returns {:root :key :tasks
  :registry :unusual :kept :revoked}."
  [n]
  (let [root (h/temp-dir! "tik-registry-scan")
        key (:file (h/composite-key! "alice"))
        st {:root root :key key}]
    (.mkdirs (io/file root "tickets"))
    (io/make-parents (io/file root "processes" "x"))
    (io/copy (io/file (System/getProperty "user.dir") "processes" "identity-registry.edn")
             (io/file root "processes" "identity-registry.edn"))
    (spit (io/file root "processes" "task.edn") (pr-str task-process))
    (h/grant-composite! root "alice" "alice")
    (h/signs-no-definitions! root)
    (let [tasks (vec (for [i (range n)]
                       (let [id (first-line (tik! st "new" "task" "--title" (str "task " i)))]
                         (tik! st "set" id "note=first")
                         (tik! st "set" id "note=second")
                         (tik! st "set" id (str "result=r" i))
                         id)))
          registry (first-line (tik! st "new" "identity-registry" "--title" "registry"))
          s (fstore/file-store (str root))
          create (some #(when (= :ticket/create (:event/type %)) %) (store/events s registry))
          unusual (str (random-uuid))
          text (unusual-create-text create unusual "unusual")
          bytes (.getBytes ^String text "UTF-8")
          dir (doto (io/file root "tickets" unusual "events") (.mkdirs))
          _ (io/copy bytes (io/file dir (str (canonical/address-of-bytes bytes) ".edn")))
          ;; signed over its stored bytes, as every write is
          _ (h/sign-event! s {:event/ticket (parse-uuid unusual)
                              :event/id (canonical/address-of-bytes bytes)
                              :event/actor (:event/actor create)})
          kept (a/credential)
          revoked (a/credential)
          bind! (fn [cred]
                  (tik! st "passkey" "bind" unusual
                        (cose/b64url (:id cred)) (cose/b64url (:cose cred))))]
      (bind! revoked)
      (tik! st "passkey" "revoke" unusual (cose/b64url (:id revoked)))
      (bind! kept)
      (assoc st :tasks tasks :registry registry :unusual unusual
             :kept (cose/b64url (:id kept)) :revoked (cose/b64url (:id revoked))))))

(def ^:private store-fixture
  "One store shared by the tests below; minting it signs ~20 events."
  (delay (registry-store! 5)))

(defn- full-scan-registry-tickets
  "The registry tickets of `s` found by parsing every event of every
  ticket: the reference the scoped scan must equal."
  [s]
  (into []
        (keep (fn [id]
                (try (let [evs (store/events s id)]
                       (when (some verify/identity-registry-create? evs) [id evs]))
                     (catch Exception _ nil))))
        (store/ticket-ids s)))

(defn- with-full-scan
  "Run `f` with every candidate read being the whole log, which makes the
  scan parse every event as the reference does."
  [f]
  (with-redefs [fstore/create-candidates (fn [s id] (store/events s id))] (f)))

(defn- parsed-files
  "[result files]: f's result and the :file of every event parse it made."
  [f]
  (let [files (atom [])
        real fstore/parse-event]
    (with-redefs [fstore/parse-event (fn [text id err-data]
                                       (swap! files conj (str (:file err-data)))
                                       (real text id err-data))]
      [(f) @files])))

(defn- outside
  "The parses in `files` of tickets other than `ids`."
  [root files ids]
  (let [dirs (mapv #(str (io/file root "tickets" (str %)) "/") ids)]
    (remove (fn [f] (some #(str/starts-with? f %) dirs)) files)))

(deftest the-scoped-scan-finds-exactly-the-registries-a-full-parse-finds
  (let [{:keys [root registry unusual]} @store-fixture
        s (fstore/file-store (str root))
        scoped (verify/registry-tickets s)]
    (is (= (full-scan-registry-tickets s) scoped))
    (is (= #{registry unusual} (set (map (comp str first) scoped)))
        "the tik-minted registry and the unusually written one are both found")
    (is (= (verify/registry-events s) (into [] (mapcat second) scoped)))
    (binding [core/*root* (str root)]
      (is (= (mapv first scoped) (core/registry-ticket-ids s))))))

(deftest a-revocation-on-an-unusually-written-registry-still-applies
  (let [{:keys [root kept revoked]} @store-fixture
        s (fstore/file-store (str root))
        trusted (passkey/trusted s (str root))]
    (is (contains? trusted kept) "the binding on the unusual registry is found")
    (is (not (contains? trusted revoked)) "and so is the revocation recorded there")
    (is (= trusted (with-full-scan #(passkey/trusted s (str root)))))))

(deftest verify-parses-one-file-per-other-ticket
  (let [{:keys [root tasks registry unusual]} @store-fixture
        own (first tasks)
        [r files] (parsed-files #(run root "verify" own))
        others (outside root files [own registry unusual])]
    (is (zero? (:exit r)) (:err r))
    (is (seq files) "the counter sees the parses")
    (is (= (dec (count tasks)) (count others))
        "each other task ticket costs the parse of its create event only")
    (is (= (count others) (count (distinct others))))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} bundle-scans-the-store-once
  (let [{:keys [root tasks registry unusual]} @store-fixture
        own (first tasks)
        out (io/file (h/temp-dir! "tik-registry-scan-bundle") "b.tgz")
        [r files] (parsed-files #(run root "bundle" own "--out" out))
        others (outside root files [own registry unusual])]
    (is (zero? (:exit r)) (:err r))
    (is (= (dec (count tasks)) (count others))
        "one scan, one create event per other task ticket")
    (is (= (count others) (count (distinct others))))))

(defn- bundle-files
  "path -> content address of every file in the bundle tik writes for `id`."
  [root id]
  (let [dir (h/temp-dir! "tik-registry-scan-bundle")
        out (io/file dir "b.tgz")
        dest (doto (io/file dir "x") (.mkdirs))
        r (run root "bundle" id "--out" out)]
    (assert (zero? (:exit r)) (:err r))
    (assert (zero? (:exit (sh/sh "tar" "xzf" (str out) "-C" (str dest)))))
    (into (sorted-map)
          (for [^java.io.File f (file-seq dest) :when (.isFile f)]
            [(str (.relativize (.toPath dest) (.toPath f)))
             (canonical/address-of-bytes (java.nio.file.Files/readAllBytes (.toPath f)))]))))

(deftest verify-and-bundle-say-what-a-full-parse-says
  (let [{:keys [root tasks unusual]} @store-fixture]
    (doseq [id [(first tasks) unusual]]
      (testing id
        (let [scoped (run root "verify" id)
              full (with-full-scan #(run root "verify" id))]
          (is (= (:exit full) (:exit scoped)))
          (is (= (:out full) (:out scoped))))
        (is (= (with-full-scan #(bundle-files root id)) (bundle-files root id)))))))

(deftest a-directory-named-like-an-event-hides-no-registry
  (let [{:keys [root store]} (h/temp-store!)
        at (java.time.Instant/parse "2026-12-05T00:00:00Z")
        reg (h/seed-ticket! store {:process :identity-registry :title "registry" :at at})
        plain (h/seed-ticket! store {:process :task :title "plain" :at at})]
    (doseq [e [reg plain]]
      (.mkdirs (io/file (h/events-dir root (:event/ticket e)) "not-an-event.edn")))
    (is (= [(:event/ticket reg)] (mapv first (verify/registry-tickets store))))
    (is (= (full-scan-registry-tickets store) (verify/registry-tickets store)))))
