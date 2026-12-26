;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.credit-test
  "Derivation credits only covered events (ADR 0055 point 6): an event
  counts when a composite signature by its own actor or the pinned
  migration anchor covers it, every other event stays in the log and
  contributes nothing, and status, explain, log and verify name it with
  its reason. Positive verdicts are cached, grants are checked on every
  derive, and the row cache sees every input of the verdict."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.credit :as credit]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.event-signature :as es]
            [tik.harness :as h]
            [tik.migration-anchor :as anchor]
            [tik.sign :as sign]
            [tik.store-registry :as store-registry]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.time Instant)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- run
  "tik with `args` in this JVM against the store at `root`, as `actor`
  (seb unless given), signing with the composite key `key-name` (seb's
  unless given)."
  ([root args] (run root args "seb" "seb"))
  ([root args actor key-name]
   (h/with-cli-root root
     #(cli/run-argv (into (mapv str args)
                          ["--actor" actor "--key" (:file (h/composite-key! key-name))])))))

(defn- tik!
  "`run`, throwing unless it exits 0."
  [root & args]
  (let [r (run root args)]
    (when-not (zero? (:exit r))
      (throw (ex-info (str "tik " (first args) " failed: " (:out r) (:err r)) r)))
    r))

(defn- read-edn [s]
  (edn/read-string {:readers {'inst #(Instant/parse %) 'uuid parse-uuid}} s))

(defn- status [root id]
  (let [r (run root ["status" id "--edn"])]
    (if (zero? (:exit r))
      (read-edn (:out r))
      {:error (str (:out r) (:err r))})))

(defn- new-ticket!
  "A new support-request ticket titled `title`; its id."
  [root title]
  (str/trim (first (str/split-lines (:out (tik! root "new" "support-request" "--title" title))))))

(defn- events-of [root id]
  (store/events (fstore/file-store (str root)) (parse-uuid id)))

(defn- create-id [root id]
  (:event/id (first (filter #(= :ticket/create (:event/type %)) (events-of root id)))))

(defn- drop-csig!
  "Remove every composite signature of event `eid` of ticket `id`."
  [root id eid]
  (doseq [^File f (.listFiles (h/events-dir root id))
          :when (str/starts-with? (.getName f) (str eid ".csig."))]
    (io/delete-file f)))

(defn- plant-fact!
  "Append a fact by `actor` to ticket `id` straight into the store, signed
  with the composite key `key-name`, as a replica receives an event that
  a store written before the admission gate holds; returns its id."
  [root id actor key-name path value]
  (let [s (fstore/file-store (str root))
        tid (parse-uuid id)
        e (store/append! s (event/assert-fact
                            {:ticket tid :actor actor :at (Instant/now)
                             :parents (dag/heads (store/events s tid))
                             :path path :value value}))
        {:keys [name signature]} (es/signed (:file (h/composite-key! key-name)) (:event/id e)
                                            (store/event-bytes s tid (:event/id e)))]
    (store/put-sidecar! s tid name signature)
    (:event/id e)))

(defn- store!
  "A store whose `actors` registers seb's composite key and a witness
  key, holding the support-request definition."
  []
  (let [root (h/temp-dir! "tik-credit")]
    (io/copy (io/file repo "processes" "support-request.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "support-request.edn"))
    (h/grant-composite! root "seb" "seb")
    (spit (io/file root "actors")
          (str (h/composite-actors-line "witness" "witness" ["tik-anchor" "tik-witness"]) "\n")
          :append true)
    (h/signs-no-definitions! root)
    root))

(deftest a_composite_signature_by_the_actor_credits_and_anything_else_does_not
  (let [root (store!)
        id (new-ticket! root "credited")]
    (testing "a ticket every event of which seb signed derives as before"
      (is (= [:received] (:current (status root id))))
      (is (= [] (:uncredited (status root id)))))
    (testing "a fact by an actor the key does not belong to is uncredited and named"
      (plant-fact! root id "bob" "seb" [:category] :billing)
      (let [st (status root id)
            [u] (:uncredited st)]
        (is (not (contains? (:facts st) [:category])) "the fact contributes nothing")
        (is (= "bob" (:actor u)))
        (is (= :credit/signature (:reason u)))
        (is (= [:other-actor] (map :verdict (:signatures u)))))
      (let [out (:out (run root ["status" id]))]
        (is (str/includes? out "uncredited: 1 event(s) stay in the log and contribute nothing"))
        (is (str/includes? out "fact/assert by bob carries no composite signature that credits it")))
      (let [blocks (read-edn (:out (run root ["explain" id "--edn"])))]
        (is (= "bob" (:actor (first (:uncredited (last blocks))))))
        (is (every? :stage (butlast blocks)) "the stage blocks come first, unchanged")))
    (testing "a write names every head of the log as its parent, credited or not"
      (let [bob-event (some #(when (= "bob" (:event/actor %)) (:event/id %)) (events-of root id))]
        (tik! root "set" id "customer=acme")
        (is (some #(contains? (set (:event/parents %)) bob-event)
                  (filter #(= "seb" (:event/actor %)) (events-of root id))))))
    (testing "an event without any composite signature is uncredited"
      (let [eid (some #(when (= "bob" (:event/actor %)) (:event/id %)) (events-of root id))]
        (drop-csig! root id eid)
        (is (= :credit/unsigned (:reason (first (:uncredited (status root id))))))))
    (testing "tik verify names the uncredited event and derives over the credited ones"
      (let [out (:out (run root ["verify" id]))]
        (is (str/includes? out "it contributes nothing to the derivation"))
        (is (str/includes? out "2 of 3 event(s) credited"))))))

(deftest a_ticket_whose_create_is_uncredited_derives_nothing
  (let [root (store!)
        id (new-ticket! root "orphan")]
    (drop-csig! root id (create-id root id))
    (let [{:keys [error]} (status root id)]
      (is (str/includes? error "derives nothing: its create event"))
      (is (str/includes? error "carries no composite signature and no migration anchor lists it")))
    (testing "a whole-store lens shows it as a ticket that cannot derive and keeps going"
      (let [other (new-ticket! root "healthy")
            out (:out (run root ["ls" "--all"]))]
        (is (str/includes? out (subs other 0 8)))
        (is (str/includes? out "derives nothing"))))))

(deftest the_pinned_migration_anchor_credits_what_it_lists
  (let [root (store!)
        ids (into {} (for [k [:anchored :stranger]] [k (new-ticket! root (name k))]))
        creates (into {} (for [[k id] ids] [k (create-id root id)]))
        ssh-key (str (io/file (h/temp-dir! "tik-credit-ssh") "seb"))
        seb-pub (h/keygen! ssh-key)]
    ;; the anchored ticket's create keeps only a classical signature that
    ;; the migration verifies; the stranger's keeps none at all
    (spit (io/file root "actors") (str (sign/allowed-signers-line "seb" seb-pub) "\n") :append true)
    (doseq [k [:anchored :stranger]] (drop-csig! root (ids k) (creates k)))
    (let [ev (io/file (h/events-dir root (:anchored ids)) (str (:anchored creates) ".edn"))
          sig (sign/sign-bytes ssh-key (java.nio.file.Files/readAllBytes (.toPath ev)))]
      (io/copy sig (io/file (h/events-dir root (:anchored ids))
                            (str (:anchored creates) ".sig." (sign/signature-fingerprint sig)))))
    (testing "before the anchor neither create is credited"
      (is (:error (status root (:anchored ids)))))
    (let [r (run root ["migrate" "composite" "--edn"] "seb" "witness")
          _ (is (zero? (:exit r)) (str (:out r) (:err r)))
          digest (:digest (read-edn (:out r)))
          cfg (h/temp-dir! "tik-credit-config")
          reg (io/file cfg "stores.edn")
          pin! (fn [d] (spit reg (pr-str {:stores {:s {:root (str root) :org "metio" :actor "seb"
                                                       :anchor d}}})))]
      (testing "an unpinned anchor whose witness signature verifies credits what it lists verified"
        (is (= [:received] (:current (status root (:anchored ids)))))
        (is (str/includes? (:error (status root (:stranger ids)))
                           "is listed unsigned in the migration anchor")))
      (with-redefs [store-registry/path (constantly (str reg))]
        (testing "the anchor the reader pins credits"
          (pin! digest)
          (is (= [:received] (:current (status root (:anchored ids))))))
        (testing "an anchor the reader did not pin credits nothing"
          (pin! (str/join (repeat 64 "c")))
          (is (:error (status root (:anchored ids))))
          (let [v (run root ["verify" (:anchored ids)])]
            (is (str/includes? (str (:out v) (:err v)) "it is not the anchor you pinned")
                (str (:out v) (:err v)))))))))

(defn- unread
  "Drop what this process and the store's cache file know about `root`."
  [root]
  (credit/forget!)
  (io/delete-file (io/file root credit/cache-name) true))

(defn- anchor-reads
  "[result n]: the result of `f`, run without any remembered verdict of
  `root`, and how often it parsed a migration anchor."
  [root f]
  (unread root)
  (let [n (atom 0)
        real anchor/read-anchor]
    (with-redefs [anchor/read-anchor (fn [& args] (swap! n inc) (apply real args))]
      [(f) @n])))

(deftest the_migration_anchor_is_read_only_for_an_event_no_signature_credits
  (let [root (store!)
        signed (new-ticket! root "signed")
        listed (new-ticket! root "listed")
        ssh-key (str (io/file (h/temp-dir! "tik-credit-ssh") "seb"))
        eid (create-id root listed)]
    (spit (io/file root "actors") (str (sign/allowed-signers-line "seb" (h/keygen! ssh-key)) "\n") :append true)
    (drop-csig! root listed eid)
    (let [ev (io/file (h/events-dir root listed) (str eid ".edn"))
          sig (sign/sign-bytes ssh-key (java.nio.file.Files/readAllBytes (.toPath ev)))]
      (io/copy sig (io/file (h/events-dir root listed) (str eid ".sig." (sign/signature-fingerprint sig)))))
    (let [r (run root ["migrate" "composite" "--edn"] "seb" "witness")]
      (is (zero? (:exit r)) (str (:out r) (:err r))))
    (testing "a ticket whose events all carry a crediting signature is derived and written without it"
      (is (= [[:received] 0] (anchor-reads root #(:current (status root signed)))))
      (is (= [0 0] (anchor-reads root #(:exit (run root ["set" signed "customer=acme"]))))))
    (testing "an event only the anchor lists is credited, and the anchor is read once"
      (is (= [[:received] 1] (anchor-reads root #(:current (status root listed))))))
    (testing "a reading that throws is not kept"
      (unread root)
      (let [s (fstore/file-store (str root))
            ctx (credit/context s root {:registry-events (constantly [])})]
        (with-redefs [anchor/read-anchor (fn [& _] (throw (ex-info "interrupted" {})))]
          (is (thrown-with-msg? clojure.lang.ExceptionInfo #"interrupted" (credit/anchors ctx))))
        (is (= 1 (count (credit/anchors ctx))))
        (is (= [] (credit/anchor-problems ctx)))))
    (testing "tik verify names an anchor that credits nothing, though no event needs it"
      (doseq [^File f (.listFiles (io/file root anchor/directory))
              :when (str/includes? (.getName f) ".csig.")]
        (io/delete-file f))
      (let [v (run root ["verify" signed])]
        (is (str/includes? (:out v) "it carries no witness signature") (:out v))))))

(deftest positive_verdicts_are_cached_and_grants_are_checked_on_every_derive
  (let [root (store!)
        id (new-ticket! root "cached")
        create (create-id root id)
        cache (io/file root credit/cache-name)]
    (status root id)
    (credit/flush!)
    (testing "the verdict cache lists the sidecar whose signature verified"
      (is (.isFile cache))
      (is (str/includes? (slurp cache) (str "s " create ".csig."))))
    (testing "a cached verdict does not outlive the grant"
      (let [actors (slurp (io/file root "actors"))]
        (spit (io/file root "actors")
              (str/join "\n" (remove #(str/starts-with? % "seb ") (str/split-lines actors))))
        (is (str/includes? (:error (status root id)) "names a key actors does not register"))
        (spit (io/file root "actors") actors)
        (is (= [:received] (:current (status root id))))))
    (testing "an audit reads no cache: verify fails a signature the cache vouches for"
      (let [^File sc (first (filter #(str/starts-with? (.getName ^File %) (str create ".csig."))
                                    (.listFiles (h/events-dir root id))))
            ^bytes bytes (java.nio.file.Files/readAllBytes (.toPath sc))]
        (aset-byte bytes 100 (unchecked-byte (bit-xor (aget bytes 100) 1)))
        (io/copy bytes sc)
        (is (= [:received] (:current (status root id))) "derivation trusts its cache (ADR 0013)")
        (is (not (zero? (:exit (run root ["verify" id])))))
        (credit/forget!)
        (io/delete-file cache)
        (is (:error (status root id)) "without the cache the signature is judged afresh")))))

(deftest the_row_cache_sees_a_new_grant
  (let [root (store!)
        _ (new-ticket! root "seb's")
        r (run root ["new" "support-request" "--title" "bob's"] "bob" "bob")
        bob-id (re-find #"[0-9a-f]{8}-[0-9a-f-]{27}" (str (:out r) (:err r)))]
    (is bob-id (str (:out r) (:err r)))
    (testing "a ticket by an unregistered actor cannot derive, and the listing says so"
      (is (str/includes? (:out (run root ["ls" "--all"])) "derives nothing")))
    (testing "registering the actor's key changes the cached row"
      (h/grant-composite! root "bob" "bob")
      (let [out (:out (run root ["ls" "--all"]))]
        (is (not (str/includes? out "derives nothing")))
        (is (str/includes? out "bob's"))))))

(deftest an_event_whose_bytes_do_not_hash_to_its_id_is_uncredited
  (let [root (store!)
        id (new-ticket! root "tampered")
        s (fstore/file-store (str root))
        evs (events-of root id)
        eid (create-id root id)
        f (io/file (h/events-dir root id) (str eid ".edn"))
        ctx (credit/context s root {:registry-events (constantly []) :cache? false})]
    (testing "the stored bytes hash to the id, and the create is credited"
      (is (= eid (canonical/address-of-bytes (java.nio.file.Files/readAllBytes (.toPath f)))))
      (is (seq (:credited (credit/judge ctx s (parse-uuid id) evs)))))
    (testing "other bytes under the event's name credit nothing"
      (spit f (str/replace (slurp f) "tampered" "forged"))
      (let [{:keys [credited uncredited]} (credit/judge ctx s (parse-uuid id) evs)]
        (is (empty? credited))
        (is (= :credit/unaddressed (:reason (first uncredited))))))))
