;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.registry-admission-test
  "What a write through the server reads of the identity registry, and
  that each change of the registry counts for the next write. Every change
  is made straight in the store by another store instance, as another
  process makes it, while the server keeps running."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.admit :as admit]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.dag :as dag]
            [tik.harness :as h]
            [tik.mcp-auth :as auth]
            [tik.registry-fixture :as f]
            [tik.registry-memory :as registry-memory]
            [tik.serve :as serve]
            [tik.store.protocol :as store]
            [tik.sync-wire :as wire]
            [tik.verify :as verify]
            [tik.witness-mark :as witness-mark])
  (:import (java.io ByteArrayInputStream InputStream)
           (java.time Duration Instant)))

(def ^:private url "http://127.0.0.1:7777/s/t")

(def ^:private gated-process
  "A result is admitted by the frontier only once a plan is credited."
  {:process/id :gated
   :process/version 1
   :process/guard-vocab 1
   :process/facts {[:plan] [:string {:min 1}]
                   [:note] [:string {:min 1}]
                   [:result] [:string {:min 1}]}
   :process/stages [{:stage/id :open :guards []}
                    {:stage/id :planned :after [:open] :guards [[:fact [:plan]]]}
                    {:stage/id :done :after [:planned] :guards [[:fact [:result]]]}]})

(defn- server
  "Store t behind a router, with a registry ticket and a ticket of
  `gated-process`. `actors` registers seb, worker and ci, each with the
  key ra-<actor>, and the witness w. The write policy leaves seb open and
  gates the others, unless `policy` says otherwise."
  [& {:keys [policy] :or {policy {:default :gated :actors {"seb" :open}}}}]
  (let [{:keys [root store]} (h/temp-store!)
        at (.minusSeconds (f/now) 100)
        processes (doto (io/file root "processes") (.mkdirs))]
    (spit (io/file root "actors")
          (str/join (for [[a namespaces] {"seb" ["tik-event"] "worker" ["tik-event"] "ci" ["tik-event"]
                                          "w" ["tik-witness"]}]
                      (str (h/composite-actors-line a (str "ra-" a) namespaces) "\n"))))
    (spit (io/file root "write-policy.edn") (pr-str policy))
    (spit (io/file processes "gated.edn") (pr-str gated-process))
    (h/signs-no-definitions! root)
    (io/copy (io/file "processes/identity-registry.edn") (io/file processes "identity-registry.edn"))
    (f/pin-idp! root)
    {:root (str root)
     :s store
     :registry (:event/ticket (h/seed-ticket! store {:at at :process :identity-registry}))
     :ticket (:event/ticket (h/seed-ticket! store {:at at :process :gated}))
     :router (serve/store-router {:host "127.0.0.1" :port 7777
                                  :stores {"t" {:ctx {:name "t" :root (str root) :actor "seb"}
                                                :origin url :board? false}}})}))

(defn- open-server
  "`server` with every actor open, for a test about signatures alone."
  []
  (server :policy {:default :open}))

(defn- call
  "`method` `path` below the store's v1/ as `actor` with the message `msg`."
  [{:keys [router]} actor method path msg]
  (let [r (router {:request-method method :uri (str "/s/t/v1/" path)
                   :headers {"host" "127.0.0.1:7777" "content-type" wire/content-type
                             "authorization" (auth/mint {:key (str (:file (h/composite-key! (str "ra-" actor))))
                                                         :actor actor :origin url :now (Instant/now)
                                                         :ttl (Duration/ofMinutes 5)})}
                   :body (ByteArrayInputStream. (wire/encode (or msg {})))})
        b (:body r)]
    {:status (:status r)
     :body (when (instance? InputStream b) (wire/decode (.readAllBytes ^InputStream b)))}))

(defn- batch
  "The submit message of `pairs` [event key], each event signed with the
  harness key named `key`, or carrying no signature when it is nil."
  [pairs]
  {"events" (mapv (fn [[e _]] {"ticket" (str (:event/ticket e)) "id" (:event/id e) "bytes" (f/bytes-of e)}) pairs)
   "sidecars" (vec (for [[e key] pairs
                         :when key
                         :let [{:keys [name signature]} (f/csig e key)]]
                     {"ticket" (str (:event/ticket e)) "name" name "bytes" signature}))})

(defn- short-verdict [{:strs [verdict step reason]}]
  (if (= "refused" verdict) [verdict step reason] verdict))

(defn- submit!
  "The verdict on each event of a submit of `pairs` by the actor of the
  first."
  [srv & pairs]
  (let [{:keys [status body]} (call srv (:event/actor (ffirst pairs)) :post "submit" (batch pairs))]
    (is (= 200 status) (pr-str body))
    (mapv short-verdict (get body "events"))))

(def ^:private unsigned ["refused" "3" ":signature/missing"])
(def ^:private not-admitted ["refused" "5" ":policy/not-admitted"])

(defn- fact!
  "The verdict on `actor`'s submit of `path`, signed with `key`."
  ([srv actor key path] (fact! srv actor key path (str (random-uuid))))
  ([{:keys [s ticket] :as srv} actor key path value]
   (first (submit! srv [(f/fact s ticket actor path value) key]))))

(defn- delegate!
  "Store worker's delegation to the key ra-throwaway for `path`."
  [{:keys [s registry ticket]} path & {:keys [key on] :or {key "ra-worker"}}]
  (f/put! s (f/delegation s (or on registry) "worker" "ra-throwaway" ticket path) key))

(defn- scans
  "[result n]: f's result and how often it asked for the registry tickets,
  through the server's memory or the full scan."
  [f]
  (let [n (atom 0)
        counted (fn [real] (fn [& args] (swap! n inc) (apply real args)))]
    (with-redefs [registry-memory/registry-tickets (counted registry-memory/registry-tickets)
                  verify/registry-tickets (counted verify/registry-tickets)]
      (let [r (f)] [r @n]))))

;; ------------------------------------------------------------ what is read

(deftest a-write-by-a-key-of-actors-reads-no-registry
  (testing "an open actor's"
    (is (= ["stored" 0] (let [srv (server)] (scans #(fact! srv "seb" "ra-seb" [:plan]))))))
  (testing "an open actor's on a ticket that holds an event nothing credits"
    (let [{:keys [s ticket] :as srv} (server)]
      (f/put! s (f/fact s ticket "worker" [:note] "unsigned") nil)
      (is (= ["stored" 0] (scans #(fact! srv "seb" "ra-seb" [:plan]))))))
  (testing "a gated actor's on a ticket whose events actors credits"
    (let [srv (server)]
      (is (= [not-admitted 0] (scans #(fact! srv "worker" "ra-worker" [:result]))))
      (is (= ["stored" 0] (scans #(fact! srv "worker" "ra-worker" [:plan]))))
      (is (= ["stored" 0] (scans #(fact! srv "worker" "ra-worker" [:result]))))))
  (testing "an event of the registry itself"
    (let [{:keys [s registry ticket] :as srv} (server)
          d (f/delegation s registry "seb" "ra-throwaway" ticket [:plan])]
      (is (= [["stored"] 0] (scans #(submit! srv [d "ra-seb"]))))))
  (testing "a write of this process"
    (let [{:keys [root s ticket]} (server)
          e (f/fact s ticket "seb" [:plan] "local")]
      (is (= 0 (second (scans (fn [] (h/with-cli-root root
                                       #(core/append!* s e {:key (str (:file (h/composite-key! "ra-seb")))})))))))
      (is (store/has-event? s ticket (:event/id e))))))

(deftest a-witness-mark-reads-no-registry
  (let [{:keys [s ticket] :as srv} (server)
        head (first (dag/heads (store/events s ticket)))
        {:keys [name bytes]} (witness-mark/sign (:file (h/composite-key! "ra-w")) head
                                                (witness-mark/head-body ticket head (f/now)))
        [r n] (scans #(call srv "seb" :post "submit"
                            {"events" [] "sidecars" [{"ticket" (str ticket) "name" name "bytes" bytes}]}))]
    (is (= ["stored"] (mapv short-verdict (get-in r [:body "sidecars"]))))
    (is (zero? n))))

(deftest a-write-that-needs-the-registry-reads-it-once
  (let [{:keys [s ticket] :as srv} (server)]
    (f/put! s (f/fact s ticket "worker" [:plan] "delegated") "ra-throwaway")
    (delegate! srv [:plan])
    (delegate! srv [:result])
    (is (= not-admitted (fact! srv "worker" "ra-worker" [:result]))
        "the plan was written before its delegation, so nothing covers it")
    (is (= "stored" (fact! srv "worker" "ra-throwaway" [:plan])))
    (delegate! srv [:result])
    (is (= ["stored" 1] (scans #(fact! srv "worker" "ra-throwaway" [:result])))
        "for the signature and for the credit of the stored plan")))

;; ------------------------------------------------------------ what the next write sees

(deftest a-gated-write-credits-stored-events-by-the-registry-as-it-is
  (let [{:keys [s registry ticket] :as srv} (server)
        prepare (fn [] (:status (call srv "worker" :post "prepare"
                                      {"intent" (canonical/emit {:verb :set :ticket ticket :path [:result]
                                                                 :raw "r" :gated true})})))
        d (f/delegation s registry "worker" "ra-throwaway" ticket [:plan])]
    (f/put! s (f/fact s ticket "worker" [:plan] "delegated") "ra-throwaway")
    (is (= 200 (:status (call srv "seb" :get "tickets" nil))) "a listing reads the delegations")
    (is (= 403 (prepare)))
    (is (= not-admitted (fact! srv "worker" "ra-worker" [:result])))
    (f/put! s d "ra-worker")
    (testing "submit counts the delegation without a listing in between"
      (is (= "stored" (fact! srv "worker" "ra-worker" [:result]))))
    (store/quarantine! s registry [(:event/id d)])
    (testing "and stops counting it"
      (is (= not-admitted (fact! srv "worker" "ra-worker" [:result])))
      (is (= 403 (prepare))))))

(deftest prepare-reads-the-delegations-afresh
  (let [{:keys [s registry ticket] :as srv} (server)
        prepare (fn [] (:status (call srv "worker" :post "prepare"
                                      {"intent" (canonical/emit {:verb :set :ticket ticket :path [:result]
                                                                 :raw "r" :gated true})})))
        d (f/delegation s registry "worker" "ra-throwaway" ticket [:plan])]
    (f/put! s (f/fact s ticket "worker" [:plan] "delegated") "ra-throwaway")
    (is (= 403 (prepare)))
    (f/put! s d "ra-worker")
    (is (= 200 (prepare)))
    (store/quarantine! s registry [(:event/id d)])
    (is (= 403 (prepare)))))

(deftest a-delegation-counts-from-the-next-write-to-its-quarantine
  (let [{:keys [s registry] :as srv} (open-server)
        write #(fact! srv "worker" "ra-throwaway" [:plan])]
    (is (= unsigned (write)))
    (f/age! (:root srv))
    (let [d (delegate! srv [:plan])]
      (is (= "stored" (write)))
      (f/age! (:root srv))
      (delegate! srv [:plan])
      (is (= "stored" (write)) "after another event of the registry")
      (store/quarantine! s registry (map :event/id (filter #(= :attestation/add (:event/type %))
                                                           (store/events s registry))))
      (is (not (store/has-event? s registry (:event/id d))))
      (is (= unsigned (write))))))

(deftest a-delegation-counts-once-its-signature-is-stored
  (let [{:keys [s registry] :as srv} (open-server)
        write #(fact! srv "worker" "ra-throwaway" [:plan])
        d (delegate! srv [:plan] :key nil)
        {:keys [name signature]} (f/csig d "ra-worker")]
    (is (= unsigned (write)))
    (f/age! (:root srv))
    (store/put-sidecar! s registry name signature)
    (is (= "stored" (write)))))

(deftest a-binding-counts-from-the-next-write-to-its-quarantine
  (let [{:keys [root s registry] :as srv} (open-server)
        write #(fact! srv "ci" "ra-bound" [:plan])
        b (f/binding-event s registry "ci" "ra-bound")]
    (is (= unsigned (write)))
    (f/age! root)
    (f/put! s b "ra-bound")
    (is (= "stored" (write)))
    (testing "the provider's pinned keys are read at each write"
      (f/pin-idp! root (f/idp-key))
      (is (= unsigned (write)))
      (f/pin-idp! root)
      (is (= "stored" (write))))
    (store/quarantine! s registry [(:event/id b)])
    (is (= unsigned (write)))))

(deftest a-key-that-left-actors-is-refused-at-the-next-write
  (let [{:keys [root] :as srv} (open-server)
        write #(fact! srv "worker" "ra-second" [:plan])
        before (slurp (io/file root "actors"))]
    (spit (io/file root "actors") (str (h/composite-actors-line "worker" "ra-second") "\n") :append true)
    (is (= "stored" (write)))
    (spit (io/file root "actors") before)
    (is (= unsigned (write)))))

(deftest a-new-registry-ticket-counts-and-an-unreadable-one-grants-nothing
  (let [{:keys [root s] :as srv} (open-server)
        write #(fact! srv "worker" "ra-throwaway" [:plan])
        _ (is (= unsigned (write)))
        _ (f/age! root)
        second-registry (:event/ticket (h/seed-ticket! s {:at (.minusSeconds (f/now) 50) :process :identity-registry}))]
    (delegate! srv [:plan] :on second-registry)
    (is (= "stored" (write)))
    (spit (io/file (h/events-dir root second-registry) (str "sha256-" (str/join (repeat 64 "0")) ".edn")) "{:event/type")
    (is (= unsigned (write)))
    (is (= "stored" (fact! srv "worker" "ra-worker" [:plan])) "other writes go on")
    (delegate! srv [:plan])
    (is (= "stored" (write)) "and so does the other registry")))

;; ------------------------------------------------------------ verdicts

(deftest a-refusal-reads-the-same-whenever-the-registry-is-read
  (let [{:keys [root s ticket]} (server)
        held (f/put! s (f/fact s ticket "seb" [:plan] "held") nil)
        other (f/fact s ticket "seb" [:plan] "other")
        sidecar (fn [e {:keys [name signature]}]
                  {:ticket ticket :name (str (:event/id e) (subs name (count (:event/id e)))) :bytes signature})
        judge (fn [forced? b]
                (h/with-cli-root root
                  (fn []
                    (let [ctx (assoc (core/admission-ctx {}) :write? true)]
                      (when forced? (verify/registry-view @(:trust ctx)))
                      (admit/admit ctx b)))))]
    (doseq [[why text signed]
            [["an unknown key" "names a key actors does not register" #(f/csig % "ra-stranger")]
             ["another actor's key" "names a key actors registers for another actor" #(f/csig % "ra-worker")]
             ["a bad signature" "does not verify under the key it names"
              #(assoc (f/csig % "ra-seb") :signature
                      (:signature (f/csig (f/fact s ticket "seb" [:note] "not this") "ra-seb")))]]]
      (testing why
        (testing "beside a stored event"
          (let [b {:events [] :sidecars [(sidecar held (signed held))]}
                r (judge false b)]
            (is (= r (judge true b)))
            (is (= [:refused 3 :sidecar/unverified
                    (str "does not verify as seb: the composite signature " text)]
                   ((juxt :verdict :step :reason :detail) (first (:sidecars r)))))))
        (testing "with its event"
          (let [b {:events [{:ticket ticket :id (:event/id other) :bytes (f/bytes-of other)}]
                   :sidecars [(sidecar other (signed other))]}
                r (judge false b)]
            (is (= r (judge true b)))
            (is (= [:refused 3 :signature/missing]
                   ((juxt :verdict :step :reason) (first (:events r)))))))))))

(deftest a-delegation-covers-a-key-actors-names-for-another-actor
  (let [{:keys [s registry ticket] :as srv} (open-server)
        write #(fact! srv "worker" "ra-seb" [:plan])]
    (is (= unsigned (write)))
    (f/put! s (f/delegation s registry "worker" "ra-seb" ticket [:plan]) "ra-worker")
    (is (= "stored" (write)))))

(deftest a-key-bound-to-two-actors-in-two-registries-speaks-for-neither
  (let [{:keys [root s registry] :as srv} (open-server)
        write #(fact! srv "ci" "ra-bound" [:plan])]
    (f/put! s (f/binding-event s registry "ci" "ra-bound") "ra-bound")
    (is (= "stored" (write)))
    (f/age! root)
    (let [later (:event/ticket (h/seed-ticket! s {:at (.minusSeconds (f/now) 50) :process :identity-registry}))]
      (f/put! s (f/binding-event s later "worker" "ra-bound") "ra-bound")
      (is (= unsigned (write))))))

(deftest a-refused-registry-event-credits-nothing-in-its-batch
  (doseq [[why actor key claim] [["a delegation" "worker" "ra-throwaway" f/delegation]
                                 ["a binding" "ci" "ra-bound" (fn [s registry actor key _ _]
                                                                (f/binding-event s registry actor key))]]]
    (testing why
      (let [{:keys [s registry ticket] :as srv} (server)
            c (claim s registry actor key ticket [:plan])
            _ (f/put! s (f/fact s ticket actor [:plan] "stored") key)
            result (f/fact s ticket actor [:result] "r")]
        (is (= [unsigned not-admitted]
               (submit! srv [c nil] [result (str "ra-" actor)])))
        (testing "and the same event counts once it is stored"
          (f/put! s c (if (= actor "ci") key "ra-worker"))
          (is (= ["stored"] (submit! srv [result (str "ra-" actor)]))))))))
