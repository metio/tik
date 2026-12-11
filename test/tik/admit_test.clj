;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.admit-test
  "The admission gate of ADR 0050 part 3. Every refusal it can give has a
  test here that provokes exactly that refusal, because a gate is judged
  by what it keeps out: a check that never refuses passes every positive
  test there is."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.admit :as admit]
            [tik.canonical :as canonical]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.sign :as sign]
            [tik.store.protocol :as store]
            [tik.verify :as verify])
  (:import (java.time Instant)))

(def ^:private repo (System/getProperty "user.dir"))

(def ^:private track
  (canonical/parse (slurp (io/file repo "processes" "track.edn"))))

(def ^:private tid #uuid "0b0a6e2c-50ad-4c3e-9d6a-000000000001")

(defn- at [s] (Instant/parse s))

(defn- fixture
  "A file store whose `actors` registers seb and claude, each with a key."
  []
  (let [{:keys [root store]} (h/temp-store!)
        keys (into {} (for [a ["seb" "claude"]
                            :let [k (io/file root (str a "-key"))
                                  pub (h/keygen! k)]]
                        [a {:key k :pub pub}]))]
    (spit (io/file root "actors")
          (str/join (for [[a {:keys [pub]}] keys]
                      (str (sign/allowed-signers-line a pub) "\n"))))
    {:root root :store store :keys keys}))

(defn- ctx
  "The admission context over fixture `fx`, with `more` merged in."
  [{:keys [root store]} & {:as more}]
  (merge {:root (str root) :store store
          :trust (verify/trust (str root) store [])
          :actor nil
          :load-process (constantly track)
          :role-register (constantly nil)
          :now (constantly (at "2026-12-02T00:00:00Z"))}
         more))

(defn- bytes-of ^bytes [e]
  (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8"))

(defn- entry
  "A batch entry submitting `e` under its own ticket."
  [e]
  {:ticket (:event/ticket e) :id (:event/id e) :bytes (bytes-of e)})

(defn- sig
  "A batch sidecar: `actor`'s signature over `e`, named for `named-as`'s
  key (the actor's own unless given)."
  ([fx actor e] (sig fx actor e actor))
  ([{:keys [keys]} actor e named-as]
   {:ticket (:event/ticket e)
    :name (str (:event/id e) ".sig." (sign/fingerprint (get-in keys [named-as :pub])))
    :bytes (sign/sign-bytes (get-in keys [actor :key]) (bytes-of e))}))

(defn- create [actor]
  (event/create-ticket {:ticket tid :actor actor :at (at "2026-12-01T00:00:00Z")
                        :title "admitted" :process :track}))

(defn- assert* [actor parent path value & [t]]
  (event/assert-fact {:ticket tid :actor actor :at (at (or t "2026-12-01T01:00:00Z"))
                      :parents #{(:event/id parent)} :path path :value value}))

(defn- remint
  "`e` with `k` set to `v` and a fresh id, bypassing mint's checks, so a
  test can submit an event no constructor would make."
  [e k v]
  (let [e (assoc (dissoc e :event/id) k v)]
    (assoc e :event/id (event/event-id e))))

(defn- verdicts [result] (mapv (juxt :verdict :reason) (:events result)))

(defn- sidecar-verdicts [result] (mapv (juxt :verdict :reason) (:sidecars result)))

;; ------------------------------------------------------------ admitted

(deftest a-signed-history-is-admitted-and-its-sidecars-with-it
  (let [fx (fixture)
        c (create "seb")
        a (assert* "seb" c [:outcome] "shipped")
        r (admit/admit (ctx fx) {:events [(entry c) (entry a)]
                                 :sidecars [(sig fx "seb" c) (sig fx "seb" a)]})]
    (is (= [[:admitted nil] [:admitted nil]] (verdicts r)))
    (is (= [[:admitted nil] [:admitted nil]] (sidecar-verdicts r)))
    (is (empty? (admit/refused r)))
    (testing "what was admitted is what the store appends"
      (is (= [c a] (admit/admitted-events {:events [(entry c) (entry a)]} r))))))

(deftest the-batch-order-does-not-change-a-verdict
  (let [fx (fixture)
        c (create "seb")
        a (assert* "seb" c [:outcome] "shipped")
        b (assert* "seb" a [:outcome] "shipped again" "2026-12-01T02:00:00Z")
        forward (admit/admit (ctx fx) {:events (mapv entry [c a b])})
        backward (admit/admit (ctx fx) {:events (mapv entry [b a c])})]
    (is (= (verdicts forward) (reverse (verdicts backward))))
    (is (every? #(= :admitted (:verdict %)) (:events backward)))))

(deftest an-event-the-store-holds-is-present
  (let [fx (fixture)
        c (create "seb")
        s (sig fx "seb" c)]
    (store/append! (:store fx) c)
    (store/put-sidecar! (:store fx) tid (:name s) (:bytes s))
    (let [r (admit/admit (ctx fx) {:events [(entry c)] :sidecars [s]})]
      (is (= [[:present nil]] (verdicts r)))
      (is (= [[:present nil]] (sidecar-verdicts r))))))

(deftest a-witness-countersignature-is-admitted
  (let [fx (fixture)
        c (create "seb")
        w {:ticket tid
           :name (str (:event/id c) ".witness." (sign/fingerprint (get-in fx [:keys "claude" :pub])))
           :bytes (sign/sign-bytes (get-in fx [:keys "claude" :key]) (bytes-of c)
                                   sign/namespace-witness)}
        r (admit/admit (ctx fx) {:events [(entry c)] :sidecars [w]})]
    (is (= [[:admitted nil]] (sidecar-verdicts r)))))

;; ------------------------------------------------------------ step 1: bytes

(deftest step-1-refuses-bytes-that-do-not-read
  (let [r (admit/admit (ctx (fixture))
                       {:events [{:ticket tid :id "sha256-00" :bytes (.getBytes "{:event/id" "UTF-8")}]})]
    (is (= [[:refused :bytes/unreadable]] (verdicts r)))
    (is (= 1 (:step (first (:events r)))))))

(deftest step-1-refuses-bytes-that-are-not-canonical
  (let [c (create "seb")
        b (.getBytes (str (canonical/emit (dissoc c :event/id)) " ") "UTF-8")
        r (admit/admit (ctx (fixture))
                       {:events [{:ticket tid :id (canonical/address-of-bytes b) :bytes b}]})]
    (is (= [[:refused :bytes/not-canonical]] (verdicts r)))))

(deftest step-1-refuses-bytes-that-hash-to-another-id
  (let [c (create "seb")
        other (assert* "seb" c [:outcome] "shipped")
        r (admit/admit (ctx (fixture)) {:events [(assoc (entry c) :id (:event/id other))]})]
    (is (= [[:refused :bytes/id-mismatch]] (verdicts r)))))

(deftest step-1-refuses-a-map-that-is-not-an-event
  (let [b (.getBytes (canonical/emit {:not "an event"}) "UTF-8")
        r (admit/admit (ctx (fixture))
                       {:events [{:ticket tid :id (canonical/address-of-bytes b) :bytes b}]})]
    (is (= [[:refused :bytes/schema]] (verdicts r)))))

(deftest step-1-refuses-an-event-submitted-for-another-ticket
  (let [c (create "seb")
        r (admit/admit (ctx (fixture))
                       {:events [(assoc (entry c) :ticket (random-uuid))]})]
    (is (= [[:refused :bytes/wrong-ticket]] (verdicts r)))))

;; ------------------------------------------------------------ step 2: parents

(deftest step-2-refuses-a-root-with-parents
  (let [c (create "seb")
        rooted (remint c :event/parents #{(:event/id c)})
        r (admit/admit (ctx (fixture)) {:events [(entry rooted)]})]
    (is (= [[:refused :parents/on-root]] (verdicts r)))
    (is (= 2 (:step (first (:events r)))))))

(deftest step-2-refuses-a-non-root-without-parents
  (let [c (create "seb")
        orphan (remint (assert* "seb" c [:outcome] "shipped") :event/parents #{})
        r (admit/admit (ctx (fixture)) {:events [(entry c) (entry orphan)]})]
    (is (= [[:admitted nil] [:refused :parents/none]] (verdicts r)))))

(deftest step-2-refuses-a-second-root
  (let [fx (fixture)
        c (create "seb")
        again (remint c :event/body {:ticket/title "twice" :ticket/process :track})]
    (store/append! (:store fx) c)
    (is (= [[:refused :parents/second-root]]
           (verdicts (admit/admit (ctx fx) {:events [(entry again)]}))))
    (testing "within one batch as well"
      (let [fx (fixture)]
        (is (= #{[:admitted nil] [:refused :parents/second-root]}
               (set (verdicts (admit/admit (ctx fx) {:events [(entry c) (entry again)]})))))))))

(deftest step-2-refuses-a-parent-nobody-supplies
  (let [c (create "seb")
        a (assert* "seb" c [:outcome] "shipped")
        r (admit/admit (ctx (fixture)) {:events [(entry a)]})]
    (is (= [[:refused :parents/missing]] (verdicts r)))))

(deftest step-2-refuses-the-descendants-of-a-refused-event
  (let [c (create "seb")
        a (assert* "claude" c [:outcome] "shipped")
        b (assert* "seb" a [:outcome] "shipped again" "2026-12-01T02:00:00Z")
        r (admit/admit (ctx (fixture) :actor "seb") {:events (mapv entry [c a b])})]
    (is (= [[:admitted nil] [:refused :actor/not-authenticated] [:refused :parents/refused]]
           (verdicts r)))))

;; ------------------------------------------------------------ step 3: signatures

(def ^:private requires-signatures
  "{:require #{:ssh-ed25519} :from #inst \"2020-01-01T00:00:00Z\"}")

(deftest step-3-refuses-an-event-without-the-signature-the-policy-requires
  (let [fx (fixture)
        _ (spit (io/file (:root fx) "signatures.edn") requires-signatures)
        c (create "seb")
        a (assert* "seb" c [:outcome] "shipped")
        r (admit/admit (ctx fx) {:events [(entry c) (entry a)]
                                 :sidecars [(sig fx "seb" c)]})]
    (is (= [[:admitted nil] [:refused :signature/missing]] (verdicts r)))
    (is (= 3 (:step (second (:events r)))))
    (testing "a signature by another actor is no signature by this one"
      (let [r (admit/admit (ctx fx) {:events [(entry c)] :sidecars [(sig fx "claude" c)]})]
        (is (= [[:refused :signature/missing]] (verdicts r)))
        (is (= [[:refused :sidecar/no-event]] (sidecar-verdicts r)))))))

(deftest step-3-without-a-policy-requires-no-signature
  (let [r (admit/admit (ctx (fixture)) {:events [(entry (create "seb"))]})]
    (is (= [[:admitted nil]] (verdicts r)))))

(deftest step-3-refuses-every-event-under-a-malformed-policy
  (let [fx (fixture)
        _ (spit (io/file (:root fx) "signatures.edn") "{:require #{:md5}}")
        c (create "seb")
        r (admit/admit (ctx fx) {:events [(entry c)] :sidecars [(sig fx "seb" c)]})]
    (is (= [[:refused :signature/policy-malformed]] (verdicts r)))))

(deftest step-3-refuses-a-sidecar-that-does-not-verify-as-the-events-actor
  (let [fx (fixture)
        c (create "seb")
        r (admit/admit (ctx fx) {:events [(entry c)] :sidecars [(sig fx "claude" c)]})]
    (is (= [[:admitted nil]] (verdicts r)))
    (is (= [[:refused :sidecar/unverified]] (sidecar-verdicts r)))))

(deftest step-3-refuses-a-sidecar-named-for-another-key
  (let [fx (fixture)
        c (create "seb")
        r (admit/admit (ctx fx) {:events [(entry c)] :sidecars [(sig fx "seb" c "claude")]})]
    (is (= [[:refused :sidecar/unverified]] (sidecar-verdicts r)))
    (is (str/includes? (:detail (first (:sidecars r))) "fingerprint"))))

(deftest step-3-refuses-a-sidecar-with-a-malformed-name
  (let [r (admit/admit (ctx (fixture)) {:events [(entry (create "seb"))]
                                        :sidecars [{:ticket tid :name "notes.txt"
                                                    :bytes (.getBytes "x" "UTF-8")}]})]
    (is (= [[:refused :sidecar/malformed-name]] (sidecar-verdicts r)))))

(deftest step-3-refuses-a-sidecar-without-bytes
  (let [fx (fixture)
        c (create "seb")
        r (admit/admit (ctx fx) {:events [(entry c)]
                                 :sidecars [(assoc (sig fx "seb" c) :bytes nil)]})]
    (is (= [[:refused :sidecar/unreadable]] (sidecar-verdicts r)))))

(deftest step-3-refuses-a-sidecar-whose-event-is-not-admitted
  (let [fx (fixture)
        c (create "seb")
        a (assert* "seb" c [:outcome] "shipped")
        r (admit/admit (ctx fx) {:events [(entry c)] :sidecars [(sig fx "seb" a)]})]
    (is (= [[:refused :sidecar/no-event]] (sidecar-verdicts r)))))

(deftest step-3-never-replaces-a-stored-sidecar
  (let [fx (fixture)
        c (create "seb")
        s (sig fx "seb" c)]
    (store/append! (:store fx) c)
    (store/put-sidecar! (:store fx) tid (:name s) (:bytes s))
    (let [r (admit/admit (ctx fx) {:events [(entry c)]
                                   :sidecars [(assoc s :bytes (.getBytes "other" "UTF-8"))]})]
      (is (= [[:refused :sidecar/exists]] (sidecar-verdicts r))))))

(deftest step-3-refuses-a-sidecar-the-batch-carries-twice
  (let [fx (fixture)
        c (create "seb")
        s (sig fx "seb" c)
        r (admit/admit (ctx fx) {:events [(entry c)] :sidecars [s s]})]
    (is (= [[:admitted nil] [:refused :sidecar/duplicate]] (sidecar-verdicts r)))))

;; ------------------------------------------------------------ step 4: actor

(deftest step-4-refuses-an-event-by-another-actor-than-the-connections
  (let [fx (fixture)
        c (create "seb")
        r (admit/admit (ctx fx :actor "claude") {:events [(entry c)] :sidecars [(sig fx "seb" c)]})]
    (is (= [[:refused :actor/not-authenticated]] (verdicts r)))
    (is (= 4 (:step (first (:events r)))))
    (testing "and admits the connection's own"
      (is (= [[:admitted nil]]
             (verdicts (admit/admit (ctx fx :actor "seb") {:events [(entry c)]})))))))

;; ------------------------------------------------------------ step 5: write policy

(defn- policy! [fx text] (spit (io/file (:root fx) "write-policy.edn") text))

(deftest step-5-admits-a-gated-actor-only-what-the-frontier-offers
  (let [fx (fixture)
        _ (policy! fx "{:actors {\"seb\" :open \"claude\" :gated}}")
        c (create "seb")
        offered (assert* "claude" c [:outcome] "shipped")
        unoffered (assert* "claude" c [:severity] "high")
        r (admit/admit (ctx fx) {:events (mapv entry [c offered unoffered])})]
    (is (= [[:admitted nil] [:admitted nil] [:refused :policy/not-admitted]] (verdicts r)))
    (is (= 5 (:step (nth (:events r) 2))))))

(deftest step-5-refuses-a-gated-actor-what-the-gated-surface-never-offers
  (let [fx (fixture)
        _ (policy! fx "{:actors {\"seb\" :open}}")
        r (admit/admit (ctx fx) {:events [(entry (create "claude"))]})]
    (is (= [[:refused :policy/not-admitted]] (verdicts r))
        "an actor the policy does not name is gated, and the frontier never offers a create")))

(deftest step-5-admits-a-pipeline-actor-what-its-patterns-match
  (let [fx (fixture)
        _ (policy! fx "{:actors {\"claude\" {:writes [[:ticket/create] [:fact/assert [:pr]]]}}}")
        c (create "claude")
        pr (assert* "claude" c [:pr :url] "https://example.org/pull/1")
        other (assert* "claude" c [:severity] "high")
        offered (assert* "claude" c [:outcome] "shipped")
        r (admit/admit (ctx fx) {:events (mapv entry [c pr other offered])})]
    (is (= [[:admitted nil] [:admitted nil] [:refused :policy/not-admitted] [:admitted nil]]
           (verdicts r))
        "outside its patterns a pipeline actor is gated, and the frontier still admits")))

(deftest step-5-refuses-every-event-under-a-malformed-policy
  (let [fx (fixture)
        _ (policy! fx "{:actors {\"seb\" :admin}}")
        r (admit/admit (ctx fx) {:events [(entry (create "seb"))]})]
    (is (= [[:refused :policy/malformed]] (verdicts r)))))

(deftest a-write-policy-reads-only-its-own-shape
  (is (nil? (admit/parse-write-policy nil)))
  (is (= {:default :gated :actors {}} (admit/parse-write-policy "{}")))
  (is (= {:default :open :actors {"a" :gated}}
         (admit/parse-write-policy "{:default :open :actors {\"a\" :gated}}")))
  (doseq [bad ["{" "[]" "{:extra 1}" "{:default :admin}" "{:actors []}"
               "{:actors {:a :open}}" "{:actors {\"a\" {:writes []}}}"
               "{:actors {\"a\" {:writes [[:fact/nope]]}}}"
               "{:actors {\"a\" {:writes [[:ticket/create [:x]]]}}}"
               "{:actors {\"a\" {:writes [[:fact/assert []]]}}}"
               "{:actors {\"a\" {:writes [[:fact/assert [:x]]] :also 1}}}"]]
    (is (admit/write-policy-malformed (admit/parse-write-policy bad)) bad)))

;; ------------------------------------------------------------ the CLI

(defn- store! [prefix]
  (let [root (h/temp-dir! prefix)]
    (h/run-tik! {:root (str root)} "init")
    (io/copy (io/file repo "processes/support-request.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "support-request.edn"))
    root))

(deftest import-verify-stores-what-admission-admits-and-names-the-rest
  (let [src (store! "tik-admit-src")
        env {:root (str src) :actor "seb"}
        id (h/new-ticket! (h/tik-runner (str src)) "support-request" "--title" "a report")
        _ (h/tik! env "set" id "category=:billing")
        _ (h/tik! env "set" id "severity=:high")
        work (h/temp-dir! "tik-admit-work")
        _ (sh/sh "cp" "-R" (str src "/tickets") (str src "/processes") (str work))
        evdir (h/events-dir work id)
        files (filter #(str/ends-with? (.getName ^java.io.File %) ".edn") (.listFiles evdir))
        root-file (first (filter #(str/includes? (slurp %) ":ticket/create") files))
        _ (spit root-file (str (slurp root-file) " "))
        dest (store! "tik-admit-dest")
        denv {:root (str dest) :actor "seb"}]
    (testing "tik admit judges, names the refusals, exits 3 and writes nothing"
      (let [r (h/run-tik! denv "admit" (str work))]
        (is (= 3 (:exit r)) (str (:err r) (:out r)))
        (is (str/includes? (:out r) ":bytes/not-canonical") (:out r))
        (is (str/includes? (:out r) ":parents/refused") (:out r))
        (is (not (.exists (h/events-dir dest id))))))
    (testing "tik import --verify stores only what it admits"
      (let [r (h/run-tik! denv "import" "--verify" (str work))]
        (is (= 3 (:exit r)) (str (:err r) (:out r)))
        (is (str/includes? (:out r) "0 event(s) imported") (:out r))))
    (testing "an untampered store admits whole"
      (let [r (h/run-tik! denv "import" "--verify" (str src))]
        (is (zero? (:exit r)) (str (:err r) (:out r)))
        (is (re-find #"3 event\(s\) imported, 0 already present, 0 refused" (:out r)) (:out r))
        (is (str/includes? (:out (h/run-tik! denv "status" id)) ":billing"))))))
