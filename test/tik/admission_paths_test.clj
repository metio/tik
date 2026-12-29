;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.admission-paths-test
  "Every write path of a store runs the admission gate's steps 1 to 3, so
  a store never holds an event a replica of it refuses. The property
  below throws arbitrary local writes at a store, the well-formed and the
  inadmissible mixed, and then judges what the store holds the way a
  replica that holds none of it would."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.admit :as admit]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.store.sqlite :as sqlite]
            [tik.verify :as verify])
  (:import (java.time Instant)))

(def ^:private tid #uuid "0b0a6e2c-50ad-4c3e-9d6a-0000000000a1")

(defn- at [s] (.plusSeconds (Instant/parse "2026-12-18T00:00:00Z") (long s)))

(defn- create [actor s]
  (event/create-ticket {:ticket tid :actor actor :at (at s) :title "streak" :process :track}))

(defn- fact [actor parents s]
  (event/assert-fact {:ticket tid :actor actor :at (at s) :parents (set parents)
                      :path [:note] :value (str actor " " s)}))

(defn- write!
  "Write `e` through the local write path, answering :stored or the
  refusal's reason."
  [root s e]
  (h/with-cli-root root
    (fn []
      (try (core/append!* s e {})
           :stored
           (catch clojure.lang.ExceptionInfo x
             (if (= :admission/refused (:reason (ex-data x)))
               (:refusal (ex-data x))
               (throw x)))))))

(defn- ctx [root s]
  {:root (str root) :store s :trust (delay (verify/trust (str root) s []))})

(defn- inadmissible [root s]
  (admit/inadmissible (ctx root s) (store/ticket-ids s)))

(deftest a-local-write-of-a-second-root-is-refused-and-stores-nothing
  (let [{:keys [root store]} (h/temp-store!)
        a (create "github" 0)
        b (create "github-mini" 0)]
    (is (= :stored (write! root store a)))
    (is (= :parents/second-root (write! root store b)))
    (is (= [a] (store/events store tid)))
    (is (empty? (inadmissible root store)))))

(deftest a-local-write-whose-parent-the-store-lacks-is-refused
  (let [{:keys [root store]} (h/temp-store!)
        a (create "github" 0)
        orphan (fact "github" [(:event/id (create "nobody" 9))] 1)]
    (write! root store a)
    (is (= :parents/missing (write! root store orphan)))
    (is (= [a] (store/events store tid)))))

(deftest rewriting-an-event-the-store-holds-changes-nothing
  (let [{:keys [root store]} (h/temp-store!)
        a (create "github" 0)]
    (is (= :stored (write! root store a)))
    (is (= :stored (write! root store a)))
    (is (= [a] (store/events store tid)))))

(deftest a-store-already-holding-a-second-root-reports-it-and-its-descendants
  (let [{:keys [root store]} (h/temp-store!)
        a (create "github" 0)
        b (create "github-mini" 5)
        b1 (fact "github-mini" [(:event/id b)] 6)
        b2 (fact "github-mini" [(:event/id b1)] 7)
        a1 (fact "github" [(:event/id a)] 8)]
    ;; what a write path that skipped admission left behind
    (doseq [e [a b b1 b2 a1]] (store/append! store e))
    (let [found (inadmissible root store)]
      (is (= #{(:event/id b) (:event/id b1) (:event/id b2)} (set (map :id found))))
      (is (= {:parents/second-root 1 :parents/refused 2} (frequencies (map :reason found)))))))

;; ------------------------------------------------------------ the invariant

(def ^:private gen-write
  "One write attempt: a create by one of two actors, or a fact by one of
  them naming parents picked among what was minted so far, or a parent
  nothing supplies."
  (gen/tuple (gen/elements [:create :fact :fact :fact :orphan])
             (gen/elements ["github" "github-mini"])
             (gen/choose 0 50)
             (gen/vector (gen/choose 0 1000) 1 2)))

(defn- run-writes!
  "Mint the writes `ws` in order and write each through the local path;
  answers the store."
  [ws]
  (let [{:keys [root store]} (h/temp-store!)]
    (loop [minted [] ws (seq ws)]
      (when-let [[[kind actor t picks] & more] ws]
        (let [e (case kind
                  :create (create actor t)
                  :orphan (fact actor [(:event/id (create "nobody" t))] t)
                  :fact (if (seq minted)
                          (fact actor (map #(nth minted (mod % (count minted))) picks) t)
                          (create actor t)))]
          (write! root store e)
          (recur (conj minted (:event/id e)) more))))
    {:root root :store store}))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} a-store-never-holds-an-event-a-replica-of-it-refuses
  (let [r (tc/quick-check 40
                          (prop/for-all [ws (gen/vector gen-write 1 25)]
                            (let [{:keys [root store]} (run-writes! ws)]
                              (empty? (inadmissible root store)))))]
    (is (:pass? r) (pr-str (:shrunk r)))))

;; ------------------------------------------------------------ quarantine

(defn- seeded
  "A store of backend `open` holding root a, a second root b with a
  signed descendant, and a fact on a."
  [open]
  (let [root (h/temp-dir! "tik-quarantine")
        s (open root)
        a (create "github" 0)
        b (create "github-mini" 5)
        b1 (fact "github-mini" [(:event/id b)] 6)
        a1 (fact "github" [(:event/id a)] 8)
        sc (str (:event/id b1) ".sig.0123abcd")]
    (doseq [e [a b b1 a1]] (store/append! s e))
    (store/put-sidecar! s tid sc (.getBytes "a signature" "UTF-8"))
    {:root root :store s :a a :b b :b1 b1 :a1 a1 :sidecar sc}))

(defn- moves-what-it-names-and-keeps-the-bytes [open]
  (let [{:keys [store a b b1 a1]} (seeded open)
        bytes-of #(store/event-bytes store tid (:event/id %))
        kept (into {} (map (juxt :event/id bytes-of)) [b b1])]
    (is (= (sort [(:event/id b) (:event/id b1)])
           (store/quarantine! store tid [(:event/id b) (:event/id b1) "sha256-not-held"])))
    (is (= #{(:event/id a) (:event/id a1)} (set (map :event/id (store/events store tid)))))
    (is (not (store/has-event? store tid (:event/id b))))
    (is (empty? (store/sidecar-names store tid)) "the sidecar leaves with its event")
    (is (= #{(:event/id b) (:event/id b1)} (store/quarantined-ids store tid)))
    (doseq [[id bs] kept]
      (is (java.util.Arrays/equals ^bytes bs ^bytes (store/quarantined-bytes store tid id))))
    (testing "a second run moves nothing more"
      (is (= [] (store/quarantine! store tid [(:event/id b)]))))))

(deftest the-file-store-quarantine-moves-loose-events-and-keeps-their-bytes
  (moves-what-it-names-and-keeps-the-bytes #(fstore/file-store (str %))))

(deftest the-sqlite-store-quarantine-moves-rows-and-keeps-their-bytes
  (moves-what-it-names-and-keeps-the-bytes #(sqlite/sqlite-store (str (io/file % "tik.db")))))

(deftest the-file-store-quarantine-moves-packed-events
  (moves-what-it-names-and-keeps-the-bytes
   (fn [root]
     (let [s (fstore/file-store (str root))]
       (reify
         store/EventStore
         (append! [_ e] (store/append! s e) (fstore/pack! (str root) (:event/ticket e)) e)
         (events [_ t] (store/events s t))
         (ticket-ids [_] (store/ticket-ids s))
         (has-event? [_ t id] (store/has-event? s t id))
         (event-bytes [_ t id] (store/event-bytes s t id))
         (put-sidecar! [_ t n b] (store/put-sidecar! s t n b))
         (sidecar-names [_ t] (store/sidecar-names s t))
         (read-sidecar [_ t n] (store/read-sidecar s t n))
         store/Quarantine
         (quarantine! [_ t ids]
           (is (empty? (filter #(re-find #"\.edn$" (.getName ^java.io.File %))
                               (.listFiles (io/file root "tickets" (str t) "events"))))
               "every event is packed before the quarantine")
           (store/quarantine! s t ids))
         (quarantined-ids [_ t] (store/quarantined-ids s t))
         (quarantined-bytes [_ t id] (store/quarantined-bytes s t id)))))))

(deftest a-store-without-a-quarantine-refuses-to-quarantine
  (let [s (Object.)]
    (is (= #{} (store/quarantined-ids s tid)))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"keeps no quarantine"
                          (store/quarantine! s tid ["sha256-x"])))))

(deftest admission-refuses-a-quarantined-event-and-its-descendants
  (let [{:keys [root store b b1]} (seeded #(fstore/file-store (str %)))
        entry (fn [e] {:ticket tid :id (:event/id e)
                       :bytes (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8")})]
    (store/quarantine! store tid [(:event/id b) (:event/id b1)])
    (let [r (admit/admit (assoc (ctx root store) :store-only true)
                         {:events [(entry b) (entry b1)]})]
      (is (= [:parents/quarantined :parents/quarantined] (mapv :reason (:events r)))))))
