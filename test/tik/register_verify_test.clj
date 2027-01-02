;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-verify-test
  "What `tik verify` reports about the role register, one test per state,
  and which register events the admission gate refuses (ADR 0039)."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.admit :as admit]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.composite-key :as ck]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.harness :as h]
            [tik.register :as register]
            [tik.register-fixture :as rf]
            [tik.role-source :as membership]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.time Instant)))

(def ^:private other-root (str/join (repeat 64 "a")))

(defn- verify [fx & args]
  (let [{:keys [exit out err]} (apply rf/tik fx "verify" args)]
    {:pass? (zero? exit) :out (str out err)}))

(defn- bytes-of ^bytes [e] (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8"))

(defn- edit
  "An edit of the register ticket `ticket` of `fx` by `actor`."
  [{:keys [root]} ticket actor path value]
  (event/assert-fact {:ticket ticket :actor actor :at (Instant/now)
                      :parents (dag/heads (store/events (fstore/file-store root) ticket))
                      :path path :value value}))

(defn- signatures
  "The sidecars over `e` by the composite key file `key` and, when given,
  the touch key file `touch`."
  [e key & [touch]]
  (cond-> [(event-signature/signed key (:event/id e) (bytes-of e))]
    touch (conj (rf/touch-sidecar touch (:event/id e) (bytes-of e)))))

(defn- put! [{:keys [root]} e sidecars]
  (let [s (fstore/file-store root)]
    (store/append! s e)
    (doseq [{:keys [name signature]} sidecars] (store/put-sidecar! s (:event/ticket e) name signature))))

(defn- minted
  "The create event and genesis of a register rooted in `key` for `actor`,
  with their signatures: {:ticket :batch [[event sidecars] …]}."
  [actor key]
  (let [authorities {:threshold 1 :authorities [{:actor actor :key (str/trim (ck/public-key-line
                                                                              (ck/public-key-of key)))}]}
        ticket (register/register-id (register/roots (:authorities authorities)))
        create (event/create-ticket {:ticket ticket :actor actor :at (Instant/now) :title "role register"
                                     :process (:process/id register/definition)
                                     :version (:process/version register/definition)
                                     :process-hash register/definition-hash})
        genesis (event/assert-fact {:ticket ticket :actor actor :at (Instant/now)
                                    :parents [(:event/id create)]
                                    :path register/path-authorities :value authorities})]
    {:ticket ticket :batch [[create (signatures create key)] [genesis (signatures genesis key)]]}))

;; ------------------------------------------------------------ tik verify

(deftest a-store-without-a-register
  (let [fx (rf/store!)]
    (let [v (verify fx)]
      (is (:pass? v) (:out v))
      (is (str/includes? (:out v) "the role register is unsigned")))
    (io/delete-file (io/file (:root fx) "roles.edn"))
    (let [v (verify fx)]
      (is (:pass? v) (:out v))
      (is (not (str/includes? (:out v) "role register")) "nothing to say"))))

(deftest a-register-in-use-and-its-pin
  (let [fx (rf/registered!)
        roots (str/join "," (map rf/fingerprint (:keys fx)))
        unpinned (assoc fx :registry (io/file (h/temp-dir! "tik-register-stores") "stores.edn"))]
    (testing "pinned"
      (let [v (verify fx)]
        (is (:pass? v) (:out v))
        (is (not (re-find #"role register|roles\.edn" (:out v))) (:out v))))
    (testing "unpinned"
      (let [v (verify unpinned)]
        (is (:pass? v) (:out v))
        (is (str/includes? (:out v) "is unpinned"))
        (is (every? #(str/includes? (:out v) (rf/fingerprint %)) (:keys fx)))))
    (testing "--expect-register-root"
      (is (:pass? (verify fx "--expect-register-root" roots)))
      (is (not (str/includes? (:out (verify unpinned "--expect-register-root" roots)) "unpinned")))
      (let [v (verify fx "--expect-register-root" other-root)]
        (is (not (:pass? v)))
        (is (str/includes? (:out v) "not the pinned")))
      (is (not (:pass? (verify fx "--expect-register-root" "x")))))
    (testing "roles.edn beside it"
      (spit (io/file (:root fx) "roles.edn") (pr-str rf/bindings))
      (let [v (verify fx)]
        (is (:pass? v) (:out v))
        (is (str/includes? (:out v) "roles.edn is ignored"))))))

(deftest a-register-nothing-names-and-a-pointer-to-nothing
  (let [fx (rf/registered!)
        unpinned (assoc fx :registry (io/file (h/temp-dir! "tik-register-stores") "stores.edn"))
        pointer (membership/pointer-file (:root fx))]
    (io/delete-file pointer)
    (let [v (verify unpinned)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "the role-register file does not name")))
    (let [empty-store (rf/store!)]
      (spit (membership/pointer-file (:root empty-store)) (str (:ticket fx) "\n"))
      (let [v (verify empty-store)]
        (is (not (:pass? v)))
        (is (str/includes? (:out v) "which this store does not hold"))))))

(deftest two-registers-fail
  (let [fx (rf/registered!)
        {:keys [ticket batch]} (minted "claude" (:claude fx))]
    (doseq [[e sidecars] batch] (put! fx e sidecars))
    (let [v (verify fx)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "2 role-register tickets"))
      (is (str/includes? (:out v) (str ticket))))))

(deftest a-genesis-some-root-did-not-sign-fails
  (let [fx (rf/registered!)
        genesis (:event/id (second (sort-by :event/at (store/events (fstore/file-store (:root fx)) (:ticket fx)))))
        dir (io/file (:root fx) "tickets" (str (:ticket fx)) "events")]
    (io/delete-file (io/file dir (event-signature/sidecar-name genesis (rf/fingerprint (second (:keys fx))))))
    (let [v (verify fx)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "is not signed by every root it names") (:out v)))))

(deftest edits-that-do-not-count
  (let [path (register/role-path :worker)]
    (testing "under an authority's name without its key"
      (let [fx (rf/registered!)
            e (edit fx (:ticket fx) "seb" path [])]
        (h/grant-composite! (:root fx) "seb" "verify-intruder")
        (put! fx e (signatures e (:file (h/composite-key! "verify-intruder"))))
        (let [v (verify fx)]
          (is (not (:pass? v)))
          (is (str/includes? (:out v) "claims the authority seb")))))
    (testing "without the touch"
      (let [fx (rf/registered!)
            e (edit fx (:ticket fx) "seb" path [])]
        (put! fx e (signatures e (first (:keys fx))))
        (let [v (verify fx)]
          (is (not (:pass? v)))
          (is (str/includes? (:out v) "without a touch")))))
    (testing "by somebody who is no authority"
      (let [fx (rf/registered!)
            e (edit fx (:ticket fx) "claude" path [])]
        (put! fx e (signatures e (:claude fx)))
        (let [v (verify fx)]
          (is (:pass? v) (:out v))
          (is (str/includes? (:out v) "counts for nothing (not-an-authority)")))))))

(deftest an-agent-signed-into-a-humans-role-fails
  (let [fx (rf/registered!)
        e (edit fx (:ticket fx) "seb" (register/role-path :maintainer) ["claude" "seb"])]
    (put! fx e (signatures e (first (:keys fx)) (first (:touch fx))))
    (let [v (verify fx)]
      (is (not (:pass? v)))
      (is (str/includes? (:out v) "puts claude, whom the register does not declare human, into maintainer")))))

;; ------------------------------------------------------------ admission

(defn- judged
  "The gate's event verdicts on a submit by `actor` of [[event sidecars] …]."
  [{:keys [root]} actor batch]
  (reset! membership/answers {})
  (binding [core/*root* root
            core/*exit-fn* (fn [code] (throw (ex-info "the gate ended the command" {:exit code})))]
    (mapv #(select-keys % [:verdict :reason :detail])
          (:events (admit/admit (assoc (core/admission-ctx {:as actor}) :write? true)
                                {:events (for [[e _] batch] {:ticket (:event/ticket e) :id (:event/id e) :bytes (bytes-of e)})
                                 :sidecars (for [[e scs] batch, {:keys [name signature]} scs]
                                             {:ticket (:event/ticket e) :name name :bytes signature})})))))

(deftest a-register-edit-the-register-would-not-count-is-refused
  (let [fx (rf/registered!)
        [k] (:keys fx)
        [t] (:touch fx)
        path (register/role-path :worker)
        one (fn [actor e & sigs] (first (judged fx actor [[e (apply signatures e sigs)]])))]
    (let [e (edit fx (:ticket fx) "seb" path [])]
      (is (= :admitted (:verdict (one "seb" e k t))))
      (is (= :register/uncredited (:reason (one "seb" e k))) "no touch")
      (is (str/includes? (:detail (one "seb" e k)) "untouched")))
    (let [e (edit fx (:ticket fx) "claude" path ["claude" "mallory"])]
      (is (= :register/uncredited (:reason (one "claude" e (:claude fx))))))
    (testing "what is no edit of the register"
      (let [e (edit fx (:ticket fx) "seb" [:note] "x")]
        (is (= :register/uncredited (:reason (one "seb" e k t))))))
    (testing "an edit that builds on an admitted one of the same batch"
      (let [a (edit fx (:ticket fx) "seb" path [])
            b (event/assert-fact {:ticket (:ticket fx) :actor "seb" :at (Instant/now) :parents [(:event/id a)]
                                  :path path :value ["claude"]})]
        (is (= [:admitted :admitted]
               (map :verdict (judged fx "seb" [[a (signatures a k t)] [b (signatures b k t)]]))))))
    (testing "a local write"
      (let [r (rf/as-claude fx "set" (str (:ticket fx)) "role.worker.members=[\"mallory\"]")]
        (is (not (zero? (:exit r))))
        (is (str/includes? (str (:out r) (:err r)) "register/uncredited") (str (:out r) (:err r)))))))

(deftest a-create-needs-its-genesis-and-no-register-in-use
  (let [fx (rf/store!)
        {:keys [ticket] [create genesis] :batch} (minted "claude" (:claude fx))]
    (is (= [:register/uncredited] (map :reason (judged fx "claude" [create]))) "alone")
    (is (= [:admitted :admitted] (map :verdict (judged fx "claude" [create genesis]))))
    (testing "a genesis whose roots derive another id"
      (let [strange (event/create-ticket (assoc {:actor "claude" :at (Instant/now) :title "x"
                                                 :process :role-register :version 1
                                                 :process-hash register/definition-hash}
                                                :ticket (random-uuid)))
            g (event/assert-fact {:ticket (:event/ticket strange) :actor "claude" :at (Instant/now)
                                  :parents [(:event/id strange)] :path register/path-authorities
                                  :value (get-in (first genesis) [:event/body :fact/value])})]
        (is (every? #(= :refused (:verdict %))
                    (judged fx "claude" [[strange (signatures strange (:claude fx))] [g (signatures g (:claude fx))]])))))
    (testing "a stranger who writes first does not stop the maintainer's"
      (doseq [[e sidecars] [create genesis]] (put! fx e sidecars))
      (let [r (apply rf/tik fx (rf/init-args fx))]
        (is (zero? (:exit r)) (str (:out r) (:err r))))
      (is (not= ticket (membership/pointed-id (:root fx)))))
    (testing "and none is created beside the one in use"
      (let [{:keys [batch]} (minted "seb" (second (:keys fx)))]
        (is (= [:register/in-use :parents/refused] (map :reason (judged fx "seb" batch))))))))
