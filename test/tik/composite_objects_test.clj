;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.composite-objects-test
  "The signed objects that are not events carry composite signatures
  (ADR 0055 point 2): definition publications under tik-process, witness
  marks under tik-witness by a dedicated key, `tik sign`, and the touch
  signature a delegation adds beside its composite signature."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.composite-key :as ck]
            [tik.credit :as credit]
            [tik.dag :as dag]
            [tik.delegation :as delegation]
            [tik.delegation-trust :as delegation-trust]
            [tik.event :as event]
            [tik.event-signature :as es]
            [tik.harness :as h]
            [tik.object-signature :as os]
            [tik.process :as process]
            [tik.review :as review]
            [tik.sign :as sign]
            [tik.sk-fixture :as sk]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.witness-mark :as mark])
  (:import (java.io File)
           (java.nio.charset StandardCharsets)
           (java.time Instant)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- key-of
  "This run's composite test key `n`: {:file :public-key :fpr}."
  [n]
  (let [{:keys [file public-key]} (h/composite-key! (str "objects-" n))]
    {:file (str file) :public-key public-key :fpr (ck/fingerprint public-key)}))

(defn- line
  "The actors line granting key `n` to `actor` in `namespaces`."
  [actor n namespaces]
  (str (ck/actors-line actor namespaces (:public-key (key-of n))) "\n"))

(defn- store!
  "A store with the track process whose actors grant alice the run's test
  key, seb the key `publisher` for tik-process, and w the key `witness`
  for tik-witness and tik-anchor. Any `more` actors lines follow."
  [& more]
  (let [root (h/temp-dir! "tik-objects")]
    (io/copy (io/file repo "processes" "track.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "track.edn"))
    (.mkdirs (io/file root "tickets"))
    (spit (io/file root "actors")
          (str (h/composite-actors-line "alice") "\n"
               (line "seb" "publisher" ["tik-process"])
               (line "w" "witness" ["tik-witness" "tik-anchor"])
               (str/join more)))
    (h/signs-no-definitions! root)
    root))

(defn- run
  "One CLI run against the store root."
  [root & argv]
  (h/with-cli-root root #(cli/run-argv (mapv str argv))))

(defn- new-ticket!
  "A new track ticket by alice, its id."
  [root]
  (let [r (run root "new" "track" "--title" "observed" "--no-repo" "--actor" "alice")]
    (is (zero? (:exit r)) (:err r))
    (parse-uuid (str/trim (first (str/split-lines (:out r)))))))

;; ------------------------------------------------------------ the pieces

(deftest one-signature-verifies-only-under-its-own-context
  (let [{:keys [file public-key fpr]} (key-of "publisher")
        msg (.getBytes "a definition" StandardCharsets/UTF_8)
        {:keys [signature fingerprint]} (os/sign file os/process-context msg)
        reg (fn [nss] {fpr {:actor "seb" :namespaces (set nss) :public-key public-key :fingerprint fpr}})
        judge (fn [registry context m]
                (:verdict (os/judge registry context {:fingerprint fpr :message m :signature signature})))]
    (is (= fpr fingerprint))
    (is (= :verified (judge (reg ["tik-process"]) os/process-context msg)))
    (is (= {:verdict :verified :actor "seb"}
           (os/judge (reg ["tik-process"]) os/process-context {:fingerprint fpr :message msg :signature signature})))
    (is (= :bad-signature (judge (reg ["tik-witness"]) os/witness-context msg))
        "a publication never passes as a witness mark")
    (is (= :bad-signature (judge (reg ["tik-process"]) os/process-context (.getBytes "another" StandardCharsets/UTF_8))))
    (is (= :not-granted (judge (reg ["tik-event"]) os/process-context msg)))
    (is (= :unknown-key (judge {} os/process-context msg)))
    (is (= :bad-name (:verdict (os/judge (reg ["tik-process"]) os/process-context {:message msg :signature signature}))))))

(deftest a-witness-key-holds-witness-grants-only
  (let [{:keys [file public-key fpr]} (key-of "witness")
        body (mark/head-body #uuid "018f2f6e-7c1a-7000-8000-00000000beef" "sha256-aa" (Instant/now))
        {:keys [name bytes]} (mark/sign file "sha256-aa" body)
        reg (fn [nss] {fpr {:actor "w" :namespaces (set nss) :public-key public-key :fingerprint fpr}})
        judge (fn [registry expect b]
                (mark/judge registry {:name name :target "sha256-aa" :expect expect :mark-bytes b}))
        expect (select-keys body [:witness/ticket :witness/head])]
    (is (= (str "sha256-aa.cwitness." fpr) name))
    (is (= {:verdict :verified :witness "w" :at (:witness/at body)}
           (judge (reg ["tik-witness" "tik-anchor"]) expect bytes)))
    (is (= :verified (:verdict (judge (reg ["tik-witness"]) expect bytes))))
    (is (= :not-a-witness (:verdict (judge (reg ["tik-witness" "tik-event"]) expect bytes)))
        "a key that may sign events cannot witness them")
    (is (= :not-granted (:verdict (judge (reg ["tik-anchor"]) expect bytes))))
    (testing "the mark names exactly what it observed"
      (is (= :malformed (:verdict (judge (reg ["tik-witness"]) (assoc expect :witness/head "sha256-bb") bytes))))
      (is (= :malformed (:verdict (judge (reg ["tik-witness"]) {:witness/root "sha256-aa"} bytes)))))
    (testing "the instant is inside the signed body"
      (let [m (canonical/parse (String. ^bytes bytes StandardCharsets/UTF_8))
            moved (.getBytes (canonical/emit (assoc m :witness/at (Instant/parse "2020-01-01T00:00:00Z")))
                             StandardCharsets/UTF_8)]
        (is (= :bad-signature (:verdict (judge (reg ["tik-witness"]) expect moved))))))
    (testing "only the canonical bytes of a mark read as one"
      (is (nil? (mark/read-mark (.getBytes (str " " (String. ^bytes bytes StandardCharsets/UTF_8)) StandardCharsets/UTF_8))))
      (is (nil? (mark/read-mark (.getBytes "{:witness/head \"x\"}" StandardCharsets/UTF_8))))
      (is (nil? (mark/read-mark (byte-array 0))))
      (is (nil? (mark/read-mark nil))))))

;; ------------------------------------------------------------ definitions

(deftest a-definition-is-published-with-a-composite-key-granted-tik-process
  (let [root (store!)
        {:keys [file fpr]} (key-of "publisher")
        hash (process/process-hash (h/with-cli-root root #(core/load-process "track")))
        sig (io/file root "processes" "by-hash" (str hash ".csig." fpr))
        r (run root "process" "sign" "track" "--key" file "--actor" "seb")]
    (is (zero? (:exit r)) (:err r))
    (is (.isFile sig))
    (is (= #{"seb"} (h/with-cli-root root #(core/definition-publishers hash))))
    (new-ticket! root)
    (is (zero? (:exit (run root "verify"))))
    (testing "publishing again with the same key leaves the signature as it is"
      (let [before (vec (.listFiles (.getParentFile sig)))]
        (is (zero? (:exit (run root "process" "sign" "track" "--key" file "--actor" "seb"))))
        (is (= (count before) (count (.listFiles (.getParentFile sig)))))))
    (testing "a key actors does not grant tik-process publishes for nobody"
      (is (zero? (:exit (run root "process" "sign" "track" "--key" (h/test-key) "--actor" "alice"))))
      (is (= #{"seb"} (h/with-cli-root root #(core/definition-publishers hash))))
      (let [r (run root "verify")]
        (is (= 1 (:exit r)))
        (is (str/includes? (:out r) "names a key actors does not grant this context") (:out r))))))

(deftest an-openssh-key-publishes-nothing
  (let [root (store!)
        k (io/file (h/temp-dir! "tik-objects-ssh") "seb")
        _ (h/keygen! k)
        r (run root "process" "sign" "track" "--key" k "--actor" "seb")]
    (is (= 1 (:exit r)))
    (is (str/includes? (:err r) "tik key generate") (:err r))
    (is (empty? (filter #(str/includes? (.getName ^File %) "sig.")
                        (.listFiles (io/file root "processes" "by-hash")))))))

;; ------------------------------------------------------------ witness marks

(deftest tik-witness-marks-every-head-with-the-dedicated-key
  (let [root (store!)
        id (new-ticket! root)
        {:keys [file fpr]} (key-of "witness")
        s (fstore/file-store (str root))
        head (first (dag/heads (store/events s id)))
        r (run root "witness" (str id) "--key" file)
        name (str head ".cwitness." fpr)]
    (is (zero? (:exit r)) (:err r))
    (is (some #{name} (store/sidecar-names s id)))
    (let [v (run root "verify" (str id))]
      (is (zero? (:exit v)) (:out v))
      (is (re-find #"witnessed by w at \S+ with a composite key" (:out v)) (:out v)))
    (testing "a tampered mark fails verify"
      (let [f (io/file (h/events-dir root id) name)
            m (canonical/parse (slurp f))]
        (spit f (canonical/emit (assoc m :witness/at (Instant/parse "2020-01-01T00:00:00Z"))))
        (let [v (run root "verify" (str id))]
          (is (= 1 (:exit v)))
          (is (str/includes? (:out v) "does not verify under the key it names") (:out v)))))))

(deftest a-key-that-also-signs-events-cannot-witness
  (let [root (store! (line "both" "both" ["tik-event" "tik-witness"]))
        id (new-ticket! root)]
    (is (zero? (:exit (run root "witness" (str id) "--key" (:file (key-of "both"))))))
    (let [v (run root "verify" (str id))]
      (is (= 1 (:exit v)))
      (is (str/includes? (:out v) "grants more than tik-witness and tik-anchor") (:out v)))))

(deftest tik-root-witness-keeps-a-mark-over-the-root
  (let [root (store!)
        _ (new-ticket! root)
        {:keys [file fpr]} (key-of "witness")
        r (run root "root" "--witness" "--key" file)
        hash (first (str/split (:out r) #"\s"))]
    (is (zero? (:exit r)) (:err r))
    (is (.isFile (io/file root "roots" (str hash ".cwitness." fpr))))
    (is (zero? (:exit (run root "verify"))))
    (testing "a mark that names another root fails"
      (let [f (io/file root "roots" (str hash ".cwitness." fpr))
            m (canonical/parse (slurp f))]
        (spit f (canonical/emit (assoc m :witness/root "sha256-00")))
        (let [v (run root "verify")]
          (is (= 1 (:exit v)))
          (is (str/includes? (:out v) "CURRENT root witnessed by nobody") (:out v)))))))

;; ------------------------------------------------------------ tik sign

(deftest tik-sign-adds-a-composite-signature-to-the-actors-own-events
  (let [root (store! (line "alice" "second" ["tik-event"]))
        id (new-ticket! root)
        {:keys [file fpr]} (key-of "second")
        s (fstore/file-store (str root))
        r (run root "sign" (str id) "--key" file "--actor" "alice")
        mine (map :event/id (filter #(= "alice" (:event/actor %)) (store/events s id)))]
    (is (zero? (:exit r)) (:err r))
    (is (seq mine))
    (is (every? #(some #{(es/sidecar-name % fpr)} (store/sidecar-names s id)) mine))
    (is (zero? (:exit (run root "verify" (str id)))))
    (testing "signing again adds nothing"
      (let [n (count (store/sidecar-names s id))]
        (run root "sign" (str id) "--key" file "--actor" "alice")
        (is (= n (count (store/sidecar-names s id))))))))

;; ------------------------------------------------------------ the touch

(deftest a-touch-counts-only-beside-the-composite-signature
  ;; a delegation under require-touch: the delegator's composite signature
  ;; trusts it, and a security key's SSHSIG over the same bytes adds the
  ;; touch (ADR 0055 point 10)
  (let [{:keys [file public-key fpr]} (key-of "delegator")
        signer (sk/signer)
        ^Instant at (canonical/normalize-inst (Instant/now))
        d (event/add-attestation
           {:ticket #uuid "018f2f6e-7c1a-7000-8000-00000000beef" :actor "seb" :at at :parents #{(str "sha256-" (str/join (repeat 64 "a")))}
            :claim {:claim :delegation
                    :delegation/public-key (ck/public-key-line public-key)
                    :delegation/not-after (.plusSeconds at 60)
                    :delegation/scope #{[#uuid "018f2f6e-7c1a-7000-8000-00000000cafe" (str "sha256-" (str/join (repeat 64 "b")))]}
                    :delegation/facts #{[:review :verdict]}}})
        bytes (.getBytes (canonical/emit (dissoc d :event/id)) "UTF-8")
        {:keys [name signature]} (es/signed file (:event/id d) bytes)
        touch (.getBytes ^String (sk/sign signer sign/namespace-event bytes) "UTF-8")
        signers (str (sign/allowed-signers-line "seb" (sk/public-line signer)) "\n")
        composite {fpr {:actor "seb" :namespaces #{"tik-event"} :public-key public-key :fingerprint fpr}}
        dd (first (delegation/delegations [d]))
        judge (fn [m] (delegation-trust/judge dd (merge {:bytes bytes :signers signers :composite composite
                                                         :policy {:require-touch true}}
                                                        m)))]
    (is (empty? (:problems dd)))
    (is (:trusted? (judge {:sigs [touch] :composite-sigs [{:name name :signature signature}]}))
        "the composite signature and the touch")
    (is (= "the store requires a security key, and a plain key signed it"
           (:why (judge {:sigs [] :composite-sigs [{:name name :signature signature}]})))
        "the composite signature alone lacks the touch")
    (is (:trusted? (judge {:sigs [] :composite-sigs [{:name name :signature signature}]
                           :policy {:require-touch false}}))
        "a store that asks for no touch trusts the composite signature alone")))

(defn- dies
  "The message `f` dies with inside the store `root`, or nil when it
  returns."
  [root f]
  (let [err (java.io.StringWriter.)]
    (h/with-cli-root root
      #(binding [core/*exit-fn* (fn [c] (throw (ex-info "exit" {:code c})))
                 *err* err]
         (try (f) nil
              (catch clojure.lang.ExceptionInfo e
                (if (:code (ex-data e)) (str err) (throw e))))))))

(deftest the-touch-of-a-batch-covers-the-digests-it-approves
  (let [root (store!)
        _ (io/copy (io/file repo "processes" "identity-registry.edn")
                   (io/file root "processes" "identity-registry.edn"))
        _ (is (zero? (:exit (run root "new" "identity-registry" "--title" "registry" "--no-repo" "--actor" "alice"))))
        s (fstore/file-store (str root))
        [registry] (store/ticket-ids s)
        signer (sk/signer)]
    (spit (io/file root "oidc.edn") "{:delegation {:require-touch true}}")
    (spit (io/file root "actors") (str (sign/allowed-signers-line "alice" (sk/public-line signer)) "\n")
          :append true)
    (let [touched (atom nil)
          d (h/with-cli-root root
              #(with-redefs [sign/sign-bytes (fn [_ ^bytes b ns]
                                               (reset! touched b)
                                               (.getBytes ^String (sk/sign signer ns b) "UTF-8"))]
                 (review/approve-batch! s [{:id registry :heads (dag/heads (store/events s registry))
                                            :steps [[[:note] "seen"]]}]
                                        {:actor "alice" :key (h/test-key) :touch-key "sk"})))
          named (first (filter #(= :fact/assert (:event/type %)) (store/events s registry)))]
      (is (= (seq (store/event-bytes s registry (:event/id d))) (seq @touched))
          "the touch is over the delegation's bytes, which hold the digests")
      (is (= #{(delegation/digest (store/event-bytes s registry (:event/id named)))}
             (get-in d [:event/body :delegation/events])))
      (credit/forget!)
      (is (= :manifest (get-in (h/with-cli-root root
                                 #(core/credit-ticket s registry (store/events s registry)))
                               [:via (:event/id named)]))
          "the store that requires a touch trusts it"))))

(deftest a-batch-in-a-store-that-requires-a-touch-needs-the-touch-key
  (let [root (store!)]
    (io/copy (io/file repo "processes" "identity-registry.edn")
             (io/file root "processes" "identity-registry.edn"))
    (is (zero? (:exit (run root "new" "identity-registry" "--title" "registry" "--no-repo" "--actor" "alice"))))
    (spit (io/file root "oidc.edn") "{:delegation {:require-touch true}}")
    (let [s (fstore/file-store (str root))
          events (fn [] (mapcat #(store/events s %) (store/ticket-ids s)))
          before (count (events))]
      (testing "without a touch key the batch writes nothing"
        (is (str/includes? (str (dies root #(review/approve-batch! s [] {:actor "alice"})))
                           "requires a touch on every delegation"))
        (is (= before (count (events)))))
      (testing "a plain OpenSSH key adds no touch, and the batch writes nothing"
        (let [k (io/file (h/temp-dir! "tik-objects-touch") "plain")]
          (h/keygen! k)
          (is (str/includes? (str (dies root #(review/approve-batch! s [] {:actor "alice" :touch-key (str k)})))
                             "is not a security key"))
          (is (= before (count (events)))))))))
