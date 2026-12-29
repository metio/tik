;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.classical-after-migration-test
  "A store that migrated to composite signatures and then removed the
  ssh-ed25519 lines from `actors` (ADR 0055 point 8): `tik verify` and
  admission leave a classical sidecar unread when the migration anchor
  credits its event under the key the sidecar names, let one stand beside
  a composite signature that verifies, and judge every other classical
  sidecar as before."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.admit :as admit]
            [tik.api :as api]
            [tik.cli :as cli]
            [tik.credit :as credit]
            [tik.harness :as h]
            [tik.sign :as sign]
            [tik.store-watch :as store-watch]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.verify :as verify])
  (:import (java.io File)
           (java.nio.file Files)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- run
  "tik with `args` in this JVM against the store at `root`, as seb, with
  the composite key named `key-name` (seb's unless given)."
  ([root args] (run root args "seb"))
  ([root args key-name]
   (h/with-cli-root root
     #(cli/run-argv (into (mapv str args)
                          ["--actor" "seb" "--key" (:file (h/composite-key! key-name))])))))

(defn- tik! [root & args]
  (let [r (run root args)]
    (when-not (zero? (:exit r))
      (throw (ex-info (str "tik " (first args) " failed: " (:out r) (:err r)) r)))
    r))

(defn- file-bytes ^bytes [f] (Files/readAllBytes (.toPath (io/file f))))

(defn- create-id [root id]
  (:event/id (first (filter #(= :ticket/create (:event/type %))
                            (store/events (fstore/file-store (str root)) (parse-uuid id))))))

(defn- drop-sidecars! [root id prefix]
  (doseq [^File f (.listFiles (h/events-dir root id))
          :when (str/starts-with? (.getName f) prefix)]
    (io/delete-file f)))

(defn- sshsig-of
  "The armored signature by `key-file` over event `eid` in `namespace`."
  ^bytes [root id eid key-file namespace]
  (sign/sign-bytes key-file (file-bytes (io/file (h/events-dir root id) (str eid ".edn"))) namespace))

(defn- put! [root id name ^bytes bytes]
  (io/copy bytes (io/file (h/events-dir root id) name)))

(defn- without-ssh-lines! [root]
  (let [f (io/file root "actors")]
    (spit f (str (str/join "\n" (remove #(str/includes? % "ssh-ed25519") (str/split-lines (slurp f))))
                 "\n"))))

(defn- build!
  "A migrated store without ssh-ed25519 lines. Its tickets' create events
  carry seb's `.sig.` alone (:classical, which the anchor lists verified),
  seb's `.csig.` and `.sig.` (:both, which the anchor leaves out), and a
  `.sig.` of a key `actors` never registered (:failed, listed failed)."
  []
  (let [root (h/temp-dir! "tik-after-migration")
        keys-dir (h/temp-dir! "tik-after-migration-ssh")
        ssh-key (str (io/file keys-dir "seb"))
        stranger (str (io/file keys-dir "stranger"))
        seb-pub (h/keygen! ssh-key)
        stranger-pub (h/keygen! stranger)]
    (io/copy (io/file repo "processes" "support-request.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "support-request.edn"))
    (h/grant-composite! root "seb" "seb")
    (spit (io/file root "actors")
          (str (sign/allowed-signers-line "seb" seb-pub) "\n"
               (h/composite-actors-line "witness" "witness" ["tik-anchor" "tik-witness"]) "\n")
          :append true)
    (h/signs-no-definitions! root)
    (let [ids (into {} (for [k [:classical :both :failed]]
                         [k (str/trim (first (str/split-lines
                                              (:out (tik! root "new" "support-request" "--title" (name k))))))]))
          creates (into {} (for [[k id] ids] [k (create-id root id)]))
          sig! (fn [k key-file]
                 (let [b (sshsig-of root (ids k) (creates k) key-file sign/namespace-event)]
                   (put! root (ids k) (str (creates k) ".sig." (sign/signature-fingerprint b)) b)))]
      (doseq [k [:classical :failed]] (drop-sidecars! root (ids k) (str (creates k) ".csig.")))
      (sig! :classical ssh-key)
      (sig! :both ssh-key)
      (sig! :failed stranger)
      (let [r (run root ["migrate" "composite" "--edn"] "witness")
            _ (when-not (zero? (:exit r)) (throw (ex-info (str (:out r) (:err r)) r)))
            report (edn/read-string {:default (fn [_ v] v)} (:out r))]
        (without-ssh-lines! root)
        {:root root :ids ids :creates creates :digest (:digest report)
         :ssh-key ssh-key :stranger stranger
         :fpr (sign/fingerprint seb-pub) :stranger-fpr (sign/fingerprint stranger-pub)}))))

(def ^:private built (delay (build!)))

(defn- store!
  "A fresh copy of the migrated store, for a test to change."
  []
  (let [{:keys [root] :as fx} @built
        copy (h/temp-dir! "tik-after-migration-copy")
        from (.toPath (io/file root))]
    (doseq [^File f (file-seq (io/file root))
            :when (.isFile f)
            :let [to (io/file copy (str (.relativize from (.toPath f))))]]
      (io/make-parents to)
      (io/copy f to))
    (assoc fx :root copy)))

(defn- verify [{:keys [root ids digest]} k]
  (run root ["verify" (ids k) "--expect-anchor" digest]))

(defn- admission
  "The context `admit` judges the store of `fx` under, as `tik verify`
  builds it, with `more` merged in."
  [{:keys [root digest]} & {:as more}]
  (let [s (fstore/file-store (str root))]
    (merge {:root (str root) :store s
            :trust (delay (verify/trust (str root) s []))
            :anchors (delay (credit/anchors (credit/context s root {:pin digest :cache? false
                                                                    :registry-events (constantly [])})))}
           more)))

(defn- batch-of [{:keys [root ids]} k]
  (admit/ticket-batch (fstore/file-store (str root)) (parse-uuid (ids k))))

(deftest verify_credits_an_anchored_signature_without_reading_it
  (let [fx (store!)
        r (verify fx :classical)]
    (is (zero? (:exit r)) (:out r))
    (is (str/includes? (:out r) "signed by seb (classical, credited by the migration anchor "))
    (is (str/includes? (:out r) "every event and sidecar is admissible"))))

(deftest verify_lets_a_composite_signature_supersede_a_classical_one
  (let [r (verify (store!) :both)]
    (is (zero? (:exit r)) (:out r))
    (is (str/includes? (:out r) "classical signature not judged: its composite signature by seb verifies"))
    (is (str/includes? (:out r) "every event and sidecar is admissible")))
  (testing "a composite signature that does not verify supersedes nothing"
    (let [{:keys [root ids creates] :as fx} (store!)
          f (first (filter #(str/starts-with? (.getName ^File %) (str (creates :both) ".csig."))
                           (.listFiles (h/events-dir root (ids :both)))))
          b (file-bytes f)]
      (aset-byte b 10 (unchecked-byte (bit-xor (aget b 10) 1)))
      (io/copy b f)
      (let [r (verify fx :both)]
        (is (not (zero? (:exit r))))
        (is (not (str/includes? (:out r) "not judged")) (:out r))))))

(deftest a_key_the_registry_still_names_is_never_superseded
  (doseq [[what who key-of fpr-of plant]
          [["another registered actor over seb's event" "mallory" :stranger :stranger-fpr identity]
           ["seb's own registered key over other bytes" "seb" :ssh-key :fpr
            (fn [b] (byte-array (reverse b)))]]]
    (testing what
      (let [{:keys [root ids creates] :as fx} (store!)
            id (ids :both)
            eid (creates :both)
            message (file-bytes (io/file (h/events-dir root id) (str eid ".edn")))]
        (drop-sidecars! root id (str eid ".sig."))
        (put! root id (str eid ".sig." (fpr-of fx))
              (sign/sign-bytes (key-of fx) (plant message) sign/namespace-event))
        (is (zero? (:exit (verify fx :both))) "a key no line names is superseded")
        (spit (io/file root "actors")
              (str (sign/allowed-signers-line who (str/trim (slurp (str (key-of fx) ".pub")))) "\n") :append true)
        (let [r (verify fx :both)]
          (is (not (zero? (:exit r))) (:out r))
          (is (re-find #"FAIL  .*signed by seb\n" (:out r)) (:out r)))
        (is (= [:sidecar/unverified]
               (map :reason (admit/refused (admit/judge-alone (admission fx) (batch-of fx :both))))))))))

(deftest the_registry_is_searched_in_linear_time
  (let [{:keys [root ids creates ssh-key fpr]} @built
        sig (sshsig-of root (ids :both) (creates :both) ssh-key sign/namespace-event)
        lines (str/join "\n" (repeat 20 (h/composite-actors-line "seb" "seb")))
        named (str lines "\n" (sign/allowed-signers-line "eve" (str/trim (slurp (str ssh-key ".pub")))))
        cpu #(.getCurrentThreadCpuTime (java.lang.management.ManagementFactory/getThreadMXBean))
        start (cpu)]
    (is (= [true false] (map #(credit/supersedable? % (str "e.sig." fpr) sig) [lines named])))
    (is (< (/ (- (cpu) start) 1e9) 2) "seconds of CPU")))

(deftest the_pinned_anchor_is_what_credits
  (testing "another pin"
    (let [{:keys [root ids]} (store!)
          r (run root ["verify" (ids :classical) "--expect-anchor" (str/join (repeat 64 "b"))])]
      (is (not (zero? (:exit r))))
      (is (re-find #"FAIL  .*signed by seb\n" (:out r)) (:out r))
      (is (str/includes? (:out r) ":sidecar/unverified"))))
  (testing "no anchor"
    (let [{:keys [root ids]} (store!)]
      (doseq [^File f (.listFiles (io/file root "anchors"))] (io/delete-file f))
      (let [r (run root ["verify" (ids :classical)])]
        (is (not (zero? (:exit r))))
        (is (re-find #"FAIL  .*signed by seb\n" (:out r)) (:out r)))))
  (testing "an event the anchor lists failed"
    (let [r (verify (store!) :failed)]
      (is (not (zero? (:exit r))))
      (is (re-find #"FAIL  .*signed by seb\n" (:out r)) (:out r)))))

(deftest a_sidecar_the_anchor_did_not_record_fails
  (doseq [[what plant] {"a stranger's signature under the stranger's fingerprint"
                        (fn [{:keys [stranger stranger-fpr]} sign] [stranger-fpr (sign stranger)])
                        "another key's bytes under the recorded key's fingerprint"
                        (fn [{:keys [stranger fpr]} sign] [fpr (sign stranger)])
                        "bytes past the size bound"
                        (fn [{:keys [ssh-key fpr]} sign]
                          [fpr (.getBytes (str (String. ^bytes (sign ssh-key) "UTF-8")
                                               (str/join (repeat 5000 "\n"))) "UTF-8")])}]
    (testing what
      (let [{:keys [root ids creates] :as fx} (store!)
            id (ids :classical)
            eid (creates :classical)
            [fpr bytes] (plant fx #(sshsig-of root id eid % sign/namespace-event))
            name (str eid ".sig." fpr)]
        (put! root id name bytes)
        (let [r (verify fx :classical)]
          (is (not (zero? (:exit r))))
          (is (re-find #"FAIL  .*signed by seb\n" (:out r)) (:out r)))
        (is (= [[name :sidecar/unverified]]
               (map (juxt :name :reason)
                    (admit/refused (admit/judge-alone (admission fx) (batch-of fx :classical))))))))))

(deftest admission_takes_covered_sidecars_only_when_the_caller_copies_a_store
  (let [fx (store!)]
    (testing "a replica that holds nothing takes both"
      (doseq [k [:classical :both]]
        (is (empty? (admit/refused (admit/judge-alone (admission fx) (batch-of fx k)))) (str k))))
    (testing "a connection may not store what nobody can verify"
      (let [empty-store (fstore/file-store (str (:root (h/temp-store!))))]
        (doseq [k [:classical :both]]
          (is (= [:sidecar/unverified]
                 (map :reason (admit/refused (admit/admit (admission fx :store empty-store :store-only true)
                                                          (batch-of fx k)))))
              (str k)))))
    (testing "a stored composite signature supersedes a sidecar that arrives alone"
      (let [{:keys [name] :as sidecar} (first (filter #(str/includes? (:name %) ".sig.")
                                                      (:sidecars (batch-of fx :both))))]
        (io/delete-file (io/file (h/events-dir (:root fx) (get-in fx [:ids :both])) name))
        (is (= [:admitted]
               (map :verdict (:sidecars (admit/admit (admission fx :store-only true :covered-classical? true)
                                                     {:events [] :sidecars [sidecar]})))))))
    (testing "without anchors in the context nothing is anchored"
      (is (= [:sidecar/unverified]
             (map :reason (admit/refused (admit/judge-alone (dissoc (admission fx) :anchors)
                                                            (batch-of fx :classical)))))))))

(deftest signatures_edn_counts_the_anchors_word_and_not_a_superseded_sidecar
  (let [{:keys [root] :as fx} (store!)]
    (spit (io/file root "signatures.edn")
          "{:require #{:ssh-ed25519} :from #inst \"2020-01-01T00:00:00Z\"}")
    (testing "the anchored event meets the policy"
      (let [r (verify fx :classical)]
        (is (zero? (:exit r)) (:out r))
        (is (str/includes? (:out r) "every event meets signatures.edn")))
      (is (empty? (admit/refused (admit/judge-alone (admission fx) (batch-of fx :classical))))))
    (testing "the anchor's word counts, whatever sidecars travel"
      (is (empty? (admit/refused (admit/judge-alone (admission fx)
                                                    (assoc (batch-of fx :classical) :sidecars []))))))
    (testing "a superseded signature does not"
      (let [r (verify fx :both)]
        (is (not (zero? (:exit r))))
        (is (not (str/includes? (:out r) "every event meets signatures.edn"))))
      (is (some #{:signature/missing}
                (map :reason (admit/refused (admit/judge-alone (admission fx) (batch-of fx :both)))))))))

(deftest an_anchored_classical_countersignature_witnesses_nobody
  (let [{:keys [root ids creates ssh-key fpr] :as fx} (store!)
        id (ids :classical)
        eid (creates :classical)]
    (put! root id (str eid ".witness." fpr) (sshsig-of root id eid ssh-key sign/namespace-witness))
    (let [r (verify fx :classical)]
      (is (zero? (:exit r)) (:out r))
      (is (re-find #"note  .*countersignature that is not read" (:out r)) (:out r))
      (is (not (str/includes? (:out r) "witnessed by"))))
    (is (empty? (admit/refused (admit/judge-alone (admission fx) (batch-of fx :classical)))))))

(deftest the_library_and_the_notifier_agree_with_tik_verify
  (let [{:keys [root ids digest]} (store!)
        handle (api/open-store (str root) {:anchor digest})
        summary (fn [k] (let [r (api/verify-ticket handle (ids k))]
                          [(:signature (first (:events r)))
                           (set (map :verdict (:signatures (first (:events r)))))
                           (filterv #(and (= :check (:kind %)) (not (:ok? %))) (:items r))]))]
    (is (= [:verified #{:anchored} []] (summary :classical)))
    (is (= [:verified #{:verified :superseded} []] (summary :both)))
    (is (= :failed (first (summary :failed))))
    (h/with-cli-root root
      #(let [s (fstore/file-store (str root))
             id (parse-uuid (ids :classical))
             evs (store/events s id)]
         (is (= {:ok? true} (store-watch/verify s id evs (map :event/id evs))))))))

(deftest classical_cover_needs_the_recorded_key_and_actor
  (let [{:keys [root ids creates ssh-key fpr digest]} (store!)
        s (fstore/file-store (str root))
        id (ids :classical)
        eid (creates :classical)
        e (first (store/events s (parse-uuid id)))
        sig (sshsig-of root id eid ssh-key sign/namespace-event)
        name (str eid ".sig." fpr)
        anchors (fn [pin] (credit/anchors (credit/context s root {:pin pin :cache? false
                                                                  :registry-events (constantly [])})))
        cover credit/classical-cover]
    (is (= {:digest digest} (cover (anchors digest) e name sig)))
    (is (= {:digest digest} (cover (anchors nil) e name sig)) "without a pin every valid anchor credits")
    (is (nil? (cover (anchors (str/join (repeat 64 "b"))) e name sig)) "not the pinned anchor")
    (is (nil? (cover (anchors digest) (assoc e :event/actor "eve") name sig)) "another actor")
    (is (nil? (cover (anchors digest) e (str eid ".sig.0123456789abcdef") sig)) "another fingerprint")
    (is (nil? (cover (anchors digest) e name (byte-array 5000))) "past the size bound")
    (is (nil? (cover (anchors digest) e name (.getBytes "junk"))) "no signature")
    (is (nil? (cover (anchors digest) e name nil)))
    (let [failed (first (store/events s (parse-uuid (ids :failed))))
          [n b] (first (for [n (store/sidecar-names s (parse-uuid (ids :failed)))]
                         [n (store/read-sidecar s (parse-uuid (ids :failed)) n)]))]
      (is (nil? (cover (anchors digest) failed n b)) "listed failed"))
    (testing "an anchor read from its parsed body covers the same"
      (is (= {:digest "d"}
             (cover [(credit/anchor-view "d" {:anchor/events
                                              {eid {:verdict :verified :actor "seb"
                                                    :key (get-in (first (anchors digest))
                                                                 [:verdicts eid 2])}}})]
                    e name sig))))))
