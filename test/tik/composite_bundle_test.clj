;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.composite-bundle-test
  "The evidence bundle of format version 2 (ADR 0055 point 11): composite
  `.csig.` signatures and the migration anchor travel, and `tik rederive`
  and the bundle's own verify.sh check them, the script with OpenSSL
  alone. verify.sh needs OpenSSL 3.5 or later for ML-DSA-87. Without it a
  bundle nothing else fails ends in `bundle: UNCHECKED` with exit status 3,
  never in a pass, which a shim openssl without ML-DSA shows on any host."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.audit :as audit]
            [tik.bundle :as bundle]
            [tik.cli :as cli]
            [tik.harness :as h]
            [tik.migrate :as migrate]
            [tik.migration-anchor :as anchor]
            [tik.sign :as sign])
  (:import (java.io File)
           (java.nio.file Files OpenOption)
           (java.time Instant)))

(def ^:private repo (System/getProperty "user.dir"))

(def ^:private openssl-has-ml-dsa-87?
  "Whether the host's openssl knows ML-DSA-87, which verify.sh needs."
  (delay (try (boolean (re-find #"(?i)ml-dsa-87"
                                (:out (sh/sh "openssl" "list" "-signature-algorithms"))))
              (catch Exception _ false))))

(def ^:private ^:dynamic *actor*
  "The actor who writes the events of a store and whom its anchor names."
  "seb")

(defn- tik-with!
  "tik with `args` in this JVM against the store at `root`, as *actor* with
  the composite key named `signer`; throws unless it exits 0."
  [signer root & args]
  (let [r (h/with-cli-root root
            #(cli/run-argv (into (mapv str args)
                                 ["--actor" *actor* "--key" (:file (h/composite-key! signer))])))]
    (when-not (zero? (:exit r))
      (throw (ex-info (str "tik " (first args) " failed") r)))
    r))

(defn- tik!
  "tik with `args` against the store at `root`, as *actor* with
  the composite key named seb."
  [root & args]
  (apply tik-with! "seb" root args))

(def ^:private anchored-at (Instant/parse "2026-12-15T10:00:00Z"))

(defn- write-anchor!
  "Write the anchor `body` into `dir` (a store root or a bundle), signed
  with the composite key named `signer`; returns its bytes."
  ^bytes [dir body signer]
  (let [adir (doto (io/file dir anchor/directory) (.mkdirs))
        stem (anchor/file-stem (:anchor/at body))
        bytes (anchor/emit body)
        {:keys [name signature]} (anchor/signed (:file (h/composite-key! signer)) stem bytes)]
    (Files/write (.toPath (io/file adir (anchor/file-name (:anchor/at body)))) bytes
                 ^"[Ljava.nio.file.OpenOption;" (make-array OpenOption 0))
    (Files/write (.toPath (io/file adir name)) ^bytes signature
                 ^"[Ljava.nio.file.OpenOption;" (make-array OpenOption 0))
    bytes))

(defn- store!
  "A store with one support-request ticket, every event signed by *actor*
  with a composite key, its definition published with *actor*'s publisher
  key, its head marked by a witness key, and a migration anchor that
  lists the ticket's newest event as verified for *actor*. Returns {:root :id
  :tgz :anchored :digest}."
  []
  (let [root (h/temp-dir! "tik-composite-bundle")]
    (io/copy (io/file repo "processes" "support-request.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "support-request.edn"))
    (h/grant-composite! root *actor* "seb")
    (spit (io/file root "actors")
          (str (h/composite-actors-line "witness" "witness" ["tik-anchor" "tik-witness"]) "\n"
               (h/composite-actors-line *actor* "publisher" ["tik-process"]) "\n")
          :append true)
    (h/signs-no-definitions! root)
    (tik-with! "publisher" root "process" "sign" "support-request")
    (let [id (str/trim (first (str/split-lines (:out (tik! root "new" "support-request"
                                                           "--title" "composite evidence")))))
          _ (tik! root "set" id "category=:billing" "severity=:low")
          _ (tik-with! "witness" root "witness" id)
          newest (->> (.listFiles (h/events-dir root id))
                      (filter #(str/ends-with? (.getName ^File %) ".edn"))
                      (map #(str/replace (.getName ^File %) #"\.edn$" ""))
                      (remove #(str/includes? (slurp (io/file (h/events-dir root id) (str % ".edn")))
                                              ":event/parents #{}"))
                      sort first)
          bytes (write-anchor! root
                               (anchor/body anchored-at (str/join (repeat 64 "a"))
                                            {newest {:verdict :verified :actor *actor*
                                                     :key "SHA256:AAAA"}
                                             (str "sha256-" (str/join (repeat 64 "0")))
                                             {:verdict :unsigned}})
                               "witness")
          tgz (io/file root "evidence.tgz")]
      (tik! root "bundle" id "--out" (str tgz))
      {:root root :id id :tgz tgz :anchored newest :digest (anchor/digest bytes)})))

(defn- unpacked
  "The bundle of `store` unpacked into a fresh directory."
  ^File [{:keys [tgz]}]
  (let [dir (h/temp-dir! "tik-composite-bundle-dest")]
    (bundle/untar-gz! tgz dir)
    dir))

(defn- events-dir
  "The events directory of the bundle unpacked at `dir`."
  ^File [dir]
  (first (filter #(= "events" (.getName ^File %)) (file-seq (io/file dir "tickets")))))

(defn- csig-of
  "The composite signature sidecar of event `id` in the bundle at `dir`."
  ^File [dir id]
  (first (filter #(str/starts-with? (.getName ^File %) (str id ".csig."))
                 (.listFiles (events-dir dir)))))

(defn- mark-of
  "The witness mark in the bundle at `dir`."
  ^File [dir]
  (first (filter #(str/includes? (.getName ^File %) ".cwitness.")
                 (.listFiles (events-dir dir)))))

(defn- publication-of
  "The composite publication of the definition in the bundle at `dir`."
  ^File [dir]
  (first (filter #(str/includes? (.getName ^File %) ".csig.")
                 (.listFiles (io/file dir "processes" "by-hash")))))

(defn- flip!
  "Flip one bit of the file `f` at byte `i`."
  [^File f i]
  (let [b (Files/readAllBytes (.toPath f))]
    (aset-byte b i (unchecked-byte (bit-xor (aget b i) 1)))
    (Files/write (.toPath f) b ^"[Ljava.nio.file.OpenOption;" (make-array OpenOption 0))))

(defn- rederive
  "The re-derivation of the bundle at `dir`, with the reader's `opts`."
  ([dir] (rederive dir {}))
  ([dir opts] (bundle/read-bundle dir (Instant/now) bundle/default-limits opts)))

(defn- msgs
  "The messages of the checks of `r` that pass, fail or note, by `kind`."
  [r kind]
  (let [pick (case kind :ok #(true? (:ok? %)) :bad #(false? (:ok? %)) :note :note?)]
    (mapv :msg (filter pick (:checks r)))))

(defn- verify-sh-in
  "The bundle's own verify.sh run in `dir` with `args` and the environment
  `env`."
  [env dir & args]
  (apply sh/sh (concat ["sh" "./verify.sh"] args [:dir (str dir) :env env])))

(defn- verify-sh
  "The bundle's own verify.sh run in `dir` with `args`."
  [dir & args]
  (apply verify-sh-in (h/subprocess-env) dir args))

(defn- last-line
  "The last line the run `r` printed."
  [r]
  (last (str/split-lines (:out r))))

(defn- one-of?
  "Whether some string of `xs` matches `re`."
  [re xs]
  (boolean (some #(re-find re %) xs)))

(deftest a_bundle_carries_composite_signatures_and_the_anchor
  (let [store (store!)
        dir (unpacked store)]
    (testing "the manifest declares version 2"
      (is (= 2 (:version (bundle/manifest dir)))))
    (testing "the anchor and its witness signature travel"
      (let [names (set (.list (io/file dir anchor/directory)))]
        (is (contains? names (anchor/file-name anchored-at)))
        (is (some #(str/includes? % ".csig.") names))))
    (testing "the head's witness mark and the definition's publication travel"
      (is (mark-of dir))
      (is (publication-of dir)))
    (testing "every event carries its composite signature"
      (is (every? #(csig-of dir (str/replace (.getName ^File %) #"\.edn$" ""))
                  (filter #(str/ends-with? (.getName ^File %) ".edn")
                          (.listFiles (events-dir dir))))))
    (testing "re-derivation verifies each as its event's actor"
      (let [r (rederive dir)]
        (is (:verified? r) (pr-str (msgs r :bad)))
        (is (one-of? #"verifies as seb \(composite\)" (msgs r :ok)))
        (is (one-of? #"verifies as the witness witness" (msgs r :ok)))
        (is (one-of? #"witnessed by witness at .* with a composite key" (msgs r :ok)))
        (is (one-of? #"is unpinned" (msgs r :note)))
        (is (one-of? #"event\(s\) carry a composite signature by their own actor" (msgs r :note)))
        (is (not (one-of? #"credits them nothing" (msgs r :note))))))))

(deftest rederive_fails_every_broken_composite_signature
  (let [store (store!)]
    (testing "a flipped byte"
      (let [dir (unpacked store)]
        (flip! (csig-of dir (:anchored store)) 10)
        (let [r (rederive dir)]
          (is (not (:verified? r)))
          (is (one-of? #"does not verify as its event's actor \(seb\) under the key it names"
                       (msgs r :bad))))))
    (testing "a key actors registers for another actor"
      (let [dir (unpacked store)
            f (io/file dir "actors")]
        (spit f (str/replace (slurp f) #"(?m)^seb namespaces" "eve namespaces"))
        (let [r (rederive dir)]
          (is (not (:verified? r)))
          (is (one-of? #"registers for another actor" (msgs r :bad))))))
    (testing "a key actors does not register"
      (let [dir (unpacked store)
            f (io/file dir "actors")]
        (spit f (str/join "\n" (remove #(str/starts-with? % "seb ") (str/split-lines (slurp f)))))
        (let [r (rederive dir)]
          (is (not (:verified? r)))
          (is (one-of? #"names a key actors does not register" (msgs r :bad))))))))

(deftest the_anchor_covers_what_it_lists_and_only_when_a_witness_signed_it
  (let [store (store!)
        stem (anchor/file-stem anchored-at)
        stripped (fn []
                   (let [dir (unpacked store)]
                     (io/delete-file (csig-of dir (:anchored store)))
                     dir))]
    (testing "an event without a composite signature is covered by the anchor"
      (let [r (rederive (stripped))]
        (is (:verified? r) (pr-str (msgs r :bad)))
        (is (one-of? #"1 event\(s\) are covered by the migration anchor" (msgs r :note)))))
    (testing "pinned by its digest"
      (let [r (rederive (stripped) {:anchor (:digest store)})]
        (is (:verified? r) (pr-str (msgs r :bad)))
        (is (one-of? #"the anchor you pinned" (msgs r :ok)))
        (is (one-of? #"covered by the migration anchor" (msgs r :note)))))
    (testing "a pin the bundle does not carry fails, and the anchor credits nothing"
      (let [r (rederive (stripped) {:anchor (str/join (repeat 64 "b"))})]
        (is (not (:verified? r)))
        (is (one-of? #"you pinned the anchor" (msgs r :bad)))
        (is (one-of? #"1 event\(s\) carry no composite signature" (msgs r :note)))))
    (testing "an anchor signed by an actor key"
      (let [dir (stripped)]
        (doseq [^File f (.listFiles (io/file dir anchor/directory))
                :when (str/includes? (.getName f) ".csig.")]
          (io/delete-file f))
        (let [body (anchor/read-anchor stem (Files/readAllBytes
                                             (.toPath (io/file dir anchor/directory
                                                               (anchor/file-name anchored-at)))))]
          (write-anchor! dir (:body body) "seb"))
        (let [r (rederive dir)]
          (is (not (:verified? r)))
          (is (one-of? #"does not grant tik-anchor as a witness key" (msgs r :bad)))
          (is (one-of? #"credits them nothing" (msgs r :note))))))
    (testing "a witness key that may also sign events"
      (let [dir (stripped)
            f (io/file dir "actors")]
        (spit f (str/replace (slurp f) "namespaces=\"tik-anchor,tik-witness\""
                             "namespaces=\"tik-anchor,tik-event,tik-witness\""))
        (let [r (rederive dir)]
          (is (not (:verified? r)))
          (is (one-of? #"does not grant tik-anchor as a witness key" (msgs r :bad))))))
    (testing "an altered anchor"
      (let [dir (stripped)
            f (io/file dir anchor/directory (anchor/file-name anchored-at))]
        (spit f (str/replace (slurp f) "SHA256:AAAA" "SHA256:AAAB"))
        (let [r (rederive dir)]
          (is (not (:verified? r)))
          (is (one-of? #"does not verify under the key it names" (msgs r :bad))))))
    (testing "an anchor under another instant's name"
      (let [dir (stripped)]
        (doseq [^File f (.listFiles (io/file dir anchor/directory))]
          (.renameTo f (io/file (.getParentFile f)
                                (str/replace (.getName f) stem "2026-12-16T10:00:00Z"))))
        (let [r (rederive dir)]
          (is (not (:verified? r)))
          (is (one-of? #"is named 2026-12-16T10:00:00Z but made at" (msgs r :bad))))))))

(deftest a_reader_declines_a_version_it_does_not_know
  (let [dir (unpacked (store!))]
    (spit (io/file dir bundle/manifest-name) "{:bundle/format \"tik-evidence-bundle\" :bundle/version 3}\n")
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"declares \"tik-evidence-bundle\" version 3"
                          (rederive dir)))))

(deftest verify_sh_checks_composite_signatures_with_openssl
  (let [store (store!)]
    (if-not @openssl-has-ml-dsa-87?
      (testing "without ML-DSA-87 in openssl, an honest bundle is unchecked"
        (let [r (verify-sh (unpacked store))]
          (is (= 3 (:exit r)) (:out r))
          (is (= "bundle: UNCHECKED" (last-line r)))))
      (do
        (testing "honest bytes pass, and agree with rederive"
          (let [dir (unpacked store)
                r (verify-sh dir)]
            (is (zero? (:exit r)) (:out r))
            (is (re-find #"verifies as seb \(composite\)" (:out r)))
            (is (re-find #"verifies as the witness witness" (:out r)))
            (is (re-find #"witnessed by witness at .* with a composite key" (:out r)))
            (is (re-find #"publishes the definition as seb \(composite\)" (:out r)))
            (is (re-find #"is unpinned" (:out r)))))
        (doseq [[half at] [["ML-DSA-87" (constantly 10)]
                           ["ECDSA P-384" #(- (.length ^File %) 5)]]]
          (testing (str "a flipped byte in the " half " half fails")
            (let [dir (unpacked store)
                  sig (csig-of dir (:anchored store))]
              (flip! sig (at sig))
              (let [r (verify-sh dir)]
                (is (= 1 (:exit r)))
                (is (re-find #"does not verify as its event's actor \(seb\)" (:out r)) (:out r))))))
        (testing "a key registered for another actor fails"
          (let [dir (unpacked store)
                f (io/file dir "actors")]
            (spit f (str/replace (slurp f) #"(?m)^seb namespaces" "eve namespaces"))
            (let [r (verify-sh dir)]
              (is (= 1 (:exit r)))
              (is (re-find #"registers for another actor" (:out r)) (:out r)))))
        (testing "the anchor covers an event without a composite signature"
          (let [dir (unpacked store)]
            (io/delete-file (csig-of dir (:anchored store)))
            (let [r (verify-sh dir)]
              (is (zero? (:exit r)) (:out r))
              (is (re-find #"1 event\(s\) are covered by the migration anchor" (:out r)) (:out r)))
            (let [r (verify-sh dir "--expect-anchor" (str "sha256-" (:digest store)))]
              (is (zero? (:exit r)) (:out r))
              (is (re-find #"the anchor you pinned" (:out r))))
            (let [r (verify-sh dir "--expect-anchor" (str/join (repeat 64 "b")))]
              (is (= 1 (:exit r)))
              (is (re-find #"you pinned the anchor" (:out r)))
              (is (re-find #"credits them nothing" (:out r))))))
        (testing "a witness key that may also sign events fails the anchor"
          (let [dir (unpacked store)
                f (io/file dir "actors")]
            (spit f (str/replace (slurp f) "namespaces=\"tik-anchor,tik-witness\""
                                 "namespaces=\"tik-anchor,tik-event,tik-witness\""))
            (let [r (verify-sh dir)]
              (is (= 1 (:exit r)))
              (is (re-find #"does not grant tik-anchor as a witness key" (:out r)) (:out r)))))
        (testing "a redated witness mark fails"
          (let [dir (unpacked store)
                f (mark-of dir)]
            (spit f (str/replace (slurp f) #"#inst \"[^\"]*\"" "#inst \"2020-01-01T00:00:00Z\""))
            (let [r (verify-sh dir)]
              (is (= 1 (:exit r)))
              (is (re-find #"cwitness\.[0-9a-f]{64} does not verify under the key it names" (:out r)) (:out r)))))
        (testing "a mark renamed off its head fails"
          (let [dir (unpacked store)
                f (mark-of dir)]
            (.renameTo f (io/file (.getParentFile f) (str/replace (.getName f) #"^sha256-[0-9a-f]{64}" (str "sha256-" (str/join (repeat 64 "1"))))))
            (let [r (verify-sh dir)]
              (is (= 1 (:exit r)))
              (is (re-find #"is not a witness mark over this head" (:out r)) (:out r)))))
        (testing "a definition publication that does not verify fails"
          (let [dir (unpacked store)
                f (publication-of dir)]
            (flip! f (- (.length f) 5))
            (let [r (verify-sh dir)]
              (is (= 1 (:exit r)))
              (is (re-find #"by-hash/.*\.csig\.[0-9a-f]{64} does not verify under the key it names" (:out r)) (:out r)))))
        (testing "an altered anchor fails"
          (let [dir (unpacked store)
                f (io/file dir anchor/directory (anchor/file-name anchored-at))]
            (spit f (str/replace (slurp f) "SHA256:AAAA" "SHA256:AAAB"))
            (let [r (verify-sh dir)]
              (is (= 1 (:exit r)))
              (is (re-find #"does not verify under the key it names" (:out r)) (:out r)))))))))

(deftest verify_sh_leaves_unchecked_what_openssl_cannot_check
  (let [store (store!)
        {:keys [env version ^File pkeyutl]} (h/openssl-without-ml-dsa-env)
        run (partial verify-sh-in env)
        message #"(?m)^UNCHECKED  \d+ signature\(s\) need OpenSSL 3\.5 or later"]
    (testing "an honest bundle ends unchecked, with one message"
      (let [r (run (unpacked store))]
        (is (= 3 (:exit r)) (:out r))
        (is (= "bundle: UNCHECKED" (last-line r)))
        (is (= 1 (count (re-seq #"need OpenSSL 3\.5" (:out r)))) (:out r))
        (is (str/includes? (:out r) "UNCHECKED  6 signature(s)") (:out r))
        (doseq [kind ["1 anchor signature" "1 definition publication"
                      "3 event signature" "1 witness mark"]]
          (is (str/includes? (:out r) kind) (:out r)))
        (is (str/includes? (:out r) (str "/openssl (" version ")")) (:out r))
        (is (str/includes? (:out r) "3 event(s) are covered only by signatures left unchecked") (:out r))
        (is (not (re-find #"(?m)^FAIL" (:out r))) (:out r))
        (is (not (str/includes? (:out r) "carry no composite signature")) (:out r))
        (is (not (str/includes? (:out r) "bundle: PASS")))
        (is (not (.exists pkeyutl)) "no ML-DSA check is attempted")))
    (doseq [[why tamper! args expected]
            [["a flipped event byte"
              #(let [f (io/file (events-dir %) (str (:anchored store) ".edn"))]
                 (flip! f (quot (.length f) 2)))
              [] #"bytes do not match their name"]
             ["a flipped byte in the ECDSA P-384 half"
              #(let [f (csig-of % (:anchored store))] (flip! f (- (.length f) 5)))
              [] #"does not verify as its event's actor \(seb\)"]
             ["a flipped byte in the ECDSA half of the anchor's signature"
              #(let [^File f (first (filter (fn [^File f] (str/includes? (.getName f) ".csig."))
                                            (.listFiles (io/file % anchor/directory))))]
                 (flip! f (- (.length f) 5)))
              ["--expect-anchor" (:digest store)] #"no anchor in this bundle with that digest verifies"]
             ["a key registered for another actor"
              #(let [f (io/file % "actors")]
                 (spit f (str/replace (slurp f) #"(?m)^seb namespaces" "eve namespaces")))
              [] #"registers for another actor"]
             ["a key actors does not register"
              #(let [f (io/file % "actors")]
                 (spit f (str (str/join "\n" (remove (fn [l] (str/starts-with? l "seb "))
                                                     (str/split-lines (slurp f)))) "\n")))
              [] #"names a key actors does not register"]
             ["a pin the bundle does not carry" identity
              ["--expect-anchor" (str/join (repeat 64 "b"))] #"you pinned the anchor"]]]
      (testing (str why " still fails, and the message still shows")
        (let [dir (unpacked store)
              _ (tamper! dir)
              r (apply run dir args)]
          (is (= 1 (:exit r)) (:out r))
          (is (= "bundle: FAIL" (last-line r)))
          (is (re-find expected (:out r)) (:out r))
          (is (re-find message (:out r)) (:out r)))))
    (testing "a flipped byte in the ML-DSA-87 half stays unchecked, never ok"
      (let [dir (unpacked store)
            sig (csig-of dir (:anchored store))
            _ (flip! sig 10)
            r (run dir)]
        (is (= 3 (:exit r)) (:out r))
        (is (not (str/includes? (:out r) (str "ok    " (.getName sig)))) (:out r))))
    (testing "the anchor you pinned is a note"
      (let [r (run (unpacked store) "--expect-anchor" (:digest store))]
        (is (= 3 (:exit r)) (:out r))
        (is (re-find #"(?m)^note  the anchor you pinned .* left unchecked$" (:out r)) (:out r))))
    (testing "an event only the unchecked anchor lists is covered by nothing checked"
      (let [dir (unpacked store)
            _ (io/delete-file (csig-of dir (:anchored store)))
            r (run dir)]
        (is (= 3 (:exit r)) (:out r))
        (is (str/includes? (:out r) "3 event(s) are covered only by signatures left unchecked") (:out r))))))

(deftest verify_sh_without_openssl_leaves_signatures_unchecked
  (let [store (store!)
        r (verify-sh-in (h/path-without-env "openssl") (unpacked store))]
    (is (= 3 (:exit r)) (:out r))
    (is (= "bundle: UNCHECKED" (last-line r)))
    (is (str/includes? (:out r) "There is no openssl on PATH.") (:out r))
    (is (not (re-find #"(?m)^FAIL" (:out r))) (:out r))))

(deftest verify_sh_asks_openssl_once_what_it_knows
  (is (= 1 (count (re-seq #"openssl list" audit/bundle-verify-sh)))))

(deftest verify_sh_refuses_a_pin_that_is_no_digest
  (let [dir (unpacked (store!))]
    (doseq [pin ["abc" (str/join (repeat 64 "G"))]]
      (let [r (verify-sh dir "--expect-anchor" pin)]
        (is (= 2 (:exit r)))
        (is (re-find #"full SHA-256" (:out r)))))))

(defn- classical-store!
  "A migrated store without ssh-ed25519 lines and a bundle of each of its
  two tickets: :classical, whose create carries seb's `.sig.` alone and is
  listed verified in the anchor, and :both, whose create carries seb's
  composite signature beside the `.sig.`. {:tgz {k file} :digest}."
  []
  (let [root (h/temp-dir! "tik-classical-bundle")
        ssh-key (str (io/file (h/temp-dir! "tik-classical-bundle-ssh") "seb"))
        fpr (sign/fingerprint (h/keygen! ssh-key))
        new! #(str/trim (first (str/split-lines (:out (tik! root "new" "support-request" "--title" %)))))]
    (io/copy (io/file repo "processes" "support-request.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "support-request.edn"))
    (h/grant-composite! root "seb" "seb")
    (spit (io/file root "actors")
          (str (h/composite-actors-line "witness" "witness" ["tik-anchor" "tik-witness"]) "\n")
          :append true)
    (h/signs-no-definitions! root)
    (let [ids {:classical (new! "classical") :both (new! "both")}
          creates (update-vals ids (fn [id]
                                     (some #(second (re-matches #"(sha256-[0-9a-f]{64})\.edn" (.getName ^File %)))
                                           (.listFiles (h/events-dir root id)))))]
      (doseq [k [:classical :both]
              :let [dir (h/events-dir root (ids k))
                    eid (creates k)]]
        (io/copy (sign/sign-bytes ssh-key (Files/readAllBytes (.toPath (io/file dir (str eid ".edn")))))
                 (io/file dir (str eid ".sig." fpr))))
      (doseq [^File f (.listFiles (h/events-dir root (ids :classical)))
              :when (str/includes? (.getName f) ".csig.")]
        (io/delete-file f))
      (let [key (migrate/ssh-key-fingerprint
                 (Files/readAllBytes (.toPath (io/file (h/events-dir root (ids :classical))
                                                       (str (creates :classical) ".sig." fpr)))))
            bytes (write-anchor! root
                                 (anchor/body anchored-at (str/join (repeat 64 "a"))
                                              {(creates :classical)
                                               {:verdict :verified :actor "seb" :key key}})
                                 "witness")]
        {:digest (anchor/digest bytes)
         :tgz (into {} (for [[k id] ids
                             :let [tgz (io/file root (str (name k) ".tgz"))]]
                         (do (tik! root "bundle" id "--out" (str tgz)) [k tgz])))}))))

(deftest a_bundle_leaves_an_anchored_classical_signature_unread
  (let [{:keys [tgz digest]} (classical-store!)
        dir #(unpacked {:tgz (tgz %)})]
    (testing "re-derivation credits by the anchor"
      (let [r (rederive (dir :classical) {:anchor digest})]
        (is (:verified? r) (pr-str (msgs r :bad)))
        (is (one-of? #"\.sig\..* is credited by the migration anchor as seb \(not read\)" (msgs r :ok)))))
    (testing "a verifying composite signature supersedes"
      (let [r (rederive (dir :both) {:anchor digest})]
        (is (:verified? r) (pr-str (msgs r :bad)))
        (is (one-of? #"is superseded by the composite signature of seb" (msgs r :ok)))))
    (testing "a key the bundle's actors names for somebody else is not superseded"
      (let [d (dir :both)
            mkey (io/file d "id_mallory")
            mpub (h/keygen! mkey)
            ^File sig (first (filter #(str/includes? (.getName ^File %) ".sig.") (.listFiles (events-dir d))))
            event (io/file (str/replace (str sig) #"\.sig\..*$" ".edn"))
            forged (io/file (str/replace (str sig) #"[0-9a-f]{16}$" (sign/fingerprint mpub)))]
        (io/delete-file sig)
        (io/copy (sign/sign-bytes mkey (Files/readAllBytes (.toPath event))) forged)
        (is (one-of? #"is superseded by" (msgs (rederive d {:anchor digest}) :ok)))
        (spit (io/file d "actors") (str (sign/allowed-signers-line "mallory" mpub) "\n") :append true)
        (is (one-of? #"\.sig\..* does not verify as its event's actor \(seb\)"
                     (msgs (rederive d {:anchor digest}) :bad)))))
    (testing "without the anchor's credit the same signature fails"
      (let [r (rederive (dir :classical) {:anchor (str/join (repeat 64 "b"))})]
        (is (one-of? #"\.sig\..* does not verify as its event's actor \(seb\)" (msgs r :bad)))))
    (testing "signatures.edn counts the anchor's word and not a superseded signature"
      (let [policy "{:require #{:ssh-ed25519} :from #inst \"2020-01-01T00:00:00Z\"}"
            with-policy (fn [k] (doto (dir k) (#(spit (io/file % "signatures.edn") policy))))]
        (is (one-of? #"every event meets signatures.edn"
                     (msgs (rederive (with-policy :classical) {:anchor digest}) :ok)))
        (is (not (one-of? #"every event meets signatures.edn"
                          (msgs (rederive (with-policy :both) {:anchor digest}) :ok))))))
    (testing "verify.sh without ML-DSA leaves both to the signatures it left unchecked"
      (doseq [k [:classical :both]
              :let [r (verify-sh-in (:env (h/openssl-without-ml-dsa-env)) (dir k) "--expect-anchor" digest)]]
        (is (= 3 (:exit r)) (:out r))
        (is (re-find #"(?m)^note  \S+\.sig\.\S+ .*left unchecked" (:out r)) (:out r))))
    (when @openssl-has-ml-dsa-87?
      (testing "verify.sh agrees"
        (let [r (verify-sh (dir :classical) "--expect-anchor" digest)]
          (is (zero? (:exit r)) (:out r))
          (is (re-find #"credited by the migration anchor as seb \(not read\)" (:out r)) (:out r)))
        (let [r (verify-sh (dir :both) "--expect-anchor" digest)]
          (is (zero? (:exit r)) (:out r))
          (is (re-find #"superseded by its composite signature" (:out r)) (:out r)))
        (let [d (dir :classical)
              ^File sig (first (filter #(str/includes? (.getName ^File %) ".sig.") (.listFiles (events-dir d))))]
          (.renameTo sig (io/file (.getParentFile sig)
                                  (str/replace (.getName sig) #"[0-9a-f]{16}$" "0123456789abcdef")))
          (let [r (verify-sh d "--expect-anchor" digest)]
            (is (= 1 (:exit r)) "a name the anchor's key does not carry")))))))

(deftest a_spiffe_actor_passes_every_reader
  (let [actor "spiffe://metio.business/agent/worker"
        store (binding [*actor* actor] (store!))
        as-actor (re-pattern (str "verifies as " actor " \\(composite\\)"))
        bad-anchor #"is not a migration anchor of format 1"
        anchor-file #(io/file % anchor/directory (anchor/file-name anchored-at))
        without-ml-dsa (:env (h/openssl-without-ml-dsa-env))]
    (testing "tik verify"
      (let [r (h/with-cli-root (:root store) #(cli/run-argv ["verify"]))]
        (is (zero? (:exit r)) (str (:out r) (:err r)))))
    (testing "the re-derivation credits the signatures and reads the anchor"
      (let [r (rederive (unpacked store))]
        (is (:verified? r) (pr-str (msgs r :bad)))
        (is (one-of? as-actor (msgs r :ok)))
        (is (one-of? #"is unpinned" (msgs r :note)))))
    (testing "verify.sh reads the actors line and the anchor without ML-DSA"
      (let [r (verify-sh-in without-ml-dsa (unpacked store))]
        (is (= 3 (:exit r)) (:out r))
        (is (not (re-find #"(?m)^FAIL" (:out r))) (:out r))))
    (when @openssl-has-ml-dsa-87?
      (testing "verify.sh with ML-DSA credits the signatures"
        (let [r (verify-sh (unpacked store))]
          (is (zero? (:exit r)) (:out r))
          (is (re-find as-actor (:out r)) (:out r))))
      (testing "verify.sh counts an event only the anchor covers"
        (let [dir (unpacked store)]
          (io/delete-file (csig-of dir (:anchored store)))
          (let [r (verify-sh dir)]
            (is (zero? (:exit r)) (:out r))
            (is (re-find #"1 event\(s\) are covered by the migration anchor" (:out r))
                (:out r))))))
    (doseq [other ["spiffe://td/../x" "spiffe://metio.business" " seb" "{:actor " "a b"
                   "seb\u0000x" "spiffe://td/a\u0000"]]
      (testing (str "an anchor naming " (pr-str other) " is refused by both readers")
        (let [dir (unpacked store)
              f (anchor-file dir)]
          (spit f (str/replace (slurp f) (pr-str actor) (pr-str other)))
          (is (one-of? bad-anchor (msgs (rederive dir) :bad)))
          (let [r (verify-sh-in without-ml-dsa dir)]
            (is (= 1 (:exit r)) (:out r))
            (is (re-find bad-anchor (:out r)) (:out r))))))))
