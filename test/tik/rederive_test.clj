;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.rederive-test
  "The evidence-bundle format and re-derivation from one: that a bundle
  declares its version, that re-deriving it reaches the same stages the
  producing store did, that tampering is caught, and that everything
  reached through an untrusted archive — the paths inside it, the
  definition it pins, the URL a service is asked to fetch — is refused
  rather than trusted."
  (:require [briko.clock.fake :as clock-fake]
            [briko.http.fake :as fake]
            [briko.lru :as lru]
            [briko.net.fake :as net-fake]
            [briko.ssh-sign]
            [briko.sshsig]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.badge :as badge]
            [tik.bundle :as bundle]
            [tik.canonical :as canonical]
            [tik.cli]
            [tik.harness :as h]
            [tik.rederive :as rederive]
            [tik.rederive-service :as service]
            [tik.sign])
  (:import (java.io File)
           (java.nio.file Files)
           (java.time Instant)
           (java.util.zip GZIPOutputStream)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- signed-store-on!
  "A store with one signed ticket on `process`, whose definition is the
  text `definition`, and the facts in `sets`."
  [process definition sets]
  (let [root (h/temp-dir! "tik-rederive")
        key (io/file root "id_test")
        _ (h/keygen! key {:comment "k"})
        env {"TIK_KEY" (h/test-key)}
        run (fn [& args] (apply h/tik! {:root root :actor "seb" :env env} args))
        _ (spit (io/file (doto (io/file root "processes") (.mkdirs))
                         (str (name process) ".edn"))
                definition)
        _ (run "actor" "add" "seb" (str key ".pub"))
        _ (h/grant-composite! root "seb")
        _ (h/signs-no-definitions! root)
        ;; the definitions ship their roles empty — who is in one lives in
        ;; the store's register, so a store that means to reach a signature
        ;; stage has to say who is in the role
        _ (spit (io/file root "roles.edn")
                (pr-str (zipmap [:triager :billing :maintainer] (repeat {:members ["seb"]}))))
        id (str/trim (:out (run "new" (name process) "--title" "bundled")))]
    (when (seq sets) (apply run "set" id sets))
    {:root root :id id :run run :key key :env env}))

(defn- signed-store!
  "A store with one signed ticket on the shipped definition of
  `process`, and the facts in `sets`."
  [process & sets]
  (signed-store-on! process
                    (slurp (io/file repo "processes" (str (name process) ".edn")))
                    sets))

(defn- as-actor
  "A runner for a second actor in the same store, signing with a
  composite key of its own and sharing seb's OpenSSH key — so a test can
  vary WHO asserted a fact without the signature failing to verify as its
  event's author."
  [{:keys [root env key]} actor]
  (h/tik! {:root root :actor "seb" :env env} "actor" "add" actor (str key ".pub"))
  (h/grant-composite! root actor actor)
  (let [env (assoc env "TIK_KEY" (:file (h/composite-key! actor)))]
    (fn [& args] (apply h/tik! {:root root :actor actor :env env} args))))

(defn- bundle!
  "The evidence bundle of the store's ticket, written to evidence.tgz in
  its root, once every event also carries its SSHSIG signature."
  [{:keys [root id run key]}]
  (h/sshsig! root id key)
  (let [out (io/file root "evidence.tgz")]
    (run "bundle" id "--out" (str out))
    out))

(deftest a_bundle_declares_the_format_it_follows
  (let [store (signed-store! :support-request "category=:billing" "severity=:low")
        tgz (bundle! store)
        dest (h/temp-dir! "tik-rederive-dest")]
    (bundle/untar-gz! tgz dest)
    (testing "the manifest names the format and version, and nothing derivable"
      (let [m (canonical/parse (slurp (io/file dest bundle/manifest-name)))]
        (is (= bundle/format-name (:bundle/format m)))
        (is (= bundle/format-version (:bundle/version m)))
        (is (= #{:bundle/format :bundle/version} (set (keys m)))
            "a manifest that declared the ticket, head or stage would be
             asking a reader to believe the producer over the files")))
    (testing "and a bundle without one reads as the version-1 baseline"
      (.delete (io/file dest bundle/manifest-name))
      (is (= {:format bundle/format-name :version 1 :declared? false}
             (bundle/manifest dest))))))

(deftest re_deriving_a_bundle_reaches_what_the_store_reached
  (let [store (signed-store! :support-request "category=:billing" "severity=:low")
        tgz (bundle! store)
        r (bundle/read-bundle tgz)]
    (is (:verified? r) (pr-str (remove :ok? (:checks r))))
    (is (= (str (:id store)) (str (:ticket r))))
    (is (contains? (:reached r) ":triaged")
        (str "the store derives :triaged from these facts, so a bundle of it"
             " must too — " (pr-str (:reached r))))
    (testing "the definition that judged it travels and is named"
      (is (= :support-request (:process r)))
      (is (str/starts-with? (:process-hash r) "sha256-")))
    (testing "every reached stage reports the guards that granted it"
      (let [triaged (first (filter #(= :triaged (:stage %)) (:stages r)))]
        (is (:holds-now? triaged))
        (is (every? :satisfied? (:guards triaged)))))
    (testing "and the badge names the derivation, never a grade"
      (let [svg (badge/svg r)]
        (is (str/includes? svg ":triaged"))
        (is (str/includes? svg "support-request@"))
        (is (not (re-find #"(?i)compliant|passing|approved" svg)))))))

(deftest a_derivation_is_a_function_of_the_instant_it_is_asked_for
  ;; the property that makes re-deriving worth more than recording: a
  ;; freshness window is satisfied by evidence that is fresh and
  ;; unsatisfied by the same bytes later
  (let [store (signed-store! :support-request)
        tgz (bundle! store)
        now (Instant/now)
        soon (bundle/read-bundle tgz now)
        later (bundle/read-bundle tgz (.plusSeconds now (* 400 24 3600)))]
    (is (= (:digest soon) (:digest later)) "same bytes")
    (is (not (contains? (:reached soon) ":escalated")))
    (is (contains? (:reached later) ":escalated")
        (str "an untriaged request escalates once 48 hours pass, so the same"
             " evidence derives differently a year on — "
             (pr-str (:reached later))))))

(deftest tampering_is_caught_and_nothing_derived_from_it_is_offered
  (let [store (signed-store! :support-request "category=:billing" "severity=:low")
        tgz (bundle! store)
        dest (h/temp-dir! "tik-rederive-tamper")]
    (bundle/untar-gz! tgz dest)
    (let [^File f (->> (file-seq (io/file dest "tickets"))
                       (filter #(str/ends-with? (str %) ".edn"))
                       sort first)
          bytes (Files/readAllBytes (.toPath f))]
      (aset-byte bytes 10 (unchecked-byte (bit-xor (aget ^bytes bytes 10) 1)))
      (Files/write (.toPath f) ^bytes bytes
                   ^"[Ljava.nio.file.OpenOption;"
                   (make-array java.nio.file.OpenOption 0)))
    (let [r (bundle/read-bundle dest)]
      (is (not (:verified? r)))
      (is (some #(re-find #"does not hash to its name" (:msg %))
                (remove :ok? (:checks r))))
      (is (= "unverified" (badge/headline r))
          "the badge says so rather than showing a stage")
      (is (str/includes? (badge/page r {}) "does not verify")))))

(deftest the_role_register_travels_because_derivation_reads_it
  ;; `:signed-by` resolves a role through the store's register, which
  ;; overrides the members a definition declares. A bundle without it
  ;; re-derives under different membership than the store it came from —
  ;; exactly the drift evidence exists to rule out.
  (let [store (signed-store! :support-request)
        ;; the definition declares no triager, so a fact from ci gates
        ;; :triaged on the REGISTER and nothing else
        ci (as-actor store "ci")
        _ (ci "set" (:id store) "category=:billing" "severity=:low")
        _ (spit (io/file (:root store) "roles.edn")
                (pr-str (zipmap [:triager :billing :maintainer]
                                [{:members ["ci" "seb"]} {:members ["seb"]} {:members ["seb"]}])))
        tgz (bundle! store)
        dest (h/temp-dir! "tik-rederive-roles")]
    (bundle/untar-gz! tgz dest)
    (is (.isFile (io/file dest "roles.edn"))
        "the register travels with the bundle")
    (is (contains? (:reached (bundle/read-bundle dest)) ":triaged"))
    (testing "and without it the stage its signature gates is not reached"
      (.delete (io/file dest "roles.edn"))
      (is (not (contains? (:reached (bundle/read-bundle dest)) ":triaged"))
          "so shipping it is what keeps the two derivations equal"))))

;; ------------------------------------------- a register that is present

(defn- departed-triager-store!
  "A store whose support-request definition declares ci a triager and
  whose register leaves ci out of that role, with ci's category and
  severity on the ticket. The intact register denies :triaged; the
  definition's members alone would grant it."
  []
  (let [shipped (slurp (io/file repo "processes" "support-request.edn"))
        definition (str/replace shipped "{:triager {:members []}"
                                "{:triager {:members [\"ci\"]}")
        _ (assert (not= shipped definition) "the definition names ci a triager")
        store (signed-store-on! :support-request definition [])
        ci (as-actor store "ci")]
    (ci "set" (:id store) "category=:billing" "severity=:low")
    store))

(def ^:private broken-registers
  "Ways a bundle's roles.edn can be present without being a register."
  {"EDN that does not parse" #(spit % "{:triager {:members [\"ci\"]")
   "EDN that is not a register" #(spit % "{:triager [\"ci\"]}")
   "an empty file" #(spit % "")
   "a directory" #(do (io/delete-file %) (.mkdirs ^File %))})

(defn- unpacked!
  "The bundle `tgz` unpacked into a fresh directory, with `alter!`
  applied to its roles.edn."
  ^File [tgz alter!]
  (let [dest (h/temp-dir! "tik-rederive-register")]
    (bundle/untar-gz! tgz dest)
    (alter! (io/file dest "roles.edn"))
    dest))

(defn- repacked
  "`dir` as a gzipped tar, the way `tik bundle` writes one."
  ^File [^File dir]
  (let [f (h/temp-file! "tik-repacked" ".tgz")]
    (sh/sh "tar" "czf" (str f) "-C" (str dir) ".")
    f))

(defn- refusal
  "The message `read-bundle` refuses `src` with, or nil when it reads it."
  [src]
  (try (bundle/read-bundle src) nil
       (catch clojure.lang.ExceptionInfo e
         (when (= :bundle/malformed (:reason (ex-data e))) (ex-message e)))))

(deftest a_present_register_that_does_not_read_is_refused
  (let [tgz (bundle! (departed-triager-store!))]
    (doseq [[how alter!] broken-registers]
      (testing how
        (let [msg (refusal (unpacked! tgz alter!))]
          (is (some? msg) "the bundle is refused rather than re-derived")
          (is (str/includes? (str msg) "roles.edn") msg))))
    (testing "a register that reads is used"
      (is (nil? (refusal (unpacked! tgz identity)))))
    (testing "an absent register leaves the definition's members standing"
      (let [r (bundle/read-bundle (unpacked! tgz io/delete-file))]
        (is (:verified? r))
        (is (contains? (:reached r) ":triaged")
            "absent means the store keeps no register (ADR 0025)")))))

(deftest a_corrupted_register_cannot_grant_what_the_intact_one_denies
  (let [tgz (bundle! (departed-triager-store!))
        intact (bundle/read-bundle tgz)]
    (is (:verified? intact) (pr-str (remove :ok? (:checks intact))))
    (is (not (contains? (:reached intact) ":triaged"))
        "the register leaves ci out of :triager, so ci's facts grant nothing")
    (doseq [[how alter!] broken-registers
            :let [dir (unpacked! tgz alter!)
                  run (fn [src] (tik.cli/run-argv ["rederive" (str src)
                                                   "--expect-stage" ":triaged"]))]]
      (testing (str how ", through the library")
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"roles\.edn"
                              (bundle/read-bundle dir))))
      (testing (str how ", through the CLI over a directory")
        (let [r (run dir)]
          (is (= 1 (:exit r)))
          (is (not (str/includes? (:out r) "stage :triaged is reached")) (:out r))
          (is (str/includes? (:err r) "roles.edn") (:err r))))
      (when-not (= "a directory" how)
        (testing (str how ", through the CLI over an archive")
          (let [r (run (repacked dir))]
            (is (= 1 (:exit r)))
            (is (str/includes? (:err r) "roles.edn") (:err r))))))))

(deftest the_cli_answers_each_register_state
  (let [tgz (bundle! (departed-triager-store!))
        run (fn [src & args] (tik.cli/run-argv (into ["rederive" (str src)] args)))]
    (testing "a register that reads: verified, and the stage it denies is unmet"
      (is (zero? (:exit (run tgz))))
      (is (= 1 (:exit (run tgz "--expect-stage" ":triaged")))))
    (testing "an absent register: verified under the definition's members"
      (let [dir (unpacked! tgz io/delete-file)]
        (is (zero? (:exit (run dir "--expect-stage" ":triaged"))))))
    (testing "malformed EDN"
      (let [r (run (repacked (unpacked! tgz (get broken-registers "EDN that does not parse"))))]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "not a readable evidence bundle"))
        (is (str/includes? (:err r) "roles.edn does not parse"))))
    (testing "EDN that is not a register"
      (let [r (run (repacked (unpacked! tgz (get broken-registers "EDN that is not a register"))))]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "roles.edn is not a role register"))))))

(deftest the_service_refuses_a_bundle_whose_register_does_not_read
  (let [tgz (bundle! (departed-triager-store!))
        post (fn [^File f] (service/handler {:request-method :post :uri "/rederive"
                                             :body (io/input-stream f)}))
        fetched (fn [uri ^File f]
                  (let [handler (service/make-handler
                                 {:transport (fake/transport [[[:get "https://example.org/b.tgz"]
                                                               {:status 200 :body (java.nio.file.Files/readAllBytes (.toPath f))}]])
                                  :resolver (net-fake/resolver {"example.org" ["93.184.216.34"]})})]
                    (handler {:request-method :get :uri uri
                              :query-string "bundle=https%3A%2F%2Fexample.org%2Fb.tgz"})))]
    (testing "a register that reads"
      (let [r (post tgz)]
        (is (= 200 (:status r)))
        (is (not (contains? (:reached (canonical/parse (:body r))) ":triaged"))))
      (is (= 200 (:status (fetched "/badge.svg" tgz))))
      (is (= 200 (:status (fetched "/derivation" tgz)))))
    (testing "an absent register"
      (let [r (post (repacked (unpacked! tgz io/delete-file)))]
        (is (= 200 (:status r)))
        (is (contains? (:reached (canonical/parse (:body r))) ":triaged"))))
    (doseq [how ["EDN that does not parse" "EDN that is not a register" "an empty file"]
            :let [broken (repacked (unpacked! tgz (get broken-registers how)))]]
      (testing how
        (doseq [r [(post broken) (fetched "/badge.svg" broken)
                   (fetched "/derivation" broken)]]
          (is (= 400 (:status r)))
          (is (str/includes? (str (:body r)) "roles.edn") (str (:body r))))))))

;; ------------------------------------------------ what a consumer asserts

(deftest expectations_gate_on_stages_under_a_pinned_definition
  (let [store (signed-store! :support-request "category=:billing" "severity=:low")
        tgz (bundle! store)
        r (bundle/read-bundle tgz)
        hash (:process-hash r)]
    (testing "a stage that is reached, under the definition that judged it"
      (is (every? :ok? (bundle/expectations r {:stages [":triaged" "received"]
                                               :definition hash}))
          "a bare name and a leading colon name the same stage"))
    (testing "a stage that is not reached fails, and says what is"
      (let [[c] (bundle/expectations r {:stages [":closed"]})]
        (is (not (:ok? c)))
        (is (str/includes? (:msg c) ":triaged"))))
    (testing "another definition fails even when the stage is reached"
      (let [other (str "sha256-" (str/join (repeat 64 "0")))
            [c] (bundle/expectations r {:definition other})]
        (is (not (:ok? c)))
        (is (str/includes? (:msg c) hash))))
    (testing "no expectation is no check, so the flags stay optional"
      (is (empty? (bundle/expectations r {}))))))

(deftest an_abbreviated_definition_hash_is_refused
  ;; the flag exists to PIN. Eight hex characters is thirty-two bits for
  ;; whoever writes the definition to collide with on purpose, and the
  ;; value is pasted into a workflow file once.
  (doseq [bad ["3c577f36" "sha256-3c577f36" "" "not-a-hash"
               (str "sha256-" (str/join (repeat 63 "a")))]]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"full definition hash"
                          (bundle/parse-expected-definition bad))
        (pr-str bad)))
  (testing "with or without the sha256- prefix, the full form is accepted"
    (let [hex (str/join (repeat 64 "a"))]
      (is (= (str "sha256-" hex) (bundle/parse-expected-definition hex)))
      (is (= (str "sha256-" hex)
             (bundle/parse-expected-definition (str "sha256-" hex)))))))

(deftest a_reader_policy_judges_the_bindings_behind_earned_keys
  ;; the path a permitted, correctly signed binding takes is end to end in
  ;; workload-identity-test, where a real issuer key signs a real token
  (let [gh "https://token.actions.githubusercontent.com"
        main "repo:metio/tik:ref:refs/heads/main"
        r {:signers [{:actor "seb"}
                     {:actor "ci" :earned-by {:issuer gh :subject main
                                              :id-token "e30.e30.c2ln"}}]}
        policy (fn [subject] {"ci" [{:issuer gh :subject subject}]})
        keys* {gh {:keys []}}
        judge (fn [p ks] (bundle/expectations r {:bindings {:policy p :issuer-keys ks}}))]
    (testing "a binding from a subject the reader does not name"
      (let [[c :as cs] (judge (policy "repo:metio/tik:ref:refs/heads/dev") keys*)]
        (is (= 1 (count cs)) "a key the supplier curated is not a binding")
        (is (not (:ok? c)))
        (is (str/includes? (:msg c) main) "the refusal names the subject")))
    (testing "a permitted subject whose issuer the reader pinned no keys for"
      (let [[c] (judge (policy main) {})]
        (is (not (:ok? c)))
        (is (str/includes? (:msg c) "pinned no keys"))))
    (testing "a permitted subject whose token no key the reader pinned signed"
      (doseq [p [(policy main) (policy "repo:metio/tik:*")]]
        (let [[c] (judge p keys*)]
          (is (not (:ok? c)))
          (is (str/includes? (:msg c) "signed the token")))))
    (testing "a bundle with no binding says so rather than passing silently"
      (let [[c :as cs] (bundle/expectations {:signers [{:actor "seb"}]}
                                            {:bindings {:policy (policy main)}})]
        (is (= 1 (count cs)))
        (is (:ok? c))
        (is (str/includes? (:msg c) "no signer"))))
    (testing "a policy that declares nothing or does not parse is refused"
      (doseq [p [nil :tik.identity-trust/malformed-policy]]
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"--expect-bindings"
                              (judge p keys*))
            (pr-str p))))))

(deftest the_cli_reads_the_reader_policy_from_a_file
  (let [store (signed-store! :support-request "category=:billing" "severity=:low")
        tgz (str (bundle! store))
        dir (h/temp-dir! "tik-reader-policy")
        write! (fn [n text] (let [f (io/file dir n)] (spit f text) (str f)))
        run (fn [& args] (tik.cli/run-argv (into ["rederive" tgz] args)))]
    (testing "a policy over a bundle whose signers are all curated"
      (let [r (run "--expect-bindings"
                   (write! "ok.edn" (pr-str {:audience "tik"
                                             :bindings {"ci" [{:issuer "https://i"
                                                               :subject "s"}]}})))]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (:out r) "no signer"))))
    (testing "a file without :bindings would pass everything, so it is refused"
      (is (not (zero? (:exit (run "--expect-bindings"
                                  (write! "none.edn" "{:audience \"tik\"}")))))))
    (testing "a file that does not parse"
      (is (not (zero? (:exit (run "--expect-bindings"
                                  (write! "bad.edn" "{:bindings")))))))
    (testing "a file that is not there"
      (is (not (zero? (:exit (run "--expect-bindings"
                                  (str (io/file dir "missing.edn"))))))))))

(deftest the_cli_exits_nonzero_when_an_expectation_is_unmet
  (let [store (signed-store! :support-request "category=:billing" "severity=:low")
        tgz (str (bundle! store))
        hash (:process-hash (bundle/read-bundle tgz))
        run (fn [& args] (tik.cli/run-argv (into ["rederive" tgz] args)))]
    (testing "met"
      (let [r (run "--expect-stage" ":triaged" "--expect-definition" hash)]
        (is (zero? (:exit r)) (:out r))
        (is (str/includes? (:out r) "what you asked for"))))
    (testing "a stage that is not reached"
      (is (= 1 (:exit (run "--expect-stage" ":closed")))))
    (testing "a definition nobody pinned"
      (is (= 1 (:exit (run "--expect-definition"
                           (str "sha256-" (str/join (repeat 64 "b"))))))))
    (testing "several stages at once, comma-separated"
      (is (zero? (:exit (run "--expect-stage" ":received,:triaged"))))
      (is (= 1 (:exit (run "--expect-stage" ":received,:closed")))))
    (testing "and the assertions travel in --edn for a caller that reads data"
      (let [r (run "--edn" "--expect-stage" ":triaged")]
        (is (zero? (:exit r)))
        (is (every? :ok? (:expectations (canonical/parse (:out r)))))))))

;; ------------------------------------------------- the archive is hostile

(defn- tar-entry
  "One 512-byte ustar header plus padded body — so a test can write an
  archive GNU tar would refuse to create."
  ^bytes [name typeflag ^bytes body]
  (let [h (byte-array 512)
        put (fn [^String s off]
              (dotimes [i (count s)]
                (aset-byte h (+ off i) (byte (int (.charAt s i))))))]
    (put name 0)
    (put "0000644" 100) (put "0000000" 108) (put "0000000" 116)
    (put (format "%011o" (alength body)) 124)
    (put "00000000000" 136)
    (put (str typeflag) 156)
    (put "ustar  " 257)
    ;; the checksum is the byte sum of the header with its own field
    ;; read as spaces, written as six octal digits, NUL and space
    (dotimes [i 8] (aset-byte h (+ 148 i) (byte 32)))
    (put (str (format "%06o" (reduce + (map #(bit-and (long %) 0xff) h))) (char 0) " ") 148)
    (let [pad (byte-array (- (* 512 (quot (+ (alength body) 511) 512))
                             (alength body)))]
      (byte-array (concat (seq h) (seq body) (seq pad))))))

(defn- tgz-of
  "A gzipped tar of the tar `entries`, ended by its two zero blocks."
  ^File [& entries]
  (let [f (h/temp-file! "tik-hostile" ".tgz")]
    (with-open [o (GZIPOutputStream. (io/output-stream f))]
      (doseq [^bytes e entries] (.write o e))
      (.write o (byte-array 1024)))
    f))

(deftest an_archive_that_writes_outside_the_directory_is_refused
  (let [dest (h/temp-dir! "tik-untar")]
    (doseq [[what name] [["a traversing path" "../escaped.txt"]
                         ["a deeper traversal" "tickets/../../escaped.txt"]
                         ["an absolute path" "/tmp/escaped.txt"]]]
      (testing what
        (is (thrown-with-msg?
             clojure.lang.ExceptionInfo #"would unpack outside the root"
             (bundle/untar-gz! (tgz-of (tar-entry name \0 (.getBytes "x")))
                               dest)))))
    (testing "a symlink is refused rather than silently skipped"
      (is (thrown-with-msg?
           clojure.lang.ExceptionInfo #"is symlink, which is not unpacked"
           (bundle/untar-gz! (tgz-of (tar-entry "link" \2 (byte-array 0)))
                             dest))))
    (testing "an honest path unpacks"
      (bundle/untar-gz! (tgz-of (tar-entry "./a/b.txt" \0 (.getBytes "hi")))
                        dest)
      (is (= "hi" (slurp (io/file dest "a" "b.txt")))))))

(deftest an_archive_that_is_cut_short_or_corrupt_is_refused
  (let [dest (h/temp-dir! "tik-untar-cut")
        entry (tar-entry "a.txt" \0 (.getBytes "hi"))
        refusal (fn [^File tgz]
                  (try (bundle/untar-gz! tgz dest)
                       (catch clojure.lang.ExceptionInfo e (ex-data e))))]
    (testing "an archive without its end marker is truncated, not complete"
      (let [f (h/temp-file! "tik-cut" ".tgz")]
        (with-open [o (GZIPOutputStream. (io/output-stream f))] (.write o entry))
        (is (= {:reason :bundle/malformed :type :briko.tar/truncated} (refusal f)))))
    (testing "a header whose checksum does not add up is corrupt"
      (aset-byte entry 0 (byte (int \b)))
      (is (= {:reason :bundle/malformed :type :briko.tar/corrupt} (refusal (tgz-of entry)))))))

(deftest an_archive_that_unpacks_without_bound_is_refused
  (let [dest (h/temp-dir! "tik-untar-bomb")
        big (byte-array 4096)]
    (is (thrown-with-msg?
         clojure.lang.ExceptionInfo #"larger than"
         (bundle/untar-gz! (tgz-of (tar-entry "big" \0 big)) dest
                           {:max-entry-bytes 100})))
    (is (thrown-with-msg?
         clojure.lang.ExceptionInfo #"more than"
         (bundle/untar-gz! (tgz-of (tar-entry "a" \0 big)
                                   (tar-entry "b" \0 big))
                           dest {:max-bytes 5000})))))

(deftest a_definition_that_is_not_data_is_refused_before_it_judges_anything
  ;; the reason re-derivation lints: the pinned definition decides what
  ;; these facts mean, and it arrived from whoever built the bundle
  (let [dir (h/temp-dir! "tik-hostile-def")
        proc {:process/id :p :process/version 1 :lint {:runbooks :off}
              :process/facts {}
              :process/stages
              [{:stage/id :s
                :guards [[:malli [:fn "(fn [_] true)"]]]}]}
        bytes (canonical/emit proc)
        hash (str "sha256-" (canonical/sha256-hex bytes))
        by-hash (doto (io/file dir "processes" "by-hash") .mkdirs)]
    (spit (io/file by-hash (str hash ".edn")) bytes)
    (is (thrown-with-msg?
         clojure.lang.ExceptionInfo #"does not lint"
         (bundle/definition {:definitions-dir by-hash} {:process-hash hash})))
    (testing "and so is one that does not hash to what the ticket pinned"
      (spit (io/file by-hash (str hash ".edn")) (canonical/emit (assoc proc :x 1)))
      (is (thrown-with-msg?
           clojure.lang.ExceptionInfo #"does not hash to"
           (bundle/definition {:definitions-dir by-hash}
             {:process-hash hash}))))))

;; -------------------------------------------------------------- the service

(deftest the_service_fetches_only_public_https
  (doseq [[what url pattern] [["a private host" "https://localhost/b.tgz"
                               #"private network"]
                              ["an address literal" "https://127.0.0.1/b.tgz"
                               #"private network"]
                              ["plain http" "http://example.com/b.tgz"
                               #"only https"]
                              ["a file URL" "file:///etc/passwd" #"only https"]]]
    (testing what
      (is (thrown-with-msg? clojure.lang.ExceptionInfo pattern
                            (rederive/fetch! url))))))

(deftest the_cache_key_carries_the_minute_as_well_as_the_content
  ;; content alone would be wrong: a guard with a freshness window makes
  ;; a derivation a function of the instant too, so memoizing on bytes
  ;; would serve last week's answer forever
  (let [c (service/new-cache)
        calls (atom 0)
        f (fn [] (swap! calls inc))
        t (Instant/parse "2026-08-06T12:00:00Z")]
    (service/cached c "sha256-a" t f)
    (service/cached c "sha256-a" (.plusSeconds t 30) f)
    (is (= 1 @calls) "the same minute reuses the answer")
    (service/cached c "sha256-a" (.plusSeconds t 90) f)
    (is (= 2 @calls) "a later minute derives again")
    (service/cached c "sha256-b" t f)
    (is (= 3 @calls) "different bytes derive again")
    (testing "a directory has no content address, so it is never cached"
      (service/cached c nil t f)
      (service/cached c nil t f)
      (is (= 5 @calls)))))

(deftest a_flood_of_distinct_bundles_neither_grows_the_cache_nor_evicts_a_hot_answer
  ;; the service answers whoever asks, so a client sending many distinct
  ;; bundles must not grow memory, nor wipe every cached derivation at once
  (let [c (service/new-cache)
        t (Instant/parse "2026-08-06T12:00:00Z")
        hot-calls (atom 0)
        hot #(swap! hot-calls inc)]
    (service/cached c "sha256-hot" t hot)
    (dotimes [i 10000]
      (service/cached c (str "sha256-flood-" i) t (constantly i))
      (when (zero? (mod i 100))
        (service/cached c "sha256-hot" t hot)))
    (is (<= (lru/size c) service/cache-limit) "the cache stays within its bound")
    (is (= 1 @hot-calls) "an answer in use survives the flood")))

(deftest a_derivation_expires_once_its_minute_cannot_be_asked_for_again
  (let [now (clock-fake/clock)
        c (service/new-cache {:clock now})
        calls (atom 0)
        f #(swap! calls inc)
        t (Instant/parse "2026-08-06T12:00:00Z")]
    (service/cached c "sha256-a" t f)
    (clock-fake/advance! now 119999)
    (service/cached c "sha256-a" t f)
    (is (= 1 @calls) "kept within its lifetime")
    (clock-fake/advance! now 1)
    (is (zero? (lru/size c)) "expired, so its memory is free")
    (service/cached c "sha256-a" t f)
    (is (= 2 @calls))))

(deftest a_failed_derivation_is_not_cached
  (let [c (service/new-cache)
        t (Instant/parse "2026-08-06T12:00:00Z")
        calls (atom 0)]
    (is (thrown? clojure.lang.ExceptionInfo
                 (service/cached c "sha256-a" t #(do (swap! calls inc) (throw (ex-info "bad bundle" {}))))))
    (is (= 2 (service/cached c "sha256-a" t #(swap! calls inc))))))

(deftest the_service_answers_hostile_requests_instead_of_dying
  (testing "an unknown path"
    (is (= 404 (:status (service/handler {:request-method :get :uri "/nope"})))))
  (testing "a badge request with no bundle"
    (is (= 400 (:status (service/handler {:request-method :get
                                          :uri "/badge.svg"})))))
  (testing "a badge request naming a private host"
    (let [r (service/handler {:request-method :get :uri "/badge.svg"
                              :query-string "bundle=https%3A%2F%2Flocalhost%2Fb"})]
      (is (= 400 (:status r)))
      (is (str/includes? (:body r) "private network"))))
  (testing "the index says the service is not needed"
    (let [r (service/handler {:request-method :get :uri "/"})]
      (is (= 200 (:status r)))
      (is (str/includes? (:body r) "You do not need this service")))))

(deftest a_posted_bundle_is_re_derived_in_full
  (let [store (signed-store! :support-request "category=:billing" "severity=:low")
        tgz (bundle! store)
        r (service/handler {:request-method :post :uri "/rederive"
                            :body (io/input-stream tgz)})
        parsed (canonical/parse (:body r))]
    (is (= 200 (:status r)))
    (is (:verified? parsed))
    (is (= (bundle/digest tgz) (:digest parsed)))))

(deftest signatures_are_checked_without_ssh_keygen_on_the_host
  ;; Ed25519 is read in process, so a host with no OpenSSH still judges
  ;; authorship — which is what makes the distroless image we publish
  ;; usable as the re-derivation service.
  (let [store (signed-store! :support-request "category=:billing" "severity=:low")
        tgz (bundle! store)
        dest (h/temp-dir! "tik-no-openssh")]
    (bundle/untar-gz! tgz dest)
    (with-redefs [briko.ssh-sign/ssh-keygen-available? (constantly false)]
      (let [r (bundle/re-derive dest (Instant/now))
            msgs (map :msg (:checks r))]
        (is (:verified? r))
        (is (some #(str/includes? % "verifies as seb") msgs)
            "no subprocess was available and the signatures were still checked")
        (is (not-any? #(str/includes? % "does not verify") msgs))))))

(deftest a_key_this_build_cannot_read_is_unchecked_not_forged
  ;; The remaining fallback case: a key type briko.sshsig does not
  ;; implement, on a host with no ssh-keygen to ask instead. Catching
  ;; broadly here would report an honest signature as forged, which is
  ;; the one direction a verification tool must never fail in.
  (let [store (signed-store! :support-request "category=:billing" "severity=:low")
        tgz (bundle! store)
        dest (h/temp-dir! "tik-unreadable-key")]
    (bundle/untar-gz! tgz dest)
    (with-redefs [briko.ssh-sign/ssh-keygen-available? (constantly false)
                  briko.sshsig/verify (fn [& _] :briko.sshsig/unsupported)]
      (let [r (bundle/re-derive dest (Instant/now))
            msgs (map :msg (:checks r))]
        (is (:verified? r)
            "an unjudgeable signature is a note, so the bundle still stands")
        (is (some #(str/includes? % "cannot check") msgs))
        (is (not-any? #(str/includes? % "does not verify") msgs))))))

;; ------------------------------------------------------ fetching, bounded

(def ^:private resolver
  (net-fake/resolver {"bundles.example.org" ["93.184.216.34"]
                      "cdn.example.net" ["2606:4700:4700::1111"]
                      "internal.example.org" ["10.0.0.7"]}))

(defn- fetch-opts
  "The fetch options of a test: a fake network answering `routes` and
  the fake resolver."
  [routes]
  {:transport (fake/transport routes) :resolver resolver})

(deftest a_fetch_follows_redirects_each_judged_by_the_url_rule
  (let [{:keys [transport] :as opts}
        (fetch-opts [[[:get "https://bundles.example.org/a"] {:status 302 :headers {"location" "https://cdn.example.net/b"}}]
                     [[:get "https://cdn.example.net/b"] {:status 200 :body "bundle-bytes"}]
                     [[:get "https://bundles.example.org/to-private"] {:status 301 :headers {"location" "https://internal.example.org/x"}}]
                     [[:get "https://bundles.example.org/loop"] {:status 302 :headers {"location" "/loop"}}]
                     [#(str/starts-with? (:url %) "https://bundles.example.org/gone") {:status 404}]])]
    (let [f (rederive/fetch! "https://bundles.example.org/a" opts)]
      (is (= "bundle-bytes" (slurp f)))
      (.delete ^java.io.File f))
    (is (= [{:host "93.184.216.34" :port 443} {:host "[2606:4700:4700:0:0:0:0:1111]" :port 443}]
           (mapv :connect-to (take 2 (fake/calls transport))))
        "each origin is connected to at the address that was checked")
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"refusing to fetch internal\.example\.org — it resolves inside a private network"
                          (rederive/fetch! "https://bundles.example.org/to-private" opts)))
    (is (not-any? #(str/includes? (:url %) "internal") (fake/calls transport))
        "the refused target is never requested")
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"too many redirects"
                          (rederive/fetch! "https://bundles.example.org/loop" opts)))
    (is (= 5 (count (filter #(str/ends-with? (:url %) "/loop") (fake/calls transport))))
        "four redirects are followed, the fifth refused")
    (let [marker (str (random-uuid))
          e (try (rederive/fetch! (str "https://bundles.example.org/gone?q=" marker) opts) nil
                 (catch clojure.lang.ExceptionInfo e e))]
      (is (= :fetch/refused (:reason (ex-data e))))
      (is (re-find #"answered 404" (ex-message e)))
      (is (not (str/includes? (ex-message e) marker)) "a query never reaches the message"))))

(deftest a_private_host_is_refused_before_any_request
  (doseq [url ["https://internal.example.org/b.tgz" "https://10.1.2.3/b.tgz" "https://[::1]/b.tgz"
               "https://169.254.169.254/latest"]]
    (let [{:keys [transport] :as opts} (fetch-opts [[(constantly true) {:status 200 :body "x"}]])
          ;; an IP literal is judged as itself, without asking a resolver
          opts (if (str/includes? url "example.org") opts (dissoc opts :resolver))
          e (try (rederive/fetch! url opts) nil (catch clojure.lang.ExceptionInfo e e))]
      (is (re-find #"resolves inside a private network" (str (ex-message e))) url)
      (is (empty? (fake/calls transport)) url))))

(deftest a_rebinding_name_cannot_move_the_fetch
  (let [n (atom 0)
        r (net-fake/resolver {"rebind.example" #(if (= 1 (swap! n inc)) ["93.184.216.34"] ["127.0.0.1"])})
        t (fake/transport [[[:get "https://rebind.example/a"] {:status 302 :headers {"location" "/b"}}]
                           [[:get "https://rebind.example/b"] {:status 200 :body "bundle-bytes"}]])
        f (rederive/fetch! "https://rebind.example/a" {:transport t :resolver r})]
    (is (= "bundle-bytes" (slurp f)))
    (.delete ^java.io.File f)
    (is (= 1 (count (net-fake/lookups r))) "the name is resolved once")
    (is (every? #{{:host "93.184.216.34" :port 443}} (map :connect-to (fake/calls t))))))

(deftest a_plain_http_url_is_refused
  (let [{:keys [transport] :as opts} (fetch-opts [[(constantly true) {:status 200}]])]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"only https"
                          (rederive/fetch! "http://bundles.example.org/b.tgz" opts)))
    (is (empty? (fake/calls transport)))))

(deftest a_fetched_bundle_larger_than_the_bound_is_refused_while_it_is_read
  (let [n (inc (* 32 1024 1024))]
    (doseq [announced? [true false]]
      (testing (if announced? "with a Content-Length" "of unannounced length")
        (let [opts {:resolver (net-fake/resolver {"big.example.org" ["93.184.216.34"]})
                    :transport (fake/transport [[(constantly true)
                                                 (cond-> {:status 200 :body (fake/sized-body n)}
                                                   announced? (assoc :headers {"content-length" (str n)}))]])}
              e (try (rederive/fetch! "https://big.example.org/big" opts) nil
                     (catch clojure.lang.ExceptionInfo e e))]
          (is (= :fetch/refused (:reason (ex-data e))))
          (is (re-find #"larger than 33554432 bytes" (ex-message e))))))))

(deftest every_answer_carries_the_security_headers
  (let [handler (service/make-handler nil)
        csp-of #(get-in % [:headers "Content-Security-Policy"])
        digest (.digest (java.security.MessageDigest/getInstance "SHA-256")
                        (.getBytes ^String badge/page-css java.nio.charset.StandardCharsets/UTF_8))
        style-hash (str "'sha256-" (.encodeToString (java.util.Base64/getEncoder) digest) "'")]
    (doseq [r [(handler {:request-method :get :uri "/"})
               (handler {:request-method :get :uri "/nowhere"})
               (handler {:request-method :get :uri "/badge.svg" :query-string "bundle=%zz"})]]
      (is (= "nosniff" (get-in r [:headers "X-Content-Type-Options"])))
      (is (= "no-referrer" (get-in r [:headers "Referrer-Policy"])))
      (is (str/starts-with? (str (csp-of r)) "default-src 'none'"))
      (is (str/includes? (str (csp-of r)) "frame-ancestors 'none'")))
    (let [r (handler {:request-method :get :uri "/"})]
      (is (str/includes? (csp-of r) (str "style-src " style-hash)) "the page's own style sheet applies by its hash")
      (is (str/includes? (:body r) (str "<style>" badge/page-css "</style>")) "and it is exactly that sheet"))))

(deftest a_query_that_is_not_url_encoded_answers_400
  (let [{:keys [transport] :as opts} (fetch-opts [[(constantly true) {:status 200}]])
        handler (service/make-handler opts)]
    (doseq [q ["bundle=%zz" "bundle=%FF"]]
      (let [r (handler {:request-method :get :uri "/badge.svg" :query-string q})]
        (is (= 400 (:status r)) q)
        (is (str/starts-with? (:body r) "tik: ") q)))
    (is (empty? (fake/calls transport)))))

(deftest the_service_refuses_a_bundle_url_inside_its_network
  (let [{:keys [transport] :as opts} (fetch-opts [[(constantly true) {:status 200}]])
        r ((service/make-handler opts) {:request-method :get :uri "/derivation"
                                        :query-string "bundle=https%3A%2F%2Finternal.example.org%2Fb.tgz"})]
    (is (= 400 (:status r)))
    (is (re-find #"resolves inside a private network" (:body r)))
    (is (empty? (fake/calls transport)) "nothing is requested")))

(deftest a_backtracking_regex_in_a_bundle_does_not_hold_the_service
  ;; the definition arrived with the bundle, so its pattern is a
  ;; stranger's; past the step bound the guard reports the schema
  ;; unsupported and the service still answers
  (doseq [[schema value]
          [[[:re "^(.*a){12}$"] (str (str/join (repeat 40 \a)) "!")]
           ;; many strings, each under the bound alone
           [[:vector [:or [:re "^(.*a){12}$"] :string]]
            (vec (repeat 20 (str (str/join (repeat 17 \a)) "!")))]]
          :let [store (signed-store-on!
                       :evil
                       (pr-str {:process/id :evil :process/version 1 :lint {:runbooks :off}
                                :process/facts {[:x] schema}
                                :process/stages
                                [{:stage/id :open :guards []}
                                 {:stage/id :matched :after [:open]
                                  :guards [[:fact [:x]]]}]})
                       [(str "x=" (pr-str value))])
                tgz (bundle! store)
                start (System/nanoTime)
                r (service/handler {:request-method :post :uri "/rederive"
                                    :body (io/input-stream tgz)})]]
    (is (< (/ (- (System/nanoTime) start) 1e6) 30000))
    (is (= 200 (:status r)) (str (:body r)))
    (let [body (canonical/parse (:body r))]
      (is (contains? (:reached body) ":open") (pr-str body))
      (is (not (contains? (:reached body) ":matched")))
      (is (str/includes? (:body r) "schema/unsupported") (:body r)))))

(deftest a_derivation_past_the_deadline_is_refused_and_not_cached
  (let [runs (atom 0)
        handler (service/make-handler {:deadline-ms 200})
        bytes (.getBytes (str "not a bundle " (random-uuid)))
        post #(handler {:request-method :post :uri "/rederive"
                        :body (io/input-stream bytes)})
        refused? #(and (= 400 (:status %))
                       (str/includes? (:body %) "bound of 200 ms"))
        start (System/nanoTime)]
    (with-redefs [bundle/read-bundle (fn [& _] (swap! runs inc) (Thread/sleep 10000))]
      (let [waiting [(future (post)) (future (post))]]
        (is (every? refused? (map deref waiting))
            "every request waiting on the derivation is refused"))
      (let [before @runs]
        (is (refused? (post)))
        (is (= (inc before) @runs) "a refusal is not cached")))
    (is (< (/ (- (System/nanoTime) start) 1e6) 8000))
    (testing "a failing derivation is refused in its own words"
      (with-redefs [bundle/read-bundle (fn [& _] (throw (ex-info "broken bundle" {})))]
        (is (= "tik: broken bundle\n" (:body (post))))))))
