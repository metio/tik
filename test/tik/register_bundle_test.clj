;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.register-bundle-test
  "A bundle carries the store's signed role register (ADR 0039), and both
  of its readers check it: `tik rederive` in process and `verify.sh` with
  OpenSSL, ssh-keygen and coreutils. Each case spoils one thing and expects
  both to refuse the bundle."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.bundle :as bundle]
            [tik.canonical :as canonical]
            [tik.composite-key :as ck]
            [tik.dag :as dag]
            [tik.delegation-fixture :as f]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.process :as process]
            [tik.register :as register]
            [tik.register-fixture :as rf]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.time Instant)))

(defn- new-ticket! [fx]
  (str/trim (:out (rf/as-claude fx "new" "work" "--title" "a task"))))

(defn- bundle!
  "The bundle of ticket `id`, unpacked in a new directory."
  [fx id]
  (let [out (io/file (h/temp-dir! "tik-register-tgz") "ev.tgz")
        dest (h/temp-dir! "tik-register-bundle")
        r (rf/tik fx "bundle" (str id) "--out" (str out))]
    (when-not (zero? (:exit r)) (throw (ex-info (str "bundle failed: " (:err r)) r)))
    (sh/sh "tar" "xzf" (str out) "-C" (str dest))
    dest))

(defn- copy-of [dir]
  (let [dest (h/temp-dir! "tik-register-copy")]
    (sh/sh "cp" "-R" (str dir "/.") (str dest))
    dest))

(defn- rederive [fx dest & args]
  (let [r (apply rf/tik fx "rederive" (str dest) args)]
    (assoc r :text (str (:out r) (:err r)))))

(defn- verify-sh [dest & args]
  (apply sh/sh "sh" "./verify.sh" (concat args [:dir (str dest)])))

(defn- both-pass [fx dest & args]
  (let [r (apply rederive fx dest args) v (apply verify-sh dest args)]
    (is (zero? (:exit r)) (:text r))
    (is (str/includes? (:out v) "bundle: PASS") (:out v))
    [(:text r) (:out v)]))

(defn- both-fail
  "Both readers refuse `dest`, `rederive` with `why-tik` in its text and
  `verify.sh` with `why-sh` in a FAIL line."
  [fx dest why-tik why-sh & args]
  (let [r (apply rederive fx dest args) v (apply verify-sh dest args)]
    (is (= 1 (:exit r)))
    (is (str/includes? (:text r) why-tik) (:text r))
    (is (str/includes? (:out v) "bundle: FAIL"))
    (is (some #(and (str/starts-with? % "FAIL") (str/includes? % why-sh)) (str/split-lines (:out v)))
        (:out v))))

(defn- register-dir ^File [dest {:keys [ticket]}]
  (io/file dest "register" "tickets" (str ticket) "events"))

(defn- register-event
  "The register event of the bundle `dest` that asserts `path`."
  [dest {:keys [ticket]} path]
  (some #(when (= path (get-in % [:event/body :fact/path])) %)
        (store/events (fstore/file-store (str (io/file dest "register"))) ticket)))

(defn- drop-sidecars!
  "Delete the sidecars of register event `e` in `dest` whose name has `part`."
  [dest fx e part]
  (doseq [^File s (.listFiles (register-dir dest fx))
          :when (and (str/starts-with? (.getName s) (str (:event/id e) "."))
                     (str/includes? (.getName s) part))]
    (.delete s)))

(defn- plant!
  "Write event `e`, unsigned, into the register of `dest`."
  [dest fx e]
  (spit (io/file (register-dir dest fx) (str (:event/id e) ".edn"))
        (canonical/emit (dissoc e :event/id))))

(defn- approved!
  "A registered store with a ticket claude worked and seb approved."
  []
  (let [fx (rf/registered!) id (new-ticket! fx)]
    (rf/as-claude fx "set" id "done=true")
    (rf/tik fx "set" id "ok=true")
    (assoc fx :id id)))

(deftest the-register-travels-and-both-readers-check-it
  (let [{:keys [id] :as fx} (approved!)
        dest (bundle! fx id)
        roots (str/join "," (map rf/fingerprint (:keys fx)))
        seb-pin (rf/fingerprint (first (:keys fx)))
        spoiled (fn [spoil] (doto (copy-of dest) spoil))]
    (testing "as the store has it"
      (is (not (.exists (io/file dest "roles.edn"))))
      (let [[tik script] (both-pass fx dest "--expect-register-root" roots)]
        (is (str/includes? tik ":approved"))
        (is (str/includes? tik "the role register has the roots you expect"))
        (is (str/includes? script "the role register has the roots you expect"))
        (is (str/includes? script "asserts [:ok] in the humans-only role :maintainer with a key")))
      (let [[tik script] (both-pass fx dest)]
        (is (str/includes? tik "the role register's roots are"))
        (is (str/includes? script "the role register's roots are"))))
    (testing "other roots than the reader pinned"
      (both-fail fx dest "not the expected" "not the expected" "--expect-register-root" seb-pin))
    (testing "a pin that is no fingerprint"
      (is (str/includes? (:text (rederive fx dest "--expect-register-root" "abc")) "64 lower-case hex"))
      (is (= 2 (:exit (verify-sh dest "--expect-register-root" "abc")))))
    (testing "the genesis lacks one root's signature"
      (both-fail fx (spoiled #(drop-sidecars! % fx (register-event % fx register/path-authorities)
                                              (str ".csig." seb-pin)))
                 "is not signed by every root it names" "no genesis that is signed by every key it names"))
    (testing "the genesis lacks the touches"
      (both-fail fx (spoiled #(drop-sidecars! % fx (register-event % fx register/path-authorities) ".sig."))
                 "is not signed by every root it names" "no genesis that is signed by every key it names"))
    (testing "an edit lacks its signature"
      (both-fail fx (spoiled #(drop-sidecars! % fx (register-event % fx [:role :worker :members]) ".csig."))
                 "without a signature by the authority's key" "claims the authority seb"))
    (testing "an edit lacks its touch"
      (both-fail fx (spoiled #(drop-sidecars! % fx (register-event % fx [:role :worker :members]) ".sig."))
                 "without a touch of the authority's security key" "claims the authority seb"))
    (testing "an edit signed by the security key without a touch"
      (both-fail fx (spoiled (fn [d]
                               (let [e (register-event d fx [:role :worker :members])
                                     bytes (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8")
                                     {:keys [name signature]} (rf/touch-sidecar (first (:touch fx)) (:event/id e) bytes :flags 0)
                                     file (io/file (register-dir d fx) name)]
                                 (is (.isFile file) "it takes the place of the touched one")
                                 (io/copy ^bytes signature file))))
                 "without a touch of the authority's security key" "claims the authority seb"))
    (testing "a register under an id its roots do not give"
      (both-fail fx (spoiled (fn [d] (let [dir (.getParentFile (register-dir d fx))]
                                       (.renameTo dir (io/file (.getParentFile dir) (str (random-uuid)))))))
                 "is not signed by every root it names" "no genesis that carries the id of its roots"))
    (testing "the register removed"
      (let [removed (spoiled #(h/delete-tree! (io/file % "register")))]
        (doseq [out (both-pass fx removed)]
          (is (str/includes? out "no signed role register travels") out))
        (both-fail fx removed "carries no signed role register" "carries no signed role register"
                   "--expect-register-root" roots)))
    (testing "a tampered edit"
      (both-fail fx (spoiled (fn [d]
                               (let [e (register-event d fx [:role :maintainer :members])
                                     file (io/file (register-dir d fx) (str (:event/id e) ".edn"))]
                                 (spit file (str/replace (slurp file) "[\"seb\"]" "[\"claude\"]")))))
                 "FAIL" "bytes do not match their name"))
    (testing "an edit removed from under another"
      (both-fail fx (spoiled (fn [d]
                               (let [e (register-event d fx register/path-humans)]
                                 (drop-sidecars! d fx e ".")
                                 (.delete (io/file (register-dir d fx) (str (:event/id e) ".edn"))))))
                 "referenced parent(s)" "references missing parent"))
    (testing "an edit planted under the authority's name"
      (both-fail fx (spoiled (fn [d]
                               (let [evs (store/events (fstore/file-store (str (io/file d "register"))) (:ticket fx))]
                                 (plant! d fx (event/assert-fact
                                               {:ticket (:ticket fx) :actor "seb" :at (Instant/now)
                                                :parents (dag/heads evs) :path [:role :maintainer :members]
                                                :value ["claude" "seb"]})))))
                 "claims the authority seb" "claims the authority seb"))
    (testing "an edit by somebody who is no authority counts for nothing and fails nothing"
      (let [d (spoiled (fn [d]
                         (let [evs (store/events (fstore/file-store (str (io/file d "register"))) (:ticket fx))]
                           (plant! d fx (event/assert-fact
                                         {:ticket (:ticket fx) :actor "mallory" :at (Instant/now)
                                          :parents (dag/heads evs) :path [:role :maintainer :members]
                                          :value ["mallory"]})))))
            [_ script] (both-pass fx d)]
        (is (str/includes? script "mallory is no authority"))))
    (testing "a second register"
      (both-fail fx (spoiled #(.mkdirs (io/file % "register" "tickets" (str (random-uuid)) "events")))
                 "carries 2 register tickets" "carries 2 register tickets"))
    (testing "a roles.edn beside the register"
      (both-fail fx (spoiled #(spit (io/file % "roles.edn") (pr-str rf/bindings)))
                 "both a signed role register and a roles.edn" "not both"))
    (testing "a version whose readers know no register"
      (both-fail fx (spoiled #(spit (io/file % bundle/manifest-name)
                                    "{:bundle/format \"tik-evidence-bundle\" :bundle/version 3}\n"))
                 "version 3 carries no register/" "version 3 carries no register/"))
    (testing "an import leaves the register of the other store out"
      (let [other (rf/store!)
            r (rf/tik other "import" (str dest))]
        (is (zero? (:exit r)) (:err r))
        (is (= [(parse-uuid id)] (store/ticket-ids (fstore/file-store (:root other)))))))))

(deftest a-store-without-a-register-bundles-its-roles-file
  (let [fx (rf/store!) id (new-ticket! fx)]
    (rf/tik fx "set" id "ok=true")
    (let [dest (bundle! fx id)]
      (is (.isFile (io/file dest "roles.edn")))
      (is (not (.exists (io/file dest "register"))))
      (is (str/includes? (first (both-pass fx dest)) ":approved"))
      (testing "as version 3 wrote it"
        (spit (io/file dest bundle/manifest-name) "{:bundle/format \"tik-evidence-bundle\" :bundle/version 3}\n")
        (is (str/includes? (first (both-pass fx dest)) ":approved")))
      (testing "a reader who expects a register"
        (both-fail fx dest "carries no signed role register" "carries no signed role register"
                   "--expect-register-root" (rf/fingerprint (first (:keys fx))))))))

(defn- with-identity-registry
  "`fx` with an identity registry and a new ticket, in the shape
  tik.delegation-fixture's helpers take."
  [fx]
  (io/copy (io/file "processes" "identity-registry.edn")
           (io/file (:root fx) "processes" "identity-registry.edn"))
  (let [registry (parse-uuid (str/trim (:out (rf/tik fx "new" "identity-registry" "--title" "registry"))))
        ticket (parse-uuid (new-ticket! fx))
        s (fstore/file-store (:root fx))]
    (assoc fx :s s :registry registry :ticket ticket :register (:ticket fx)
           :registry-head (first (dag/heads (store/events s registry)))
           :head (first (dag/heads (store/events s ticket))))))

(defn- approved-by
  "A store and ticket whose approval `way` credits under seb's key `key`."
  [way key]
  (let [fx (with-identity-registry (rf/registered!))
        throwaway (:file (h/composite-key! "bundle-throwaway"))]
    (h/grant-composite! (:root fx) "seb" "bundle-unpinned")
    (case way
      :direct (let [fact (f/fact fx [:ok] true)]
                (store/append! (:s fx) fact)
                (f/composite-sign! fx fact key))
      :manifest (let [fact (f/fact fx [:ok] true)]
                  (store/append! (:s fx) fact)
                  (f/manifest! fx [fact] key))
      :key (let [d (f/delegate! fx nil :facts #{[:ok]}
                                :public-key (ck/public-key-line (ck/public-key-of throwaway)))
                 fact (f/fact fx [:ok] true)]
             (f/composite-sign! fx d key)
             (store/append! (:s fx) fact)
             (f/composite-sign! fx fact throwaway)))
    fx))

(deftest a-human-fact-needs-the-pinned-key-in-a-bundle-too
  (doseq [way [:direct :manifest :key]]
    (testing (name way)
      (let [pinned (approved-by way (:file (h/composite-key! "root-1")))]
        (is (str/includes? (first (both-pass pinned (bundle! pinned (:ticket pinned)))) ":approved")))
      (let [unpinned (approved-by way (:file (h/composite-key! "bundle-unpinned")))]
        (both-fail unpinned (bundle! unpinned (:ticket unpinned))
                   "no key the role register pins for seb" "no key the role register pins for seb")))))

(deftest the-definition-in-force-says-which-facts-need-a-pinned-key
  (let [unpinned (:file (h/composite-key! "bundle-unpinned"))
        migrated (fn [pinned?]
                   (let [fx (rf/registered!)
                         v2 (io/file (:root fx) "processes" "work-v2.edn")
                         id (new-ticket! fx)]
                     (h/grant-composite! (:root fx) "seb" "bundle-unpinned")
                     (rf/tik (cond-> fx (not pinned?) (assoc :keys [unpinned])) "set" id "ok=true")
                     (spit v2 (pr-str (assoc rf/definition :process/version 2)))
                     (let [r (rf/tik fx "reprocess" id (str v2) "--apply")]
                       (is (zero? (:exit r)) (str (:out r) (:err r))))
                     [fx (bundle! fx id)]))]
    (let [[fx dest] (migrated true)
          [_ script] (both-pass fx dest)
          defs (.listFiles (io/file dest "processes" "by-hash"))]
      (is (str/includes? script "asserts [:ok] in the humans-only role :maintainer with a key"))
      (testing "and fails when it does not travel"
        (doseq [^File d defs] (.delete d))
        (both-fail fx dest "does not travel" "does not travel")))
    (let [[fx dest] (migrated false)]
      (both-fail fx dest "no key the role register pins for seb" "no key the role register pins for seb"))))

(deftest the-kinds-other-definitions-declare-travel
  (let [bare (update rf/definition :process/roles update-vals #(dissoc % :admits))
        kinds (assoc rf/definition :process/id :kinds :process/version 1)
        hash (process/process-hash kinds)]
    (is (= {hash kinds} (bundle/kind-definitions bare [bare kinds])))
    (is (= {} (bundle/kind-definitions kinds [bare kinds])) "what the pinned one declares needs no other")
    (let [fx (rf/store! {:definition bare})]
      (spit (io/file (:root fx) "processes" "kinds.edn") (pr-str kinds))
      (is (zero? (:exit (apply rf/tik fx (rf/init-args fx)))))
      (let [id (new-ticket! fx)]
        (rf/as-claude fx "set" id "done=true")
        (let [dest (bundle! fx id)]
          (is (.isFile (io/file dest "processes" "by-hash" (str hash ".edn"))))
          (is (str/includes? (first (both-pass fx dest)) ":done") "claude works as an agent")
          (.delete (io/file dest "processes" "by-hash" (str hash ".edn")))
          (is (not (re-find #"(?m)^.*reached.*:done" (:text (rederive fx dest))))
              "a role nobody opened to agents counts none"))))))
