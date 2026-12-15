;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.skills-test
  "The served skill is the repository's skills/ tree, its manifest
  digests the bytes, and the manifest signature verifies only for the
  bytes and the actor it was made for."
  (:require [briko.skill-catalog :as catalog]
            [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [briko.skill-manifest :as sm]
            [tik.composite-key :as ck]
            [tik.harness :as h]
            [tik.object-signature :as object-signature]
            [tik.skills :as skills])
  (:import (java.nio.file Files)
           (java.security MessageDigest)
           (java.util Base64)))

(defn- tree
  "relative path -> bytes for every file under `dir`."
  [^java.io.File dir]
  (let [base (.toPath dir)]
    (into (sorted-map)
          (for [^java.io.File f (file-seq dir) :when (.isFile f)]
            [(str/replace (str (.relativize base (.toPath f))) java.io.File/separator "/")
             (Files/readAllBytes (.toPath f))]))))

(defn- served-tree
  "relative path -> bytes of every file the skill serves."
  [skill]
  (into (sorted-map) (for [[_ {:keys [path bytes]}] (:files skill)] [path bytes])))

(deftest the-served-skill-equals-skills-tik-byte-for-byte
  (let [served (first (:skills skills/catalog))
        local (tree (io/file "skills" "tik"))]
    (is (= 1 (count (:skills skills/catalog))) "tik serves exactly its own skill")
    (is (= "tik" (:skill served)))
    (is (= (keys local) (keys (served-tree served))) "the same file set")
    (doseq [[p b] local]
      (is (MessageDigest/isEqual ^bytes b ^bytes (get (served-tree served) p)) p))))

(defn- list-classpath-skill
  "What the compile-time listing of tik.skills makes of the skill `skill`
  under the class directory `root`, found through the context class
  loader as io/resource finds it."
  [^java.io.File root skill]
  (let [t (Thread/currentThread)
        before (.getContextClassLoader t)]
    (.setContextClassLoader t (java.net.URLClassLoader.
                               (into-array java.net.URL [(.toURL (.toURI root))])
                               before))
    (try
      (#'skills/tree-paths nil nil skill)
      (finally (.setContextClassLoader t before)))))

(defn- skill-dir!
  "A class directory under a fresh temporary directory holding the skill
  `skill` with a SKILL.md and a references/a.md."
  ^java.io.File [skill]
  (let [root (.toFile (Files/createTempDirectory "tik-skills" (make-array java.nio.file.attribute.FileAttribute 0)))
        dir (io/file root skill)]
    (io/make-parents (io/file dir "references" "a.md"))
    (spit (io/file dir "SKILL.md") "---\nname: x\n---\n")
    (spit (io/file dir "references" "a.md") "a")
    root))

(deftest the-skill-listing-holds-every-regular-file-and-refuses-a-link
  (let [root (skill-dir! "listed")]
    (is (= ["SKILL.md" "references/a.md"] (list-classpath-skill root "listed")))
    (testing "a symbolic link inside the skill is refused, never followed"
      (let [secret (io/file root "secret")]
        (spit secret "private")
        (Files/createSymbolicLink (.toPath (io/file root "listed" "references" "key"))
                                  (.toPath secret)
                                  (make-array java.nio.file.attribute.FileAttribute 0))
        (let [e (try (list-classpath-skill root "listed")
                     (catch clojure.lang.ExceptionInfo e e))]
          (is (= :briko.skill-catalog.tree/symbolic-link (:type (ex-data e)))))))
    (testing "a file name a skill may not serve is refused"
      (let [root (skill-dir! "named")]
        (spit (io/file root "named" "a b.md") "x")
        (is (= :briko.skill-catalog.tree/unsafe-name
               (:type (ex-data (try (list-classpath-skill root "named")
                                    (catch clojure.lang.ExceptionInfo e e))))))))
    (testing "a directory holding tik's sources is refused as a merged class directory"
      (let [root (skill-dir! "merged")]
        (spit (io/file root "merged" "skills.clj") "(ns x)")
        (is (= :skills/merged-directory
               (:reason (ex-data (try (list-classpath-skill root "merged")
                                      (catch clojure.lang.ExceptionInfo e e))))))))))

;; Claude Code loads an MCP skill only within these limits; the build
;; fails before a release could ship a skill it would refuse. Counted in
;; decimal kilobytes, the stricter reading of "100 KB".
(def ^:private max-file-bytes 100000)
(def ^:private max-skill-bytes 400000)

(deftest every-served-skill-fits-claude-codes-size-limits
  (doseq [{:keys [skill resources]} skills/catalog]
    (let [total (reduce + (map :size resources))]
      (println (str "skill " skill ": " (count resources) " file(s), " total " bytes; "
                    (str/join ", " (for [{:keys [uri size]} resources] (str uri " " size)))))
      (is (<= total max-skill-bytes) (str skill " is " total " bytes"))
      (doseq [{:keys [uri size]} resources]
        (is (<= size max-file-bytes) (str uri " is " size " bytes"))))))

(defn- sha256-hex
  "The SHA-256 of b in hex."
  [^bytes b]
  (str/join (map #(format "%02x" %) (.digest (MessageDigest/getInstance "SHA-256") b))))

(deftest the-manifest-digests-and-sizes-are-the-bytes
  (doseq [{:keys [resources files uri]} skills/catalog]
    (is (= uri (:uri (first resources))) "SKILL.md comes first")
    (is (= (count files) (count resources)))
    (doseq [{u :uri :keys [digest size]} resources
            :let [b (:bytes (get files u))]]
      (is (= size (count b)) u)
      (is (= digest (str "sha256:" (sha256-hex b))) u))))

(defn- b
  "The UTF-8 bytes of s."
  [s] (.getBytes ^String s "UTF-8"))

(deftest canonical-bytes-are-order-free-and-refuse-ambiguity
  (let [f1 {:uri "skill://demo/SKILL.md" :digest (str "sha256:" (str/join (repeat 64 "a"))) :size 3}
        f2 {:uri "skill://demo/a.md" :digest (str "sha256:" (str/join (repeat 64 "b"))) :size 0}
        entry {:uri "skill://demo/SKILL.md" :resources [f1 f2]}]
    (is (= (str "skill-manifest v1\nskill skill://demo/SKILL.md\n"
                "file sha256:" (str/join (repeat 64 "a")) " 3 skill://demo/SKILL.md\n"
                "file sha256:" (str/join (repeat 64 "b")) " 0 skill://demo/a.md\n")
           (String. ^bytes (skills/canonical-bytes entry) "UTF-8")))
    (is (= (seq (skills/canonical-bytes entry))
           (seq (skills/canonical-bytes (assoc entry :resources [f2 f1])))))
    (doseq [[why e] [["duplicate uri" (assoc entry :resources [f1 f1])]
                     ["SKILL.md missing" (assoc entry :resources [f2])]
                     ["no files" (assoc entry :resources [])]
                     ["another skill's file" (assoc entry :resources [f1 (assoc f2 :uri "skill://x/a.md")])]
                     ["uppercase digest" (assoc entry :resources [(update f1 :digest str/upper-case)])]
                     ["short digest" (assoc entry :resources [(assoc f1 :digest "sha256:ab")])]
                     ["negative size" (assoc entry :resources [(assoc f1 :size -1)])]
                     ["fractional size" (assoc entry :resources [(assoc f1 :size 1.5)])]
                     ["uri with a space" (assoc entry :resources [f1 (assoc f2 :uri "skill://demo/a b")])]
                     ["uri with a newline" (assoc entry :resources [f1 (assoc f2 :uri "skill://demo/a\nfile")])]
                     ["resources not a list" (assoc entry :resources "dynamic")]]]
      (is (nil? (skills/canonical-bytes e)) why))))

;; ---------------------------------------------------------- signatures

;; composite keys are shared per run (tik.harness/composite-key!), so the
;; names here are prefixed to stay apart from other namespaces' keys
(defn- key!
  "This run's composite test key `name`: its key file and public key."
  [name]
  (let [{:keys [file public-key]} (h/composite-key! (str "skills-" name))]
    {:name name :key (str file) :public-key public-key}))

(defn- signers
  "The actors text granting each key to its name for `namespaces`
  (default tik-skill-manifest)."
  ([ks] (signers ks ["tik-skill-manifest"]))
  ([ks namespaces]
   (str/join (for [{:keys [name public-key]} ks]
               (str (ck/actors-line name namespaces public-key) "\n")))))

(defn- wire
  "A skill entry as a client parses it from JSON."
  [skill signer]
  (let [e (catalog/entry skill)]
    (json/parse-string (json/generate-string (assoc e :_meta {skills/meta-key (skills/sign-manifest e signer)})))))

(deftest a-signed-manifest-verifies-and-any-tampering-fails
  (let [alice (key! "alice")
        mallory (key! "mallory")
        registry (signers [alice mallory])
        skill (first (:skills skills/catalog))
        entry (wire skill {:key (:key alice) :actor "alice"})
        meta (get-in entry ["_meta" skills/meta-key])]
    (is (= {"format" "skill-manifest-composite-v1" "context" "tik-skill-manifest" "signed" true
            "actor" "alice" "key" (ck/fingerprint (:public-key alice))}
           (dissoc meta "signature")))
    (is (= {:verdict :verified :actor "alice" :namespace "tik-skill-manifest"}
           (skills/verify-entry registry entry)))
    (testing "a changed digest, size or extra file breaks the signature"
      (is (= :bad-signature (:verdict (skills/verify-entry registry (assoc-in entry ["resources" 0 "digest"]
                                                                              (str "sha256:" (str/join (repeat 64 "0"))))))))
      (is (= :bad-signature (:verdict (skills/verify-entry registry (update-in entry ["resources" 0 "size"] inc)))))
      (is (= :bad-signature (:verdict (skills/verify-entry registry (update entry "resources" conj
                                                                            {"uri" "skill://tik/extra.md"
                                                                             "digest" (str "sha256:" (str/join (repeat 64 "1")))
                                                                             "size" 1}))))))
    (testing "the signature is bound to its actor and its registered key"
      (is (= :bad-signature (:verdict (skills/verify-entry registry (assoc-in entry ["_meta" skills/meta-key "actor"] "mallory")))))
      (is (= :bad-signature (:verdict (skills/verify-entry (signers [mallory]) entry))) "alice is not registered")
      (is (= :bad-signature (:verdict (skills/verify-entry registry (assoc-in entry ["_meta" skills/meta-key "key"]
                                                                              (ck/fingerprint (:public-key mallory))))))
          "naming another registered key"))
    (testing "a key actors does not grant tik-skill-manifest does not sign manifests"
      (is (= :bad-signature (:verdict (skills/verify-entry (signers [alice] ["tik-event"]) entry)))))
    (testing "a signature made for another purpose is refused"
      (let [event-sig (:signature (object-signature/sign (:key alice) "tik-event" (skills/canonical-bytes skill)))]
        (is (= :bad-signature (:verdict (skills/verify-entry registry (assoc-in entry ["_meta" skills/meta-key "signature"]
                                                                                (.encodeToString (Base64/getEncoder) ^bytes event-sig)))))
            "a tik-event signature over the same bytes"))
      (is (= :malformed (:verdict (skills/verify-entry registry (assoc-in entry ["_meta" skills/meta-key "context"] "tik-event"))))
          "a context other than tik-skill-manifest"))
    (testing "a marker with a field more or less is malformed"
      (is (= :malformed (:verdict (skills/verify-entry registry (assoc-in entry ["_meta" skills/meta-key "namespace"] "x")))))
      (is (= :malformed (:verdict (skills/verify-entry registry (update-in entry ["_meta" skills/meta-key] dissoc "key"))))))
    (testing "a file whose bytes differ from the manifest is caught"
      (let [uri (get entry "uri")
            bytes (get-in skills/catalog [:files uri :bytes])]
        (is (nil? (skills/check-file entry uri bytes)))
        (is (some? (skills/check-file entry uri (b (str (String. ^bytes bytes "UTF-8") "x")))))
        (is (some? (skills/check-file entry "skill://tik/other.md" bytes)))))))

(deftest an-sshsig-manifest-still-verifies
  ;; the format kajero serves, and tik servers served before ADR 0055
  (let [dir (h/temp-dir! "tik-skill-sshsig")
        k (io/file dir "alice")
        pub (h/keygen! k {:comment "alice"})
        skill (first (:skills skills/catalog))
        e (catalog/entry skill)
        entry (json/parse-string
               (json/generate-string
                (assoc e :_meta {skills/meta-key (sm/sign e {:key-file (str k) :actor "alice"
                                                             :namespace "kajero-skill-manifest"
                                                             :limits skills/limits})})))]
    (is (= {:verdict :verified :actor "alice" :namespace "kajero-skill-manifest"}
           (skills/verify-entry (str "alice namespaces=\"kajero-skill-manifest\" " pub "\n") entry)))))

(deftest an-openssh-key-signs-no-manifest
  (let [dir (h/temp-dir! "tik-skill-openssh")
        k (io/file dir "alice")
        _ (h/keygen! k {:comment "alice"})
        meta (skills/sign-manifest (first (:skills skills/catalog)) {:key (str k) :actor "alice"})]
    (is (false? (get meta "signed")))
    (is (str/includes? (get meta "reason") "tik key generate"))))

(deftest without-a-key-the-entry-says-it-is-unsigned
  (let [entry (wire (first (:skills skills/catalog)) {:key nil :actor "agent"})
        meta (get-in entry ["_meta" skills/meta-key])]
    (is (= #{"format" "signed" "reason"} (set (keys meta))) "the shared unsigned marker, nothing more")
    (is (false? (get meta "signed")))
    (is (str/includes? (get meta "reason") "TIK_KEY"))
    (is (= :unsigned (:verdict (skills/verify-entry "" entry))))
    (is (= :missing (:verdict (skills/verify-entry "" (dissoc entry "_meta")))))
    (is (= :malformed (:verdict (skills/verify-entry "" (assoc-in entry ["_meta" skills/meta-key "format"] "v0")))))
    (is (= :malformed (:verdict (skills/verify-entry "" (assoc-in entry ["_meta" skills/meta-key "signed"] "yes")))))))

(deftest a-key-that-cannot-sign-is-reported-not-hidden
  (let [meta (skills/sign-manifest (first (:skills skills/catalog)) {:key "/nonexistent/key" :actor "a"})]
    (is (false? (get meta "signed")))
    (is (str/includes? (get meta "reason") "failed"))))
