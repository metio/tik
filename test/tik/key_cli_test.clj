;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.key-cli-test
  "tik key generate, tik key public, and composite keys in tik actor add
  and tik actor check (ADR 0055, points 4 and 5), in process on the JVM
  and, where the openssl program has ML-DSA-87, under babashka."
  (:require [briko.process :as proc]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.composite-key :as ck]
            [tik.harness :as h])
  (:import (java.nio.file Files LinkOption)
           (java.nio.file.attribute PosixFilePermissions)))

(defn- run [root & args]
  (h/with-cli-root root #(cli/run-argv (mapv str args))))

(defn- perms [f]
  (PosixFilePermissions/toString
   (Files/getPosixFilePermissions (.toPath (io/file f)) (make-array LinkOption 0))))

(defn- chmod! [f p]
  (Files/setPosixFilePermissions (.toPath (io/file f)) (PosixFilePermissions/fromString p)))

(defn- key-pair!
  "A composite key file and its public key line file in `dir`."
  [dir]
  (let [k (io/file dir "key")
        r (run dir "key" "generate" k)
        pub (io/file dir "key.pub")]
    (is (zero? (:exit r)) (:err r))
    (spit pub (:out r))
    {:key (str k) :pub (str pub) :line (str/trim (:out r))}))

(defn- actors [root] (slurp (io/file root "actors")))

(deftest key-generate-writes-one-private-file-and-prints-its-public-line
  (let [d (h/temp-dir! "keys")
        k (io/file d "key")
        r (run d "key" "generate" k)]
    (is (zero? (:exit r)) (:err r))
    (is (= "rw-------" (perms k)))
    (is (re-matches #"mldsa87-p384 [A-Za-z0-9+/]+=*\n" (:out r)) "stdout is the public key line only")
    (is (re-find #"fingerprint [0-9a-f]{64}" (:err r)))
    (is (= ["key"] (vec (.list d))))
    (testing "public reads the same line back, from the file or from --key"
      (is (= (:out r) (:out (run d "key" "public" k))))
      (is (= (:out r) (:out (run d "key" "public" "--key" k)))))
    (testing "a second generate never replaces the key"
      (let [before (slurp k)
            again (run d "key" "generate" k)]
        (is (= 1 (:exit again)))
        (is (str/includes? (:err again) "already exists"))
        (is (= before (slurp k)))))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} key-public-refuses-what-is-no-private-composite-key
  (let [d (h/temp-dir! "keys")
        {:keys [key pub]} (key-pair! d)]
    (testing "a key file others may read"
      (chmod! key "rw-r--r--")
      (let [r (run d "key" "public" key)]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "group and others must not have access") (:err r))
        (is (str/blank? (:out r)))))
    (testing "an OpenSSH P-384 key"
      (let [ssh (io/file d "id_ecdsa")]
        (proc/run ["ssh-keygen" "-q" "-t" "ecdsa" "-b" "384" "-N" "" "-C" "" "-f" (str ssh)]
                  {:timeout-ms 30000})
        (let [r (run d "key" "public" "--key" ssh)]
          (is (= 1 (:exit r)))
          (is (str/includes? (:err r) "OpenSSH private key (ecdsa-sha2-nistp384)") (:err r))
          (is (str/includes? (:err r) "tik key generate")))))
    (testing "the public key line file"
      (chmod! pub "rw-------")
      (let [r (run d "key" "public" pub)]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "a composite public key, not its private key") (:err r))))
    (testing "no key at all"
      (let [r (h/run-tik! {:root d :env {"TIK_KEY" ""}} "key" "public")]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "TIK_KEY"))))))

(deftest key-usage-is-refused
  (let [d (h/temp-dir! "keys")]
    (doseq [args [["key"] ["key" "generate"] ["key" "rotate" "x"] ["key" "generate" "a" "b"]]]
      (let [r (apply run d args)]
        (is (= 1 (:exit r)) (pr-str args))
        (is (str/includes? (:err r) "usage: tik key") (pr-str args))))))

(deftest actor-add-registers-a-composite-key-for-the-namespaces-it-names
  (let [d (h/temp-dir! "store")
        {:keys [pub line]} (key-pair! d)
        r (run d "actor" "add" "alice" pub "--namespaces" "tik-process,tik-event")]
    (is (zero? (:exit r)) (:err r))
    (is (= (str "alice namespaces=\"tik-event,tik-process\" " line "\n") (actors d)))
    (is (= 1 (count (ck/keys-for (actors d) "alice" "tik-event"))))
    (is (empty? (ck/keys-for (actors d) "alice" "tik-witness")))
    (is (str/includes? (:out (run d "actor" "check")) "ok 1 composite key"))))

(deftest actor-add-refuses-a-composite-key-without-exact-namespaces
  (let [d (h/temp-dir! "store")
        {:keys [pub]} (key-pair! d)]
    (doseq [[args phrase] [[[] "pass --namespaces"]
                           [["--namespaces" "tik-*"] "pattern"]
                           [["--namespaces" "tik-event,tik-*"] "pattern"]
                           [["--namespaces" "tik-evnt"] "unknown namespace"]
                           [["--namespaces" "tik-event,tik-event"] "once"]
                           [["--namespaces" "tik-event,"] "empty entry"]]]
      (let [r (apply run d "actor" "add" "alice" pub args)]
        (is (= 1 (:exit r)) (pr-str args))
        (is (str/includes? (:err r) phrase) (str (pr-str args) " -> " (:err r)))))
    (is (not (.exists (io/file d "actors"))) "nothing was registered")))

(deftest actor-add-registers-a-composite-key-once
  (let [d (h/temp-dir! "store")
        {:keys [pub]} (key-pair! d)]
    (is (zero? (:exit (run d "actor" "add" "alice" pub "--namespaces" "tik-event"))))
    (doseq [who ["alice" "mallory"]]
      (let [r (run d "actor" "add" who pub "--namespaces" "tik-witness")]
        (is (= 1 (:exit r)) who)
        (is (str/includes? (:err r) "already registered for alice") (:err r))))
    (is (= 1 (count (str/split-lines (actors d)))))))

(deftest actor-add-refuses-bad-names-and-bad-key-files
  (let [d (h/temp-dir! "store")
        {:keys [key pub]} (key-pair! d)
        ssh (io/file d "id")
        ssh-pub (h/keygen! ssh)
        garbled (io/file d "garbled.pub")
        garbled-ssh (io/file d "garbled-ssh.pub")]
    (spit garbled "mldsa87-p384 AAAA\n")
    (spit garbled-ssh "ssh-ed25519 AAAA\nalice ssh-ed25519 AAAA\n")
    (doseq [[args phrase] [[["a,b" pub "--namespaces" "tik-event"] "invalid actor name"]
                           [["*" pub "--namespaces" "tik-event"] "invalid actor name"]
                           [["alice" garbled "--namespaces" "tik-event"] "is not one mldsa87-p384 public key line"]
                           [["alice" key "--namespaces" "tik-event"] "holds a private key"]
                           [["alice" garbled-ssh] "is not one OpenSSH public key"]
                           [["alice" (str ssh ".pub") "--namespaces" "tik-event"] "--namespaces is for composite keys"]]]
      (let [r (apply run d "actor" "add" args)]
        (is (= 1 (:exit r)) (pr-str args))
        (is (str/includes? (:err r) phrase) (str (pr-str args) " -> " (:err r)))
        (is (not (str/includes? (:err r) "PRIVATE KEY")) "a private key is never echoed")))
    (testing "an OpenSSH key still registers for tik-*"
      (is (zero? (:exit (run d "actor" "add" "seb" (str ssh ".pub")))))
      (is (str/includes? (actors d) (str "seb namespaces=\"tik-*\" " (str/trim ssh-pub)))))))

(deftest actor-add-takes-the-composite-types-from-the-table
  (let [d (h/temp-dir! "store")
        pub (io/file d "key.pub")
        add #(run d "actor" "add" "alice" pub "--namespaces" "tik-event")]
    (spit pub "slhdsa-x AAAA\n")
    (is (str/includes? (:err (add)) "is not one OpenSSH public key"))
    (with-redefs [ck/key-types (conj ck/key-types {:type "slhdsa-x" :scheme {:public-key-bytes 64}
                                                   :fingerprint :typed})]
      (is (str/includes? (:err (add)) "is not one mldsa87-p384 or slhdsa-x public key line")))
    (is (not (.exists (io/file d "actors"))) "nothing was registered")))

(deftest actor-check-reports-composite-lines-that-grant-nothing
  (let [d (h/temp-dir! "store")
        {:keys [line]} (key-pair! d)]
    (spit (io/file d "actors")
          (str "# registry\n"
               "alice namespaces=\"tik-*\" " line "\n"
               "bob namespaces=\"tik-event\" mldsa87-p384 AAAA\n"))
    (let [r (run d "actor" "check")]
      (is (= 1 (:exit r)))
      (is (str/includes? (:out r) "actors:2: namespaces=\"tik-*\" holds a pattern") (:out r))
      (is (str/includes? (:out r) "actors:3: not a mldsa87-p384 public key") (:out r))
      (is (str/includes? (:err r) "2 composite key lines grant nothing")))
    (testing "an empty or missing registry is fine"
      (let [e (h/temp-dir! "empty")]
        (is (= {:exit 0 :out "ok 0 composite keys\n" :err ""} (run e "actor" "check")))))))

(defn- openssl-has-ml-dsa-87? []
  (let [r (proc/run ["openssl" "list" "-signature-algorithms"] {:timeout-ms 10000})]
    (and (zero? (:exit r)) (str/includes? (:out r) "ML-DSA-87"))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} babashka-generates-and-reads-composite-keys-through-openssl
  (let [d (h/temp-dir! "bb-keys")
        k (io/file d "key")
        gen (h/run-tik-process! {:root d} "key" "generate" k)]
    (if (openssl-has-ml-dsa-87?)
      (do (is (zero? (:exit gen)) (:err gen))
          (is (= "rw-------" (perms k)))
          (testing "the JVM reads the key babashka wrote to the same public key"
            (is (= (:out gen) (:out (run d "key" "public" k)))))
          (testing "babashka refuses an OpenSSH key"
            (let [ssh (io/file d "id")
                  _ (h/keygen! ssh)
                  r (h/run-tik-process! {:root d} "key" "public" "--key" ssh)]
              (is (= 1 (:exit r)))
              (is (str/includes? (:err r) "OpenSSH private key (ssh-ed25519)") (:err r)))))
      (do (println "SKIPPED: this openssl has no ML-DSA-87; babashka cannot make a composite key")
          (is (= 1 (:exit gen)))
          (is (str/includes? (:err gen) "ML-DSA-87 backend openssl failed") (:err gen))
          (is (not (.exists k)) "no key file is left behind")))))

(deftest ^{:ci-full "babashka signs through openssl, and the LibreSSL of macOS has no ML-DSA"} a-generated-key-signs-writes-in-both-runtimes
  ;; a babashka process signs through openssl, this JVM through its own code
  (let [d (h/temp-dir! "store")
        k (io/file (h/temp-dir! "keys") "key")]
    (is (zero? (:exit (run (.getParentFile k) "key" "generate" k))))
    (io/copy (io/file "processes/track.edn")
             (io/file (doto (io/file d "processes") (.mkdirs)) "track.edn"))
    ;; the store grants the key to the actor both writes are by, so that
    ;; derivation credits them
    (spit (io/file d "actors") (str (ck/actors-line "tester" ["tik-event"] (ck/public-key-of (str k))) "\n"))
    (h/signs-no-definitions! d)
    (doseq [r [(h/run-tik-process! {:root d :actor "tester" :env {"TIK_KEY" (str k)}} "new" "track" "--title" "a ticket")
               (h/with-cli-root d #(cli/run-argv ["new" "track" "--title" "a ticket" "--key" (str k) "--actor" "tester"]))]]
      (is (zero? (:exit r)) (:err r)))
    (let [names (for [^java.io.File t (.listFiles (io/file d "tickets"))
                      ^java.io.File f (.listFiles (io/file t "events"))]
                  (.getName f))]
      (is (= 2 (count (filter #(str/ends-with? % ".edn") names))))
      (is (= 2 (count (filter #(str/includes? % ".csig.") names))) (pr-str names)))))
