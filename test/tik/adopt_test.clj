;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.adopt-test
  "Adopting a process from a library: the definition's identity always
  travels, and the publisher's signature over it travels only when this
  store can already verify one — because `verify` fails a definition
  signed by nobody it recognizes, and handing back a store that fails its
  own audit is worse than arriving without the signature."
  (:require [briko.ssh-sign :as ssh-sign]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.adopt :as adopt]
            [tik.args :as args]
            [tik.canonical :as canonical]
            [tik.harness :as h]
            [tik.process :as process])
  (:import (java.io File)
           (java.nio.file Files)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- library!
  "A miniature process library: a definition, its archived canonical
  bytes, a publication signature over them, and the `actors` naming the
  publisher — the shape tik-processes publishes."
  []
  (let [root (h/temp-dir! "tik-library")
        key (io/file root "publisher")
        pub (h/keygen! key {:comment "pub"})
        src (io/file repo "processes/track.edn")
        proc (args/read-edn-file src)
        hash (process/process-hash proc)
        by-hash (doto (io/file root "processes" "by-hash") .mkdirs)
        archived (io/file by-hash (str hash ".edn"))]
    (io/copy src (io/file (doto (io/file root "processes") (.mkdirs))
                          "track.edn"))
    (spit archived (canonical/emit proc))
    (io/copy (ssh-sign/sign-bytes key (Files/readAllBytes (.toPath archived)) "tik-process")
             (io/file by-hash (str hash ".sig.deadbeef")))
    (spit (io/file root "actors")
          (str "publisher namespaces=\"tik-*\" " pub "\n"))
    {:root root :hash hash :definition proc
     :source (io/file root "processes" "track.edn")}))

(deftest the_definition_travels_and_the_signature_waits_for_trust
  (let [lib (library!)
        store (h/temp-dir! "tik-adopter")
        by-hash (io/file store "processes" "by-hash")
        sig-name (str (:hash lib) ".sig.deadbeef")]
    (testing "an adopter who does not know the publisher gets the rules only"
      (let [r (adopt/adopt-publication! (:definition lib)
                                        (io/file (:root lib)) store)]
        (is (:archived? r))
        (is (zero? (:signatures r)))
        (is (= 1 (:unverifiable r))
            "and is told a signature exists rather than left guessing")
        (is (.isFile (io/file by-hash (str (:hash lib) ".edn"))))
        (is (not (.exists (io/file by-hash sig-name)))
            "a signature no registered key verifies would fail this store's
             own `tik verify`, so it stays behind")))

    (testing "once the publisher is registered, the signature comes across"
      (io/copy (io/file (:root lib) "actors") (io/file store "actors"))
      (let [r (adopt/adopt-publication! (:definition lib)
                                        (io/file (:root lib)) store)]
        (is (= 1 (:signatures r)))
        (is (zero? (:unverifiable r)))
        (is (.isFile (io/file by-hash sig-name)))))))

(deftest a_forged_publication_signature_never_travels
  ;; the check is a real verification, not the presence of a file
  (let [lib (library!)
        store (h/temp-dir! "tik-adopter-forged")
        ^File sig (io/file (:root lib) "processes" "by-hash"
                           (str (:hash lib) ".sig.deadbeef"))]
    (io/copy (io/file (:root lib) "actors") (io/file store "actors"))
    (spit sig (str/replace (slurp sig) #"[A-Za-z]" "x"))
    (let [r (adopt/adopt-publication! (:definition lib)
                                      (io/file (:root lib)) store)]
      (is (zero? (:signatures r)))
      (is (= 1 (:unverifiable r)))
      (is (not (.exists (io/file store "processes" "by-hash"
                                 (str (:hash lib) ".sig.deadbeef"))))))))

(deftest a_library_without_an_archive_adopts_as_before
  (let [root (h/temp-dir! "tik-plain-library")
        src (io/file repo "processes/track.edn")
        proc (args/read-edn-file src)]
    (io/copy src (io/file (doto (io/file root "processes") (.mkdirs))
                          "track.edn"))
    (is (= {:archived? false}
           (adopt/adopt-publication! proc root (h/temp-dir! "tik-adopter-2"))))))

;; ------------------------------------------------------- runbook confinement

(defn- link! [at target]
  (Files/createSymbolicLink (.toPath (io/file at)) (.toPath (io/file target))
                            (make-array java.nio.file.attribute.FileAttribute 0)))

(defn- tree
  "Every path below home outside the store, as strings."
  [^File home ^File store]
  (let [s (str (.toPath store))]
    (into (sorted-set)
          (comp (map #(str (.toPath ^File %)))
                (remove #(or (= s %) (str/starts-with? % (str s "/")))))
          (file-seq home))))

(defn- confinement-home!
  "home/lib: a library holding processes/track.edn and kb/runbooks/;
  home/stores/s: the store; home/secret.txt and home/outside/: what a
  hint must never reach."
  []
  (let [home (h/temp-dir! "tik-adopt-home")
        lib (io/file home "lib")
        store (doto (io/file home "stores" "s") .mkdirs)
        rb (doto (io/file lib "kb" "runbooks") .mkdirs)
        outside (doto (io/file home "outside") .mkdirs)]
    (io/copy (io/file repo "processes/track.edn")
             (io/file (doto (io/file lib "processes") .mkdirs) "track.edn"))
    (spit (io/file home "secret.txt") "secret")
    (spit (io/file outside "secret.md") "secret")
    (spit (io/file rb "ok.md") "the runbook")
    (link! (io/file rb "link.md") (io/file home "secret.txt"))
    (link! (io/file lib "kb" "out") outside)
    {:home home :lib lib :store store}))

(defn- with-hints [hints]
  (assoc (args/read-edn-file (io/file repo "processes/track.edn"))
         :process/stages
         (vec (map-indexed (fn [i h] {:stage/id (keyword (str "s" i)) :hint h}) hints))))

(deftest a-hint-never-leads-outside-the-library-or-the-store
  (let [{:keys [home lib store]} (confinement-home!)
        abs (doto (File/createTempFile "tik-abs" ".md") .deleteOnExit)
        before (tree home store)
        bad ["../secret.txt" "../../x.md" (str abs) "kb/runbooks/link.md"
             "kb/out/secret.md" "kb/runbooks"]
        plan (adopt/runbook-plan (with-hints bad) lib store)]
    (is (= bad (mapv :hint (:refused plan))) "each refused by name")
    (is (every? (comp seq :reason) (:refused plan)))
    (is (empty? (:copy plan)))
    (is (zero? (adopt/adopt-runbooks! plan store)))
    (is (= before (tree home store)) "nothing appears outside the store")))

(deftest a-regular-runbook-is-copied-and-the-rest-is-skipped-quietly
  (let [{:keys [home lib store]} (confinement-home!)
        rb (doto (io/file store "kb" "runbooks") .mkdirs)
        _ (spit (io/file rb "kept.md") "the store's own")
        _ (spit (io/file lib "kb" "runbooks" "kept.md") "the library's")
        _ (spit (io/file lib "kb" "runbooks" "d.md") "would be planted")
        _ (link! (io/file rb "d.md") (io/file home "planted.md"))
        before (tree home store)
        plan (adopt/runbook-plan
              (with-hints ["kb/runbooks/ok.md" "kb/runbooks/missing.md" "kb/runbooks/ok.md"
                           "kb/runbooks/kept.md" "kb/runbooks/d.md"])
              lib store)]
    (is (empty? (:refused plan)) "a missing source or an occupied destination is no refusal")
    (is (= ["kb/runbooks/ok.md"] (mapv :hint (:copy plan))) "a shared hint is planned once")
    (is (= 1 (adopt/adopt-runbooks! plan store)))
    (is (= "the runbook" (slurp (io/file rb "ok.md"))))
    (is (= "rw-r--r--" (java.nio.file.attribute.PosixFilePermissions/toString
                        (Files/getPosixFilePermissions (.toPath (io/file rb "ok.md"))
                                                       (make-array java.nio.file.LinkOption 0)))))
    (is (= "the store's own" (slurp (io/file rb "kept.md"))))
    (is (Files/isSymbolicLink (.toPath (io/file rb "d.md"))) "the dangling link is left as it was")
    (is (not (.exists (io/file home "planted.md"))) "and nothing is written through it")
    (is (= before (tree home store)))))

(deftest adopt-refuses-an-escaping-hint-before-it-writes-anything
  (let [{:keys [home lib store]} (confinement-home!)
        src (io/file lib "processes" "track.edn")
        proc (args/read-edn-file src)
        bad (update proc :process/stages #(assoc-in (vec %) [0 :hint] "../secret.txt"))
        _ (spit src (pr-str bad))
        before (tree home store)
        r (h/run-tik! {:root store} "adopt" (str src))]
    (is (= 1 (:exit r)) (str (:out r) (:err r)))
    (is (str/includes? (:err r) "\"../secret.txt\""))
    (is (h/clean-output? (str (:out r) (:err r))))
    (is (not (.exists (io/file store "processes" "track.edn"))))
    (is (= before (tree home store)))
    (spit src (pr-str (update bad :process/stages #(assoc-in (vec %) [0 :hint] "kb/runbooks/ok.md"))))
    (let [r (h/run-tik! {:root store} "adopt" (str src))]
      (is (zero? (:exit r)) (str (:out r) (:err r)))
      (is (str/includes? (:out r) "(+ 1 runbook(s))"))
      (is (= before (tree home store))))))

(deftest lint-warns-of-a-hint-that-leaves-the-store
  (let [dir (h/temp-dir! "tik-lint-hint")
        f (io/file dir "p.edn")]
    (spit f (pr-str (with-hints ["/etc/passwd" "../x.md"])))
    (let [r (h/run-tik! {:root dir} "lint" (str f))
          out (str (:out r) (:err r))]
      (is (str/includes? out ":hint /etc/passwd leads outside the store"))
      (is (str/includes? out ":hint ../x.md leads outside the store")))))
