;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.build-info
  "The identity of this build, which `tik version --edn` and
  `tik-server version --edn` print: the commit it was built from and a
  digest of the kernel sources (`src/tik/*.cljc`), compiled in when the
  build compiles ahead of time. tik-server starts `tik` for every write,
  so it refuses a `tik` of another build (ADR 0048), and a derivation
  cached by another kernel is a miss.

  The commit comes from TIK_BUILD_COMMIT at build time, and is \"dev\"
  without it; the release workflow and dev/build-native.sh set it. The
  digest reads the kernel's source files from the class path, so it is
  the same for every runtime that loads the same kernel. A runtime that
  loads sources (babashka, a JVM REPL) computes both on first use."
  (:require [clojure.java.io :as io]
            [clojure.string :as str])
  (:import (java.io File)
           (java.security MessageDigest)))

(defn- hex
  "`bs` as lower-case hex."
  [^bytes bs]
  (str/join (map #(format "%02x" (bit-and (long %) 0xff)) bs)))

(defn- kernel-files
  "The kernel's source files, sorted by name, or nil when the class path
  holds them in no directory (a jar)."
  []
  (when-let [u (io/resource "tik/canonical.cljc")]
    (when (= "file" (.getProtocol u))
      (let [dir (.getParentFile (io/file u))]
        (sort-by #(.getName ^File %)
                 (filter #(str/ends-with? (.getName ^File %) ".cljc") (.listFiles dir)))))))

(defn kernel-digest-of
  "The SHA-256 over `files` (java.io.File, in order): each name, a line
  break, its bytes and a line break."
  [files]
  (let [md (MessageDigest/getInstance "SHA-256")]
    (doseq [^File f files]
      (.update md (.getBytes (str (.getName f) "\n") "UTF-8"))
      (.update md ^bytes (java.nio.file.Files/readAllBytes (.toPath f)))
      (.update md (.getBytes "\n" "UTF-8")))
    (str "sha256-" (hex (.digest md)))))

(defn- compute
  "This build's identity, read now."
  []
  {:commit (or (not-empty (System/getenv "TIK_BUILD_COMMIT")) "dev")
   :kernel (if-let [files (seq (kernel-files))] (kernel-digest-of files) "unknown")})

(defmacro ^:private identity-form
  "The identity as a constant while compiling ahead of time, else a call
  that reads it when the value is first asked for."
  []
  (if *compile-files* (compute) `(compute)))

(def ^:private identity*
  (delay (identity-form)))

(defn build-identity
  "{:commit :kernel} of this build."
  []
  @identity*)

(defn same-build?
  "Do the identities `a` and `b` name the same build? Both the commit and
  the kernel must match, so two builds of an unknown commit are still told
  apart by their kernels."
  [a b]
  (and (map? a) (map? b)
       (= (:commit a) (:commit b))
       (= (:kernel a) (:kernel b))
       (not= "unknown" (:kernel a))))

(defn cmd-version
  "version [--edn]: this build's commit and kernel digest."
  [{:keys [opts]}]
  (let [{:keys [commit kernel] :as id} (build-identity)]
    (if (:edn opts)
      (prn id)
      (println (str "tik " commit " (kernel " kernel ")")))))
