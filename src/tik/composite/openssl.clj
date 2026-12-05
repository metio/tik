;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.composite.openssl
  "The ML-DSA-87 half of tik.composite through the openssl program
  (3.5 or later), for babashka, which carries the JDK's ML-DSA without a
  way to pass a FIPS 204 context string and cannot load BouncyCastle.

  The private key reaches openssl on stdin only, as a seed-only PKCS#8
  structure (RFC 9881); the message, public key and signature travel
  through files in a private temporary directory that is removed after
  each call."
  (:require [briko.fs :as fs]
            [briko.process :as proc]
            [clojure.string :as str])
  (:import (java.io ByteArrayOutputStream)
           (java.nio.file Files Paths)
           (java.security SecureRandom)
           (java.util Arrays)))

(def ^:private spki-header
  "The DER prefix of an ML-DSA-87 SubjectPublicKeyInfo: the
  AlgorithmIdentifier id-ml-dsa-87 (2.16.840.1.101.3.4.3.19) and a
  2592-byte BIT STRING."
  (byte-array (map unchecked-byte
                   [0x30 0x82 0x0a 0x32 0x30 0x0b 0x06 0x09 0x60 0x86 0x48
                    0x01 0x65 0x03 0x04 0x03 0x13 0x03 0x82 0x0a 0x21 0x00])))

(def ^:private seed-pkcs8-header
  "The DER prefix of a seed-only ML-DSA-87 PKCS#8 private key (RFC 9881):
  version 0, id-ml-dsa-87, and the 32-byte seed as the [0] choice."
  (byte-array (map unchecked-byte
                   [0x30 0x34 0x02 0x01 0x00 0x30 0x0b 0x06 0x09 0x60 0x86
                    0x48 0x01 0x65 0x03 0x04 0x03 0x13 0x04 0x22 0x80 0x20])))

(def ^:private timeout-ms 30000)

(defn- concat-bytes ^bytes [& parts]
  (let [out (ByteArrayOutputStream.)]
    (doseq [^bytes p parts] (.write out p 0 (alength p)))
    (.toByteArray out)))

(defn- file [dir name] (str dir "/" name))

(defn- read-bytes ^bytes [path]
  (Files/readAllBytes (Paths/get ^String path (make-array String 0))))

(defn- context-option [^bytes ctx]
  (str "hexcontext-string:"
       (str/join (map #(format "%02x" (bit-and 0xff %)) ctx))))

(defn- refuse! [what result]
  (throw (ex-info (str "openssl could not " what ": " (:err result))
                  (select-keys result [:exit :err :launched? :timed-out?]))))

(defn sign
  "The hedged ML-DSA-87 signature of the key expanded from the 32-byte
  `seed` over `message` with the context string `ctx`. openssl draws the
  randomness itself, so `_random` is not used."
  ^bytes [^bytes seed ^bytes ctx ^bytes message ^SecureRandom _random]
  (fs/with-private-temp-dir
    {:prefix "tik-composite-"}
    (fn [dir]
      (let [key-der (concat-bytes seed-pkcs8-header seed)]
        (try
          (fs/write-private! (file dir "m") message)
          (let [r (proc/run ["openssl" "pkeyutl" "-sign" "-rawin"
                             "-inkey" "/dev/stdin" "-keyform" "DER"
                             "-in" (file dir "m") "-out" (file dir "sig")
                             "-pkeyopt" (context-option ctx)]
                            {:in key-der :timeout-ms timeout-ms})]
            (when-not (zero? (:exit r)) (refuse! "sign" r))
            (read-bytes (file dir "sig")))
          (finally (Arrays/fill key-der (byte 0))))))))

(defn verify
  "Whether `signature` is an ML-DSA-87 signature by the raw 2592-byte
  `public-key` over `message` with the context string `ctx`. openssl
  answers 1 both for a signature that does not verify and for input it
  cannot read, which is false here either way; a program that cannot be
  started or overruns its deadline is refused instead of answered."
  [^bytes public-key ^bytes ctx ^bytes message ^bytes signature]
  (fs/with-private-temp-dir
    {:prefix "tik-composite-"}
    (fn [dir]
      (fs/write-private! (file dir "pk") (concat-bytes spki-header public-key))
      (fs/write-private! (file dir "m") message)
      (fs/write-private! (file dir "sig") signature)
      (let [r (proc/run ["openssl" "pkeyutl" "-verify" "-rawin" "-pubin"
                         "-inkey" (file dir "pk") "-keyform" "DER"
                         "-in" (file dir "m") "-sigfile" (file dir "sig")
                         "-pkeyopt" (context-option ctx)]
                        {:timeout-ms timeout-ms})]
        (case (long (:exit r))
          0 true
          1 false
          (refuse! "verify" r))))))
