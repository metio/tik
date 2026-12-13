;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.keys
  "tik key: composite signing keys (ADR 0055, point 4).

  `tik key generate <file>` writes one new composite key file and prints
  its public key line on stdout, so `> key.pub` keeps it for
  `tik actor add`. `tik key public [<file>]` prints the public key line of
  an existing key file, by default the one --key or TIK_KEY names.
  `tik key sign <file>` signs the bytes of an event file, as `tik prepare`
  prints them, under `tik-event` with the key --key or TIK_KEY names, and
  prints the signature in base64 for `tik submit`."
  (:require [clojure.java.io :as io]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [die signing-key]]
            [tik.composite-key :as ck]
            [tik.event-signature :as event-signature])
  (:import (java.nio.file Files)
           (java.util Base64)))

(def ^:private usage
  "usage: tik key generate <file> | tik key public [<file>] [--key K] | tik key sign <event-file> [--key K]")

(defn- refusing
  "Run f, turning a composite key refusal into die with its message."
  [f]
  (try
    (f)
    (catch clojure.lang.ExceptionInfo e
      (if (some-> (:reason (ex-data e)) namespace #{"composite-key" "event-signature"})
        (die (str "tik key: " (ex-message e)))
        (throw e)))))

(defn- print-public!
  "Print the public key line of `public-key` on stdout and its
  fingerprint on stderr."
  [public-key]
  (println (ck/public-key-line public-key))
  (binding [*out* *err*]
    (println (str "fingerprint " (ck/fingerprint public-key)))))

(defn cmd-key
  "key generate <file> | key public [<file>] | key sign <event-file>:
  make a composite key, show the public key line of one, or sign an
  event's bytes with one."
  [{:keys [pos opts]}]
  (let [[sub file & more] pos]
    (when (seq more) (die usage))
    (case sub
      "generate"
      (do (when-not file (die usage))
          (refusing #(print-public! (:public-key (ck/generate! file)))))

      "public"
      (let [f (or file (signing-key opts)
                  (die (str "tik key public: name a key file, pass --key or set TIK_KEY; "
                            ck/generate-hint)))]
        (refusing #(print-public! (ck/public-key-of f))))

      "sign"
      (let [k (or (signing-key opts)
                  (die (str "tik key sign: pass --key or set TIK_KEY; " ck/generate-hint)))
            _ (when-not (and file (.isFile (io/file file))) (die usage))
            bs (Files/readAllBytes (.toPath (io/file file)))
            {:keys [signature fingerprint]}
            (refusing #(event-signature/signed k (canonical/address-of-bytes bs) bs))]
        (println (.encodeToString (Base64/getEncoder) ^bytes signature))
        (binding [*out* *err*]
          (println (str "fingerprint " fingerprint))))

      (die usage))))
