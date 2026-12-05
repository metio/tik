;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.keys
  "tik key: composite signing keys (ADR 0055, point 4).

  `tik key generate <file>` writes one new composite key file and prints
  its public key line on stdout, so `> key.pub` keeps it for
  `tik actor add`. `tik key public [<file>]` prints the public key line of
  an existing key file, by default the one --key or TIK_KEY names."
  (:require [tik.cli-core :refer [die signing-key]]
            [tik.composite-key :as ck]))

(def ^:private usage
  "usage: tik key generate <file> | tik key public [<file>] [--key K]")

(defn- refusing
  "Run f, turning a composite key refusal into die with its message."
  [f]
  (try
    (f)
    (catch clojure.lang.ExceptionInfo e
      (if (some-> (:reason (ex-data e)) namespace (= "composite-key"))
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
  "key generate <file> | key public [<file>]: make a composite key, or
  show the public key line of one."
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

      (die usage))))
