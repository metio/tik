;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.args
  "The porcelain's input layer: flag parsing and the forgiving value
  grammar people actually type. Nobody should need to know EDN quoting to
  record a fact, so a bare word becomes a keyword, one complete EDN form
  is taken as EDN, and anything else is the literal string — informed,
  when a process declares a path's type, by that declaration.

  A leaf: it depends on the kernel's canonical reader, never on cli. File
  reads fail WELL (an ex-info dispatch-guarded turns into `tik: …` + exit
  1), so this namespace does no process control of its own."
  (:require [briko.edn :as bedn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.context :as context]
            [tik.shape :as shape]
            [tik.store-registry :as registry])
  (:import (java.io File)))

(def switch-flags
  "Flags that are on or off and never carry a value. A switch is true when
  present and leaves the next token alone, so `review --yes 00c050ab` keeps
  00c050ab as a positional. Read as a valued flag, it would bind :yes to
  the id, drop the id from the filter, and widen the batch to everything
  else that waits. A switch still takes the --flag=value form."
  #{"accept" "accept-trust" "all" "anchor" "apply" "batch" "changed" "dry-run" "edn" "force" "github" "help"
    "hidden" "list" "long" "no-repo" "published-only" "retire" "serve" "sign" "sqlite" "verbose" "verify" "watch" "webhook"
    "withdraw" "witness" "yes"})

(defn parse-args
  "argv -> {:pos [positional ...] :opts {flag value}}. A lone `--` ends
  the flags: every token after it is positional, however it starts —
  how an embedder passes text it did not write (a title, a ticket
  argument) without it ever being read as a flag."
  [args]
  (loop [args args pos [] opts {}]
    (if (empty? args)
      {:pos pos :opts opts}
      (let [[a & more] args]
        (cond
          (= "--" a)
          {:pos (into pos more) :opts opts}

          (not (str/starts-with? a "--"))
          (recur more (conj pos a) opts)
          ;; --flag=value: the value rides in the same token (the near-
          ;; universal CLI convention). Split on the first =, so
          ;; --actor=alice binds :actor, not the junk key :actor=alice —
          ;; parsing it wrong silently drops authorship (--actor), the
          ;; signing key (--key), or the derivation clock (--at).
          (str/includes? a "=")
          (let [i (str/index-of a "=")]
            (recur more pos
                   (assoc opts (keyword (subs a 2 i)) (subs a (inc i)))))
          ;; a switch, or a flag with no value (end of args, or another
          ;; option next), is boolean true — e.g. --apply
          (or (contains? switch-flags (subs a 2)) (empty? more) (str/starts-with? (first more) "--"))
          (recur more pos (assoc opts (keyword (subs a 2)) true))
          :else
          (recur (rest more) pos (assoc opts (keyword (subs a 2)) (first more))))))))

(defn store-prefix
  "argv split into the store name a leading `--store <name>` (or
  `--store=<name>`) gives and the rest. Only a flag BEFORE the verb names
  the store: after it, `--store` is the verb's own option (notify, the
  bridges). A leading `--store` without a name is an empty string, which
  the caller refuses."
  [argv]
  (let [[a b & more] argv]
    (cond
      (= "--store" a) (if (and (string? b) (not (str/starts-with? b "--")))
                        [b (vec more)]
                        ["" (vec (rest argv))])
      (and (string? a) (str/starts-with? a "--store=")) [(subs a 8) (vec (rest argv))]
      :else [nil (vec argv)])))

(defn actor
  "Who acts: --actor, else TIK_ACTOR, else the actor the registry names
  for the store chosen by name, else the login name."
  [opts]
  (or (:actor opts) (context/env "TIK_ACTOR")
      (:actor (registry/named-entry))
      (System/getProperty "user.name")))

(defn parse-key [s] (mapv keyword (str/split (shape/string :key s) #"\.")))

(defn parse-value
  "Forgiving: one complete EDN form is taken as EDN (bare words become
  keywords); anything else — multi-word prose, 31ffd53-style
  hex-with-letters, stray punctuation — is the literal string. Nobody
  should need to know EDN quoting to record a description."
  [s]
  (let [[v ok?] (try
                  ;; briko.edn scans the nesting first, so a recursion-bomb
                  ;; argument lands as a literal string instead of
                  ;; overflowing the reader; text with no form or more
                  ;; than one is refused the same way
                  [(bedn/read-string s {:max-bytes canonical/max-text-bytes
                                        :max-depth canonical/max-depth
                                        :readers canonical/edn-readers})
                   true]
                  (catch Exception _ [nil false]))]
    (cond
      ;; A parse failure, or empty/whitespace-only input that holds no
      ;; form — neither must land in a signed fact, so pass the literal
      ;; (possibly empty) string through untouched.
      (not ok?) s
      (symbol? v) (keyword (str v))
      :else v)))

(defn read-edn-file
  "EDN from a file, failing WELL: a malformed config names itself
  instead of exploding the reader. nil when the file is absent."
  [^File f]
  (when (.exists f)
    (try (canonical/parse (slurp f))
         (catch Exception e
           (throw (ex-info (str "malformed EDN in " f " — "
                                (ex-message e))
                           {:reason :config/malformed :file (str f)}
                           e))))))

(defn slurp-existing
  "Read a user-supplied file, failing cleanly if it is absent — never a
  raw FileNotFoundException surfaced as 'a bug in tik'. The ex-info
  dispatch-guarded turns into `tik: no such … file: …` + exit 1."
  [what path]
  (if (.exists (io/file path))
    (slurp path)
    (throw (ex-info (str "no such " what " file: " path)
                    {:reason :file/missing :what what :path (str path)}))))

(defn declared-string?
  "Does the process declare this fact path as a string type? Then a
  bare token the parser would keywordize is really the user's string."
  [proc path]
  (let [t (get-in proc [:process/facts path])]
    (boolean (or (= :string t)
                 (and (vector? t) (= :string (first t)))))))

(defn typed-value
  "parse-value informed by the DECLARED type: when the declaration
  says string and the raw text is a bare word (no explicit :colon),
  the raw text wins over keywordization — commit=a051932 lands as
  \"a051932\". Everything else parses exactly as before."
  [proc path raw]
  (let [parsed (parse-value raw)]
    (if (and (not (string? parsed))
             (or (declared-string? proc path)
                 ;; [:link <rel>] values are id REFERENCES — always
                 ;; strings. A uuid target starting with a letter would
                 ;; otherwise parse as a symbol and keywordize, breaking
                 ;; resolution (the leading ':' never matches a ticket id)
                 (= :link (first path))))
      ;; the declaration wants a string: bare hex, all-digit hashes,
      ;; words — the raw text IS the value (a quoted "..." already
      ;; parsed to a string and kept its EDN reading)
      (str/trim raw)
      parsed)))
