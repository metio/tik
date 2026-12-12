;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.authserv
  "Which verifiers' Authentication-Results tik trusts: the `:authserv-id`
  of a mail config, judged and compiled into a matcher. Pure, and apart
  from the message parsers of tik.mail, so a server that checks a
  mailbox config at start links no mail parser."
  (:require [clojure.string :as str]))

;; `:authserv-id` names the verifier whose Authentication-Results tik
;; trusts: a string (exact, case-insensitive), a `{:pattern "…"}` map, or
;; a collection of both. A pattern is matched against the WHOLE id, never
;; a part of it, and is held to a small grammar that can only describe
;; host names under a fixed domain: literal letters, digits and `-`, `\.`,
;; `\d`, character classes of letters, digits and `-`, groups with `|`
;; inside them, and the quantifiers `? * + {n} {n,} {n,m}`. It must end in
;; a literal `\.label\.label`, so every id it accepts ends in that domain.
;; `.`, `^`, `$`, a top-level `|`, inline flags and every other construct
;; are refused: each would let a pattern accept ids nobody meant to trust.

(defn- pattern-tokens
  "The tokens of a pattern source under the grammar above, or a string
  saying what is refused. Each token is [kind text], kind one of :lit
  (one literal character, an escaped dot read as `.`), :class, :quant, :open,
  :close and :alt."
  [^String src]
  (let [n (count src)
        lit? #(re-matches #"[A-Za-z0-9-]" (str %))]
    (loop [i 0 acc []]
      (if (>= i n)
        acc
        (let [c (.charAt src i)]
          (cond
            (lit? c) (recur (inc i) (conj acc [:lit (str c)]))

            (= c \\)
            (case (when (< (inc i) n) (.charAt src (inc i)))
              \. (recur (+ i 2) (conj acc [:lit "."]))
              \d (recur (+ i 2) (conj acc [:class "\\d"]))
              (str "the escape " (subs src i (min n (+ i 2))) " is not allowed; only \\. and \\d are"))

            (= c \[)
            (let [close (str/index-of src "]" i)
                  body (when close (subs src (inc i) close))]
              (if (and body (re-matches #"[A-Za-z0-9-]+" body))
                (recur (inc close) (conj acc [:class (subs src i (inc close))]))
                "a character class may hold only letters, digits and ranges, as in [0-9]"))

            (#{\? \* \+} c) (recur (inc i) (conj acc [:quant (str c)]))

            (= c \{)
            (if-let [[q] (re-find #"^\{[0-9]+(,[0-9]*)?\}" (subs src i))]
              (recur (+ i (count q)) (conj acc [:quant q]))
              "a { must start a quantifier such as {1,3}")

            (= c \()
            (if (str/starts-with? (subs src i) "(?:")
              (recur (+ i 3) (conj acc [:open "(?:"]))
              (if (= (when (< (inc i) n) (.charAt src (inc i))) \?)
                "inline flags and look-arounds are not allowed; use (…) or (?:…)"
                (recur (inc i) (conj acc [:open "("]))))

            (= c \)) (recur (inc i) (conj acc [:close ")"]))
            (= c \|) (recur (inc i) (conj acc [:alt "|"]))
            (#{\^ \$} c) (str c " is not allowed; a pattern always matches the whole id")
            (= c \.) "an unescaped . matches any character; write \\. for a dot"
            :else (str "the character " (pr-str (str c)) " is not allowed")))))))

(defn- structure-problem
  "What is wrong with a token list's structure: unbalanced groups, a
  top-level `|`, a quantifier with nothing to repeat, or a tail that does
  not fix the domain."
  [tokens]
  (let [depths (reductions (fn [d [k]] (case k :open (inc d) :close (dec d) d)) 0 tokens)]
    (cond
      (some neg? depths) "a ) closes no group"
      (not (zero? (last depths))) "a ( is never closed"
      (some (fn [[[k] d]] (and (= k :alt) (zero? d))) (map vector tokens depths))
      "a top-level | would accept either side on its own; put the alternatives in a group"
      (some (fn [[[a] [b]]] (and (= b :quant) (#{:quant :open :alt} a)))
            (partition 2 1 (cons [:open] tokens)))
      "a quantifier must follow a character, a class or a group"
      :else
      (let [tail (->> (reverse tokens)
                      (take-while (fn [[k]] (= k :lit)))
                      reverse
                      (map second)
                      str/join)]
        (when-not (re-matches #"[A-Za-z0-9-]*\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+" tail)
          (str "a pattern must end in a literal domain such as \\.example\\.org,"
               " so every id it accepts ends in that domain"))))))

(defn pattern-problem
  "Why a `{:pattern …}` source is refused as an authserv-id pattern, or
  nil when it is sound."
  [src]
  (cond
    (not (string? src)) ":pattern must be a string"
    (str/blank? src) ":pattern must not be blank"
    :else
    (let [tokens (pattern-tokens src)
          problem (if (string? tokens) tokens (structure-problem tokens))
          compiled (when-not problem
                     (try (java.util.regex.Pattern/compile src java.util.regex.Pattern/CASE_INSENSITIVE)
                          (catch java.util.regex.PatternSyntaxException e (ex-message e))))]
      (cond
        problem (str ":pattern " (pr-str src) ": " problem)
        (string? compiled) (str ":pattern " (pr-str src) " does not compile: " compiled)
        (.matches (.matcher ^java.util.regex.Pattern compiled ""))
        (str ":pattern " (pr-str src) " matches the empty id")))))

(defn- id-specs
  "The entries of an `:authserv-id` value: a collection's elements, or the
  value itself. A `{:pattern …}` map is one entry, not a collection."
  [a]
  (if (and (coll? a) (not (map? a))) (vec a) [a]))

(defn authserv-id-problems
  "Every problem of an `:authserv-id` value, as strings; empty when it may
  be used. Strict: a blank or missing id is a problem, as is anything
  that is neither a string nor a sound `{:pattern …}` map."
  [a]
  (let [specs (id-specs a)]
    (if (or (nil? a) (empty? specs))
      [":dkim needs :authserv-id, the id the receiving MX stamps on Authentication-Results"]
      (vec (distinct
            (keep (fn [spec]
                    (cond
                      (string? spec)
                      (when (str/blank? spec)
                        ":dkim needs :authserv-id, the id the receiving MX stamps on Authentication-Results")

                      (map? spec)
                      (if (not= #{:pattern} (set (keys spec)))
                        (str ":authserv-id map " (pr-str spec) " must be {:pattern \"…\"} and nothing else")
                        (pattern-problem (:pattern spec)))

                      :else
                      (str ":authserv-id " (pr-str spec)
                           " must be a string, a {:pattern \"…\"} map or a collection of them")))
                  specs))))))

(defn authserv-matcher
  "A predicate over an authserv-id (already lower-cased) that holds when
  the id is trusted by an `:authserv-id` value, or nil when the value
  names no id at all. Blank strings are dropped, so a nil or blank id
  never survives as a match for a forged blank one. A refused pattern or
  a value of the wrong kind throws: the gate fails closed on a config it
  cannot read."
  [a]
  (let [specs (remove #(and (string? %) (str/blank? %)) (when (some? a) (id-specs a)))
        bad (seq (remove #(re-find #"needs :authserv-id" %) (authserv-id-problems specs)))]
    (when bad
      (throw (ex-info (str "the :dkim :authserv-id is refused: " (str/join "; " bad))
                      {:reason :dkim/bad-authserv-id})))
    (when (seq specs)
      (let [exact (into #{} (comp (filter string?) (map str/lower-case)) specs)
            patterns (mapv #(java.util.regex.Pattern/compile
                             (:pattern %) java.util.regex.Pattern/CASE_INSENSITIVE)
                           (filter map? specs))]
        (fn [id]
          (boolean
           (and (string? id) (not (str/blank? id))
                (or (contains? exact id)
                    (some #(.matches (.matcher ^java.util.regex.Pattern % ^String id)) patterns)))))))))

