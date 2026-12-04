;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pin-policy
  "Which process definitions a write may pin (ADR 0054), read from the
  store's `definitions.edn`:

    {:pin :published}

  A ticket is judged by the definition it pins, so pinning one is the
  moment a store accepts those rules. `:pin` names what the pinned
  definition needs before a `:ticket/create` or `:process/migrate` event
  may name it:

  - `:any` - nothing; the store does not sign its definitions.
  - `:published` - a tik-process signature (`tik process sign`) by a
    registered actor that verifies over the archived definition.
  - `:published-by-another` - such a signature by a registered actor
    other than the one writing the event, so nobody mints under rules
    only they vouch for.

  Without the file, a store whose `actors` file registers an actor
  requires `:published`, and any other store requires nothing:
  publication is a signature by an actor `actors` registers, so without
  one no definition could ever be published and the rule could never be
  met. A caller may raise
  the requirement for one write (`tik new --published-only`, and every
  mint over MCP) but never lower it. A file that does not read as exactly
  this shape is malformed and refuses every pin, because a store whose
  author asked for more must not quietly get less.

  Everything here is pure: the caller says who published a definition."
  (:require [clojure.string :as str]
            [tik.canonical :as canonical]))

(def requirements
  "The requirements a store or a caller may name, least strict first."
  [:any :published :published-by-another])

(def ^:private rank
  (zipmap requirements (range)))

(def ^:private policy-keys #{:pin})

(defn parse
  "The policy in `text` as {:pin <requirement>}, or {::malformed \"why\"}.
  nil text is no policy and reads as nil."
  [text]
  (when (some? text)
    (let [form (try (canonical/parse (str text))
                    (catch Exception e {::unreadable (ex-message e)}))
          bad (fn [why] {::malformed why})]
      (cond
        (and (map? form) (::unreadable form))
        (bad (str "definitions.edn does not read as EDN: " (::unreadable form)))

        (not (map? form)) (bad "definitions.edn is a map {:pin <requirement>}")

        (seq (remove policy-keys (keys form)))
        (bad (str "definitions.edn has keys tik does not know: "
                  (str/join ", " (sort (map pr-str (remove policy-keys (keys form)))))))

        (not (contains? rank (:pin form)))
        (bad (str ":pin is one of " (str/join ", " (map pr-str requirements))
                  ", not " (pr-str (:pin form))))

        :else {:pin (:pin form)}))))

(defn malformed
  "Why the parsed policy is malformed, or nil."
  [policy]
  (::malformed policy))

(defn stricter
  "The stricter of two requirements; nil stands for none."
  [a b]
  (cond (nil? a) b
        (or (nil? b) (>= (rank a) (rank b))) a
        :else b))

(defn requirement
  "What a pinned definition needs in a store whose parsed `policy` is
  this (nil without definitions.edn) and whose `actors` file registers
  an actor when `actors?`, raised to `floor` (nil, or a requirement the caller asks
  for). A malformed policy has no requirement; `refusal` refuses it."
  [policy actors? floor]
  (when-not (malformed policy)
    (stricter (or (:pin policy) (if actors? :published :any)) floor)))

(defn refusal
  "Why `actor` may not write an event pinning the definition `hash` that
  the actors in `publishers` signed, under the parsed `policy` with the
  store's `actors?` and the caller's `floor`; nil when the pin is
  allowed. A refusal is {:reason kw :message text}."
  [{:keys [policy actors? floor hash actor publishers]}]
  (if-let [why (malformed policy)]
    {:reason :pin/malformed-policy
     :message (str why " - fix definitions.edn before minting")}
    (let [need (requirement policy actors? floor)
          others (disj (set publishers) actor)]
      (case need
        :any nil
        :published
        (when (empty? publishers)
          {:reason :pin/unpublished
           :message (str hash " is not published: no actor registered in actors has"
                         " signed it with tik process sign")})
        :published-by-another
        (when (empty? others)
          {:reason :pin/self-published
           :message (str hash " is not published by anyone but " actor
                         " - a definition its own minter alone signed would let"
                         " them approve their own rules")})))))
