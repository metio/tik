;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.delegation
  "Which events a delegation covers (ADR 0037, ADR 0068).

  A delegation is an `:attestation/add` on an identity-registry ticket
  whose body has one of two forms. The manifest form names the exact
  events it approves by the SHA-512 of their stored bytes, and nothing
  else:

      {:claim :delegation
       :delegation/events #{\"sha512-<128 hex>\" …}}

  The key form names a throwaway key and bounds what that key may sign:

      {:claim :delegation
       :delegation/public-key \"mldsa87-p384 …\"  the throwaway key
       :delegation/not-after #inst \"…\"          at most five minutes on
       :delegation/scope #{[ticket head] …}      the heads the reviewer saw
       :delegation/facts #{[:review :verdict]}}  what the key may assert

  tik writes the manifest form alone and reads both. The covered event's
  own `:event/actor` is the delegator in either form, so nobody vouches
  for another actor's events. This namespace judges the shape of a
  delegation and whether it covers an event (`covers?` for the key form,
  `names?` for a manifest), from the events alone. Whether the delegation's signature is the delegator's,
  and whether it was touched, is the audit's question: a delegation that
  does not pass it covers nothing however well it is formed.

  Pure and total: a value that is not a well-formed delegation, or not an
  event, is declined, never thrown on."
  (:require [tik.canonical :as canonical]
            [tik.identity :as identity]
            [tik.shape :as shape])
  #?(:clj (:import (java.time Duration Instant))))

(def claim-type :delegation)

(def max-window
  "The longest a delegation may stay valid: long enough to sign one batch."
  (Duration/ofMinutes 5))

(def digest-prefix
  "The prefix of an event digest in a manifest delegation."
  "sha512-")

(def max-digests
  "The most events one manifest delegation may name, which keeps its bytes
  near 560 KB."
  4096)

(defn digest
  "The digest a manifest delegation names an event by: `sha512-` and the
  hex SHA-512 of the event's stored bytes `b`. SHA-512 keeps the credit of
  a named event at the strength of the composite signature, whose own
  pre-hash it is."
  ^String [^bytes b]
  (canonical/address-with {:prefix digest-prefix :algorithm "SHA-512"} b))

(defn- event-digest? [x]
  (boolean (and (string? x) (re-matches #"sha512-[0-9a-f]{128}" x))))

(defn- instant? [x] (instance? Instant x))

(defn- fact-path? [p]
  (and (vector? p) (seq p) (every? keyword? p)))

(defn- scope-pair? [p]
  (and (vector? p) (= 2 (count p))
       (uuid? (first p))
       (string? (second p))))

(defn- composite-public-key-line?
  "Whether `s` has the shape of a composite public key line,
  `mldsa87-p384 <base64>` (ADR 0055). Whether the base64 holds a key is
  for the verifier, which decodes it."
  [s]
  (boolean (and (string? s) (re-matches #"mldsa87-p384 [A-Za-z0-9+/]+={0,2}" s))))

(defn- manifest-problems
  "What keeps a manifest delegation by `actor` with the claim `body` from
  naming anything."
  [actor body]
  (let [events (:delegation/events body)]
    (cond-> []
      (not (identity/principal? actor))
      (conj :delegation/bad-actor)
      (not= #{:claim :delegation/events} (set (keys body)))
      (conj :delegation/mixed-form)
      (not (and (shape/plain-set? events) (seq events) (every? event-digest? events)))
      (conj :delegation/bad-events)
      (and (set? events) (< (long max-digests) (count events)))
      (conj :delegation/too-many-events))))

(defn- key-problems
  "What keeps a delegation of the key form from covering anything."
  [{:keys [actor at public-key not-after scope facts]}]
  (cond-> []
    (not (identity/principal? actor))
    (conj :delegation/bad-actor)
    (not (or (composite-public-key-line? public-key)
             (identity/public-key-line? public-key)))
    (conj :delegation/bad-public-key)
    (not (and (instant? at) (instant? not-after)))
    (conj :delegation/no-expiry)
    (and (instant? at) (instant? not-after) (.isBefore ^Instant not-after ^Instant at))
    (conj :delegation/expires-before-it-starts)
    (and (instant? at) (instant? not-after)
         (.isAfter ^Instant not-after (.plus ^Instant at ^Duration max-window)))
    (conj :delegation/window-too-long)
    (not (and (set? scope) (seq scope) (every? scope-pair? scope)))
    (conj :delegation/bad-scope)
    (not (and (set? facts) (seq facts) (every? fact-path? facts)))
    (conj :delegation/bad-facts)))

(defn delegations
  "Every delegation claimed on `registry-events`, each with the event that
  claimed it, its `:form` (:manifest or :key) and the `:problems` that keep
  it from covering anything. A body that carries `:delegation/events` is a
  manifest, whatever else it carries."
  [registry-events]
  (if-not (sequential? registry-events)
    []
    (into []
          (comp (filter shape/plain-map?)
                (filter #(= :attestation/add (:event/type %)))
                (filter #(and (shape/plain-map? (:event/body %))
                              (= claim-type (get-in % [:event/body :claim]))))
                (map (fn [e]
                       (let [b (:event/body e)
                             manifest? (contains? b :delegation/events)
                             d {:form (if manifest? :manifest :key)
                                :actor (:event/actor e)
                                :at (:event/at e)
                                :event (:event/id e)
                                :ticket (:event/ticket e)
                                :public-key (:delegation/public-key b)
                                :not-after (:delegation/not-after b)
                                :scope (:delegation/scope b)
                                :facts (:delegation/facts b)
                                :events (:delegation/events b)}]
                         (assoc d :problems (if manifest?
                                              (manifest-problems (:actor d) b)
                                              (key-problems d)))))))
          registry-events)))

(defn covers?
  "Whether the well-formed delegation `d` of the key form covers `event`: a fact assertion
  by the delegator, claimed inside the delegation's window, on a ticket
  and parent the scope names, for a path the delegation allows."
  [d event]
  (boolean
   (and (shape/plain-map? d)
        (shape/plain-map? event)
        (empty? (:problems d))
        (= :fact/assert (:event/type event))
        (= (:actor d) (:event/actor event))
        (instant? (:event/at event))
        (instant? (:at d))
        (instant? (:not-after d))
        (set? (:scope d))
        (set? (:facts d))
        (not (.isBefore ^Instant (:event/at event) ^Instant (:at d)))
        (not (.isAfter ^Instant (:event/at event) ^Instant (:not-after d)))
        (set? (:event/parents event))
        (some #(contains? (:scope d) [(:event/ticket event) %]) (:event/parents event))
        (contains? (:facts d) (get-in event [:event/body :fact/path])))))

(defn names?
  "Whether the well-formed manifest delegation `d` names `event`, whose
  stored bytes have the SHA-512 `event-digest` (`digest`): a fact assertion
  by the delegator whose digest is listed. The digest fixes the ticket,
  the parents, the path, the value and the claimed instant, so there is no
  window or scope to check. The caller vouches that the digest is of the
  bytes the event was read from."
  [d event event-digest]
  (boolean
   (and (shape/plain-map? d)
        (shape/plain-map? event)
        (= :manifest (:form d))
        (= [] (:problems d))
        (= :fact/assert (:event/type event))
        (string? (:actor d))
        (= (:actor d) (:event/actor event))
        (string? event-digest)
        (shape/plain-set? (:events d))
        (contains? (:events d) event-digest))))
