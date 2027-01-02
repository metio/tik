;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-trust
  "Which signatures on a register ticket verify, and what the register's
  fold then credits (ADR 0039).

  A signature is checked against the keys the register itself names, never
  against `actors`, an identity binding or a delegation, so a line
  appended to `actors` creates no authority and a delegation that names a
  register edit credits it nothing. tik.register decides which of the
  verified signatures count; this namespace only says which ones verify."
  (:require [clojure.string :as str]
            [tik.composite-key :as ck]
            [tik.credit :as credit]
            [tik.event-signature :as event-signature]
            [tik.register :as register]
            [tik.sign :as sign]
            [tik.store.protocol :as store]))

(set! *warn-on-reflection* true)

(defn- named-entries
  "Every well-formed authority entry an authorities assertion in `events`
  names, counted or not: the keys a signature may be checked against.
  Which of them govern an edit is the fold's question."
  [events]
  (into #{}
        (comp (filter #(and (= :fact/assert (:event/type %))
                            (= register/path-authorities (get-in % [:event/body :fact/path]))))
              (map #(get-in % [:event/body :fact/value]))
              (filter register/authorities-value?)
              (mapcat :authorities))
        events))

(defn- composite-verifies?
  "Whether the composite sidecar `name` of an event with the stored bytes
  `bytes` verifies under the key line `key`. A positive verdict is kept in
  the verdict cache of `cache-root` (nil for none)."
  [cache-root key name ^bytes bytes sig]
  (boolean (or (credit/cached-signature? cache-root name)
               (when (and sig (event-signature/verify-with-key (ck/parse-public-key-line key) bytes sig))
                 (credit/remember! cache-root :signatures name)
                 true))))

(defn- touched?
  "Whether the SSHSIG `sig` over `bytes` was made by the security key line
  `touch-key` in the tik-event namespace. briko.sshsig refuses a
  security-key signature without the user-presence flag."
  [touch-key ^bytes bytes sig]
  (boolean (and sig (true? (sign/verify-text (sign/allowed-signers-line "register" touch-key)
                                             bytes sig "register" sign/namespace-event)))))

(defn signatures
  "The signatures on the `events` of the register ticket `id` in store `s`
  that verify under a key the register names, in the shape
  tik.register/fold takes: {:verified #{[event-id key-id]} :touched
  #{[event-id touch-key-id]}}. `cache-root` is the store root whose verdict
  cache may answer for a composite signature, or nil to verify each.
  `more` adds what is not stored yet, a batch the admission gate judges:
  {:bytes {event-id bytes} :sidecars {name bytes}}."
  ([s id events cache-root] (signatures s id events cache-root nil))
  ([s id events cache-root {more-bytes :bytes more-sidecars :sidecars}]
  (let [entries (named-entries events)
        keys-by-id (into {} (map (juxt (comp register/key-id :key) :key)) entries)
        touch-keys (into #{} (keep :touch-key) entries)
        sidecar #(or (get more-sidecars %) (store/read-sidecar s id %))
        names (group-by store/sidecar-target (distinct (concat (store/sidecar-names s id) (keys more-sidecars))))]
    (reduce
     (fn [acc {eid :event/id}]
       (let [bytes (or (get more-bytes eid) (store/event-bytes s id eid))]
         (reduce
          (fn [acc name]
            (if-let [key-id (event-signature/sidecar-fingerprint eid name)]
              (if-let [key (get keys-by-id key-id)]
                (cond-> acc
                  (composite-verifies? cache-root key name bytes (sidecar name))
                  (update :verified conj [eid key-id]))
                acc)
              (if (str/starts-with? name (str eid ".sig."))
                (let [sig (sidecar name)]
                  (update acc :touched into
                          (comp (filter #(touched? % bytes sig))
                                (map #(vector eid (register/touch-key-id %))))
                          touch-keys))
                acc)))
          acc
          (when bytes (get names eid)))))
     {:verified #{} :touched #{}}
     events))))

(defn credits
  "What the register ticket's own events count for, given its `events`, its
  `fold` over all of them and the `verified` pairs: {:credited #{id}
  :reasons {id reason}}. An edit counts when the fold counts it, and the
  create event when the composite key of a root signed it. Nothing else on
  the ticket changes the register, so nothing else counts."
  [events {:keys [roots credited uncredited]} verified]
  (let [reasons (into {} (map (juxt :event :reason)) uncredited)
        created? (fn [{eid :event/id :as e}]
                   (and (register/register-create? e)
                        (some #(contains? verified [eid %]) roots)))]
    (reduce (fn [acc {eid :event/id :as e}]
              (if (or (contains? credited eid) (created? e))
                (update acc :credited conj eid)
                (assoc-in acc [:reasons eid]
                          (cond (contains? reasons eid) (get reasons eid)
                                (empty? roots) :register/no-genesis
                                (register/register-create? e) :register/bad-signature
                                :else :register/not-an-edit))))
            {:credited #{} :reasons {}}
            events)))
