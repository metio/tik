;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.compose
  "The event a write intent composes: one function for the local write
  verbs and for the server's `prepare` (ADR 0062 section 3), so a write
  through a server and the same write to a local store differ only in
  the time and parents each composed it against.

  An intent is a map with keyword keys naming the verb and its
  arguments, and nothing about who or when:

    {:verb :set     :ticket id :path [..] :raw \"text\"}
    {:verb :retract :ticket id :path [..] :reason r?}
    {:verb :dispute :ticket id :path [..] :reason r? :withdraw bool?}
    {:verb :attest  :ticket id :claim c :body {..}?}
    {:verb :attach  :ticket id :path \"repro/x\" :hash h :derived-from h?}
    {:verb :comment :ticket id :text \"words\"}
    {:verb :new     :ticket id :process name :process-hash h :title t}

  The actor and the time are arguments, and the parents are the
  ticket's heads in the store composed against. A :set's value is typed
  by the definition the ticket pins (tik.args/typed-value), so it
  depends on that store's view of the ticket; every other body is a
  function of the intent and the time alone."
  (:require [clojure.string :as str]
            [tik.args :refer [typed-value]]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [now the-store ticket-ctx]]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.next :as next-lens]
            [tik.store.protocol :as store]))

(def verbs
  "The verbs an intent may name."
  #{:set :retract :dispute :attest :attach :comment :new})

(defn admissible
  "The actions the frontier admits for `actor-name` on ticket `id` now:
  derived from process, roles and current evidence, nothing else. The
  authorization boundary of a gated write (PLAN §12): the same
  admissibility the inbox projects, role membership plus the four-eyes
  :not-actor exclusion, so a gate never admits a write the inbox would
  deny. A caller that has read the ticket passes its ticket-ctx `ctx`."
  ([id actor-name] (admissible id actor-name (ticket-ctx (the-store) id)))
  ([id actor-name {:keys [events process roles]}]
   (let [{:keys [actions]} (next-lens/contributions id process events (now) roles)]
     (filterv #(next-lens/admissible? % actor-name) actions))))

(defn comment-bytes
  "The blob a comment of `text` stores."
  ^bytes [text]
  (.getBytes ^String text "UTF-8"))

(defn comment-path
  "The artifact path a comment made at `at` is attached under."
  [at]
  (str "comment/" at))

(defn intent-refusal
  "Why `intent` is not one a write can compose, as a keyword, or nil."
  [intent]
  (let [{:keys [verb ticket path]} (when (map? intent) intent)
        path? (and (vector? path) (seq path) (every? keyword? path))]
    (cond
      (not (map? intent)) :intent/not-a-map
      (not (verbs verb)) :intent/unknown-verb
      (not (uuid? ticket)) :intent/no-ticket
      (and (#{:set :retract :dispute} verb) (not path?)) :intent/no-path
      (and (= :set verb) (not (string? (:raw intent)))) :intent/no-value
      (and (= :attest verb) (or (nil? (:claim intent))
                                (and (some? (:body intent)) (not (map? (:body intent))))))
      :intent/no-claim
      (and (= :attach verb) (not (and (string? (:path intent)) (store/address? (:hash intent)))))
      :intent/no-artifact
      (and (= :comment verb) (or (not (string? (:text intent))) (str/blank? (:text intent))))
      :intent/no-text
      (and (= :new verb) (not (and (keyword? (:process intent))
                                   (store/address? (:process-hash intent))
                                   (string? (:title intent)))))
      :intent/no-definition)))

(defn body
  "The body of the event `intent` composes at `at` with the set's value
  `value` already typed; a pure function of its arguments."
  [intent at value]
  (case (:verb intent)
    :set {:fact/path (:path intent) :fact/value value}
    :retract (cond-> {:fact/path (:path intent)}
               (:reason intent) (assoc :retract/reason (:reason intent)))
    :dispute (cond-> {:fact/path (:path intent) :dispute/reason (:reason intent)}
               (:withdraw intent) (assoc :dispute/withdraw? true))
    :attest (merge {:claim (:claim intent)} (:body intent))
    :attach (cond-> {:artifact/path (:path intent) :artifact/hash (:hash intent)}
              (:derived-from intent) (assoc :artifact/derived-from (:derived-from intent)))
    :comment {:artifact/path (comment-path at)
              :artifact/hash (canonical/address-of-bytes (comment-bytes (:text intent)))}
    :new (cond-> {:ticket/title (:title intent) :ticket/process (:process intent)
                  :ticket/process-hash (:process-hash intent)}
           (:version intent) (assoc :ticket/process-version (:version intent)))))

(defn event-for
  "The event `intent` composes for `actor` at `at` against store `s`,
  whose heads of the ticket are its parents. `process` is the definition
  the ticket pins, read only to type a :set's value, and for :new the
  definition `intent` pins."
  [s process intent actor at]
  (let [{:keys [verb ticket]} intent
        base {:ticket ticket :actor actor :at at
              :parents (when-not (= :new verb) (dag/heads (store/events s ticket)))}]
    (case verb
      :set (event/assert-fact (assoc base :path (:path intent)
                                     :value (typed-value process (:path intent) (:raw intent))))
      :retract (event/retract-fact (assoc base :path (:path intent) :reason (:reason intent)))
      :dispute (event/dispute-fact (assoc base :path (:path intent) :reason (:reason intent)
                                          :withdraw (:withdraw intent)))
      :attest (event/add-attestation (assoc base :claim (body intent at nil)))
      :attach (event/attach-artifact (assoc base :path (:path intent) :hash (:hash intent)
                                            :derived-from (:derived-from intent)))
      :comment (event/attach-artifact (assoc base :path (comment-path at)
                                             :hash (get (body intent at nil) :artifact/hash)))
      :new (event/create-ticket {:ticket ticket :actor actor :at at :title (:title intent)
                                 :process (:process intent)
                                 :version (:process/version process)
                                 :process-hash (:process-hash intent)}))))
