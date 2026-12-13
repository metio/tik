;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.actor-proof
  "Proofs that the holder of a composite key acts as an actor (ADR 0055
  point 2): a backend's probe of a store key, and the connection
  assertions of ADR 0038 and ADR 0050 by which a client tells a server
  which actor it is.

  A proof is a composite signature over a challenge under the context
  string `tik-actor-proof`, so no proof ever verifies as an event
  signature and no event signature as a proof. It counts for `actor`
  when `actors` registers the key for that actor and grants it
  `tik-event`: the key that may sign the actor's events is the key that
  may speak for the actor."
  (:require [briko.composite :as composite]
            [tik.composite-key :as ck]
            [tik.event-signature :as event-signature])
  (:import (java.util Arrays)))

(set! *warn-on-reflection* true)

(def context
  "The context string every actor proof is signed under."
  "tik-actor-proof")

(defn sign
  "The composite signature of `challenge` by the composite key in the key
  file `key-path`, under the proof context. Refuses, as
  tik.composite-key does, a file that holds no composite key or that
  others may read."
  ^bytes [key-path ^bytes challenge]
  (let [sk (ck/load-private-key key-path)]
    (try (ck/backend-refusal #(composite/sign ck/scheme sk context challenge))
         (finally (Arrays/fill ^bytes sk (byte 0))))))

(defn speaks-for?
  "Whether the registry entry `reg` (an element of
  tik.event-signature/registry) lets its key prove `actor`."
  [actor reg]
  (boolean (and reg
                (= actor (:actor reg))
                (contains? (:namespaces reg) event-signature/context))))

(defn prover
  "The fingerprint of the key `registry` lets prove `actor` under which
  `signature` verifies over `challenge`, or nil when there is none.
  `registry` is tik.event-signature/registry of a store's `actors`."
  [registry actor ^bytes challenge ^bytes signature]
  (some (fn [[fpr reg]]
          (when (and (speaks-for? actor reg)
                     (composite/verify ck/scheme (:public-key reg) context challenge signature))
            fpr))
        registry))
