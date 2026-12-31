;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.registry-memory
  "What a server remembers between requests to find a store's
  identity-registry tickets: which tickets are plain, that is, hold a
  create event of another process. `registry-tickets` answers what
  `tik.verify/registry-tickets` answers and reads no event of a ticket it
  knows to be plain.

  A plain ticket stays plain only while the names in its events directory
  are the ones it was classified from, by the rule of the warm records
  (tik.derivation-cache/current-token, ADR 0052). A second create event is
  a new name, so the ticket is read again. Nothing else feeds the memory:
  neither an admission nor a warm record marks a ticket, since other
  processes write into the store and `tik quarantine` takes events out of
  it. Registry tickets are never remembered; their logs are read at every
  call, and their sidecars by whoever judges them.

  A ticket that becomes a registry stays hidden only when somebody writes
  into the store past the admission gate and sets the directory's time
  back, or rewrites an event file in place, whose bytes then no longer
  hash to its name. Until the directory changes again or the server
  restarts, a binding or delegation on it grants nothing, a key it binds
  to a second actor keeps counting for the first, and a fact only it
  credits stays uncredited, so a :not guard over that fact may hold.

  The memory is per process, never written to disk and never
  authoritative: without it the answer is the same and costs a full scan."
  (:require [clojure.java.io :as io]
            [tik.canonical :as canonical]
            [tik.derivation-cache :as dc]
            [tik.store.file]
            [tik.store.protocol :as store]
            [tik.verify :as verify])
  (:import (java.io File)
           (tik.store.file FileStore)))

(set! *warn-on-reflection* true)

(defn memory
  "An empty memory of one store's plain tickets: an atom of {ticket-id
  {:token :mtime :quiet?}}, each the listing the ticket was classified
  from, with the digest of its names as :token."
  []
  (atom {}))

(defn- listing-of
  "The listing of ticket `id` as the memory keeps one, taken from the
  remembered `entry` when its directory vouches for it."
  [s ^File tickets-dir id entry]
  (let [[listing listed?] (dc/current-token s tickets-dir id entry nil)]
    (cond-> listing
      listed? (update :token canonical/sha256-hex))))

(defn registry-tickets
  "Every identity-registry ticket of store `s` with its whole log, as
  `tik.verify/registry-tickets` returns them, reading only the tickets
  that `memory` does not hold as plain under their current listing. A
  store without event directories is scanned in full.

  A listing is taken before the events it stands for are read, so a write
  in between leaves an older listing in the memory and the next call reads
  the ticket again. Concurrent calls may classify a ticket twice, and the
  later one keeps its answer: an entry only ever counts after it was
  checked against the directory."
  [memory s]
  (let [backing (store/backing-store s)]
    (if-not (instance? FileStore backing)
      (verify/registry-tickets s)
      (let [tickets-dir (io/file (:root backing) "tickets")
            held @memory
            [registries plain]
            (reduce (fn [[registries plain] id]
                      (let [entry (get held id)
                            {:keys [token] :as listing} (listing-of s tickets-dir id entry)
                            [kind found] (if (and entry (= token (:token entry)))
                                           [:plain]
                                           (verify/registry-standing s id))]
                        (case kind
                          :registry [(conj registries found) plain]
                          :plain [registries (assoc! plain id listing)]
                          [registries plain])))
                    [[] (transient {})]
                    (store/ticket-ids s))]
        (reset! memory (persistent! plain))
        registries))))
