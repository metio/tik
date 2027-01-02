;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store-watch
  "What a watcher of a store reads to notice change and to trust it: a
  fingerprint per ticket, and whether a ticket's new events may be acted
  on. Shared by `tik notify`, which pushes hints from tik-server, and
  `tik notify desktop`, a subscriber in the tik CLI that signs reviews."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.credit :as credit]
            [tik.store.protocol :as store]
            [tik.verify :as verify])
  (:import (java.io File)
           (java.nio.file Files)))

(defn- file-digest
  "The SHA-256 of the file `f`, or \"absent\" when it is no file."
  [^File f]
  (if (.isFile f)
    (canonical/sha256-hex-bytes (Files/readAllBytes (.toPath f)))
    "absent"))

(defn- store-salt
  "What every ticket's verification and derivation reads besides its own
  log: the role source and the trust files. A change to one of them
  makes every ticket worth judging again."
  []
  (canonical/sha256-hex
   (str (str/join "\n" (map #(str % " " (file-digest (io/file (core/root) %)))
                            ["actors" "signatures.edn" "pq-signers"]))
        "\nroles " (core/role-token))))

(defn fingerprints
  "{ticket-id fp} for the bound store: a digest of every name in a ticket's
  event directory (events, packs and signature sidecars) plus the store
  salt, so a new event, a new signature and a new register all count as
  change. A store without event directories (SQLite) falls back to the
  event ids and sidecar names, read through the store."
  [s]
  (let [salt (store-salt)
        r (core/root)]
    (into {} (for [raw (store/ticket-ids s)
                   :let [id (str raw)
                         d (io/file r "tickets" id "events")
                         names (if (.isDirectory d)
                                 (sort (map #(.getName ^File %) (.listFiles d)))
                                 (concat (sort (map (comp str :event/id) (store/events s id)))
                                         (sort (store/sidecar-names s id))))]]
               [id (canonical/sha256-hex (str salt "\n" (str/join "\n" names)))]))))

(defn- verify-ladder
  "The verify ladder of ticket `id` in the store `s` (tik.verify), as
  `tik verify <id>` runs it."
  [s id]
  (let [cctx (credit/context s (core/root) {:pin (core/anchor-pin)
                                            :registry-events #(core/registry-events s)
                                            :register #(core/role-source {:cache? false})
                                            :cache? false})]
    (verify/ticket-ladder {:root (core/root) :store s :db (core/db-path) :id id
                           :registry-events (core/registry-events s)
                           :credit cctx
                           :load-process core/load-pinned-process
                           :roles-for #(core/roles-for %1 (core/role-source) (assoc %2 :store s :credit cctx))
                           :now core/now})))

(defn verify
  "{:ok? true} when ticket `id` of store `s` may yield a hint, else
  {:ok? false :why …}. The store must have an actors registry, every event
  the cursor had not seen (`seen`) must carry a signature or be named by a
  trusted delegation of its actor (ADR 0068), and the whole
  verify ladder over the ticket (L0 integrity, the DAG, every signature
  present, the signature policy) must pass. A hint therefore never rests on
  an event nobody vouched for."
  [s id events seen]
  (let [seen (set seen)]
    (cond
      (not (.isFile (io/file (core/root) "actors")))
      {:ok? false :why "the store has no actors registry, so nothing can be verified"}

      :else
      (let [fresh (remove #(contains? seen (str (:event/id %))) events)
            vouched (do (credit/refresh-delegations!)
                        (core/vouched-event-ids s id fresh))
            unsigned (remove #(contains? vouched (:event/id %)) fresh)]
        (if (seq unsigned)
          {:ok? false :why (str (count unsigned) " new event(s) carry no signature")}
          (let [fail (try (first (verify/failures (verify-ladder s id)))
                          (catch Exception e {:failed (ex-message e)}))]
            (cond
              (nil? fail) {:ok? true}
              (:failed fail) {:ok? false :why (str "verify: FAIL  " (:failed fail))}
              :else {:ok? false :why (str "verify: " (str/trim (verify/line fail)))})))))))
