;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.quarantine
  "`tik quarantine`: the maintainer's repair of a store that holds events
  a replica of it refuses (tik.admit/inadmissible), such as a second
  :ticket/create of one ticket and everything that descends from it.

  The command moves the events it names, every event of the ticket that
  descends from them and their sidecars out of the store's event set into
  the store's quarantine (tik.store.protocol/Quarantine), where they are
  kept byte for byte: nothing is deleted. Before anything moves, a signed
  :attestation/add on the ticket records who quarantined which events,
  when and why, so the repair is evidence like any other write and
  reaches every replica. The admission gate refuses a quarantined event
  from then on, so no import, export or sync brings it back.

  It is the maintainer's command: the signing actor must be a member of
  the :maintainer role as the store's role source decides it
  (tik.role-source), a key must sign, which under a role register is one
  the register pins for that human, and the command runs on the store itself, never on a
  replica. It dry-runs unless --apply, and it refuses a quarantine that
  would leave the ticket without its root or still holding an event a
  replica would refuse."
  (:require [clojure.string :as str]
            [tik.admit :as admit]
            [tik.credit :as credit]
            [tik.args :refer [actor]]
            [tik.cli-core :as core :refer [append!* die exit! now resolve-id role-source
                                            signing-key the-store]]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.composite-key :as ck]
            [tik.render :refer [emit-data shash]]
            [tik.role-source :as membership]
            [tik.store.protocol :as store]
            [tik.verify :as verify]))

(def maintainer-role
  "The role of the store's role register whose members may quarantine."
  :maintainer)

(defn descendants-of
  "The ids among `events` that are in `ids` or descend from one of them."
  [events ids]
  (let [children (reduce (fn [m e]
                           (reduce #(update %1 %2 (fnil conj []) (:event/id e)) m (:event/parents e)))
                         {} events)]
    (loop [out (set ids) todo (vec ids)]
      (if-let [id (peek todo)]
        (let [kids (remove out (get children id))]
          (recur (into out kids) (into (pop todo) kids)))
        out))))

(defn- resolve-event
  "The id of the event of `events` that `ref`, a full id or a unique
  prefix of one, names; dies on none or several."
  [events ref]
  (let [hits (filterv #(str/starts-with? % (str ref)) (map :event/id events))]
    (case (count hits)
      1 (first hits)
      0 (die (str "the ticket holds no event starting with " ref))
      (die (str ref " names " (count hits) " events of the ticket; give more characters")))))

(defn plan
  "What quarantining `refs` of ticket `t` in the store of `ctx` moves:
  {:ids #{…} :remaining [events] :refusals [the refusals a replica would
  still give the remaining log]}. No `refs` names the events the store
  holds and a replica refuses (tik.admit/inadmissible)."
  [{:keys [store] :as ctx} t refs]
  (let [events (store/events store t)
        named (if (seq refs)
                (mapv #(resolve-event events %) refs)
                (into [] (keep :id) (admit/inadmissible ctx [t])))
        ids (descendants-of events named)
        remaining (filterv #(not (ids (:event/id %))) events)
        batch (admit/ticket-batch store t)
        rest-batch {:events (filterv #(not (ids (:id %))) (:events batch))
                    :sidecars (filterv #(not (ids (store/sidecar-target (:name %)))) (:sidecars batch))}
        r (admit/judge-alone ctx rest-batch)]
    {:ids ids :remaining remaining :refusals (admit/refused r) :named? (boolean (seq refs))}))

(defn- maintainer!
  "Dies unless `who` is a member of the :maintainer role the store's role
  source decides and, under a role register, the key file `key` is one the
  register pins for `who`."
  [who key]
  (let [source (role-source)
        members (set (get-in (membership/bindings source) [maintainer-role :members]))]
    (when-not (contains? members who)
      (die (str "tik quarantine is the maintainer's: " who " is no member of "
                maintainer-role " in " (membership/describe source)
                (when (empty? members) " (it names no maintainer)")
                " - nothing was quarantined")))
    (when (= :register (:source source))
      (let [pinned (set (get-in source [:humans who]))
            fpr (try (ck/fingerprint (ck/public-key-of key))
                     (catch clojure.lang.ExceptionInfo e (die (ex-message e))))]
        (when-not (contains? pinned fpr)
          (die (str "tik quarantine is the maintainer's: the role register pins no key " fpr
                    " for " who " - nothing was quarantined")))))))

(defn- describe [e]
  (str "  " (shash (:event/id e)) "… " (:event/type e) " by " (:event/actor e) " at " (:event/at e)))

(defn cmd-quarantine
  "quarantine <id> [<event>…] --reason R [--apply] [--edn]: move the named
  events of ticket <id>, every event that descends from them and their
  sidecars into the store's quarantine, after recording the move as a
  signed attestation. Without events it names the ones the store holds
  and a replica refuses. Dry-runs unless --apply."
  [{:keys [pos opts]}]
  (let [[ticket & refs] pos
        _ (when-not ticket
            (die "usage: tik quarantine <id> [<event>…] --reason R [--apply]"))
        s (the-store)
        _ (when-not (identical? s (store/backing-store s))
            (die "tik quarantine runs on the store itself, not on a replica of it"))
        t (resolve-id s ticket)
        who (actor opts)
        reason (:reason opts)
        ctx {:root (core/root) :store s
             :trust (delay (verify/trust (core/root) s (core/registry-events s)))
             :anchors (delay (credit/anchors (core/credit-context s)))}
        {:keys [ids remaining refusals named?]} (plan ctx t refs)
        moving (filterv #(ids (:event/id %)) (store/events s t))
        out {:ticket (str t) :events (vec (sort ids)) :apply (boolean (:apply opts))}]
    (when (empty? ids)
      (if (emit-data opts out)
        (exit! 0)
        (do (println (str "ticket " t " holds nothing a replica refuses; nothing to quarantine"))
            (exit! 0))))
    (when-not (some #(= :ticket/create (:event/type %)) remaining)
      (die (str "quarantining these " (count ids) " event(s) would leave ticket " t
                " without its :ticket/create; name the second root, not the first")))
    (when (seq refusals)
      (die (str "after the quarantine the ticket would still hold what a replica refuses:\n"
                (str/join "\n" (for [{:keys [id name step reason detail]} refusals]
                                 (str "  " (or id name) " step " step " " reason ": " detail)))
                "\nname those events too")))
    (when-not (emit-data opts out)
      (println (str "ticket " t ": " (count ids) " event(s) and their sidecars "
                    (if (:apply opts) "move" "would move") " into the quarantine:"))
      (doseq [e (sort-by (juxt :event/at :event/id) moving)]
        (println (describe e)))
      (when (and (not named?) (some #(= :ticket/create (:event/type %)) moving))
        (println (str "note: of the ticket's roots this keeps the earliest in (at, id) order:\n"
                      (describe (first (filter #(= :ticket/create (:event/type %)) remaining)))
                      "\n  a replica keeps the root it saw first; when replicas hold the root"
                      " this would move, name the other root's id instead"))))
    (if-not (:apply opts)
      (when-not (emit-data opts out)
        (println "dry run - nothing moved. Re-run with --reason R --apply to quarantine."))
      (do
        (when (or (str/blank? (str reason)) (true? reason) (< (count (str reason)) 10))
          (die "--reason needs at least 10 characters saying why; nothing was quarantined"))
        (maintainer! who (or (signing-key opts)
                             (die "tik quarantine signs its record: pass --key or set TIK_KEY; nothing was quarantined")))
        ;; the record first: who, when and why are on the log before
        ;; anything leaves the event set
        (append!* s (event/add-attestation
                     {:ticket t :actor who :at (now)
                      :parents (dag/heads remaining)
                      :claim {:claim :quarantine
                              :events (vec (sort ids))
                              :reason (str reason)}})
                  opts)
        (let [moved (store/quarantine! s t ids)]
          (core/cache-flush!)
          (when-not (emit-data opts (assoc out :moved moved))
            (println (str "quarantined " (count moved) " event(s) of ticket " t
                          "; the record is an attestation by " who))))))))

(def ^:private report-limit
  "How many inadmissible entries a start report names one by one."
  20)

(defn report-inadmissible
  "Scan every ticket of the bound store for events and sidecars it holds
  and a replica refuses, and call (say line) for each of the first
  `report-limit` and once for the count. Answers the number found."
  [say]
  (let [s (the-store)
        found (admit/inadmissible {:root (core/root) :store s
                                   :trust (delay (verify/trust (core/root) s (core/registry-events s)))
                                   :anchors (delay (credit/anchors (core/credit-context s)))}
                                  (store/ticket-ids s))]
    (doseq [{:keys [ticket id name step reason detail]} (take report-limit found)]
      (say (str "the store holds " (or id name) " of ticket " ticket
                ", which a replica refuses: step " step " " reason ": " detail)))
    (when (seq found)
      (say (str (count found) " held entr" (if (= 1 (count found)) "y" "ies")
                " that replicas refuse; `tik verify` names them per ticket and the maintainer"
                " repairs each ticket with `tik quarantine <id>`")))
    (count found)))

(defn report-inadmissible-in-background!
  "Run `report-inadmissible` with `say` on another thread, which carries
  the caller's store context, so a server starts serving at once. A
  failure of the scan is reported through `say` too."
  [say]
  (future
    (try (report-inadmissible say)
         (catch Throwable t
           (say (str "the admission scan of the store failed: " (ex-message t)))))))
