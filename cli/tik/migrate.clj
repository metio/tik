;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.migrate
  "`tik migrate composite` (ADR 0055 point 8): the one verb that still
  reads SSHSIG event signatures. It judges every event that no composite
  signature by its own actor covers against `actors` as it stands, and
  writes the verdicts into one migration anchor, `anchors/<instant>.edn`
  (tik.migration-anchor), signed by a witness key under `tik-anchor`.

  Before anything is signed it lists every ticket whose reached stages
  would change once derivation credits only what a composite signature or
  the anchor covers (point 6), so the maintainer signs knowing what the
  anchor does; `--dry-run` lists them and writes nothing.

  The anchor is a store file beside `actors`, not an event, so the verb
  runs on the store's own disk and refuses a replica, whose root files
  never reach the server it mirrors."
  (:require [briko.fs :as bfs]
            [briko.sshsig :as sshsig]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [die display-title exit! now registry-events replica?
                                  role-register root signing-key the-store
                                  ticket-ctx with-registry-events]]
            [tik.composite-key :as ck]
            [tik.delegation-trust :as delegation-trust]
            [tik.event-signature :as event-signature]
            [tik.migration-anchor :as anchor]
            [tik.render :refer [emit-data sid]]
            [tik.stage :as stage]
            [tik.store.protocol :as store]
            [tik.verify :as verify])
  (:import (java.io File)
           (java.time Instant)
           (java.util Base64)))

(set! *warn-on-reflection* true)

(defn ssh-key-fingerprint
  "The OpenSSH fingerprint (`SHA256:<unpadded base64>`) of the public key
  the armored SSHSIG signature `sig` carries, or nil when `sig` is not
  one. It names the key that made the signature, whatever it verifies."
  [^bytes sig]
  (when-let [pk (:public-key (some-> (sshsig/unarmor (String. sig "UTF-8")) sshsig/parse))]
    (str "SHA256:"
         (.encodeToString (.withoutPadding (Base64/getEncoder))
                          (.digest (java.security.MessageDigest/getInstance "SHA-256") ^bytes pk)))))

(defn composite-covered?
  "Whether a composite `.csig.` sidecar among `names` verifies event `e`
  as its own actor, directly or through a trusted delegation."
  [trust s ticket-id e names]
  (let [ev-bytes (store/event-bytes s ticket-id (:event/id e))]
    (boolean
     (some (fn [n]
             (#{:verified :delegated}
              (:verdict (verify/composite-verdict trust e ev-bytes n
                                                  (store/read-sidecar s ticket-id n)))))
           names))))

(defn classical-verdict
  "The anchor verdict for event `e` from its SSHSIG `.sig.` sidecars
  `names`: {:verdict :verified :actor :key} when one verifies as the
  event's own actor, through `actors`, a live identity binding or a
  trusted delegation; {:verdict :unsigned} without any sidecar; and
  {:verdict :failed} when sidecars exist and none verifies."
  [trust s ticket-id e names]
  (if (empty? names)
    {:verdict :unsigned}
    (let [ev-bytes (store/event-bytes s ticket-id (:event/id e))]
      (or (some (fn [n]
                  (let [sig (store/read-sidecar s ticket-id n)
                        fpr (when sig (ssh-key-fingerprint sig))]
                    (when (and fpr
                               (#{:verified :delegated}
                                (:verdict (verify/signature-verdict trust e ev-bytes sig))))
                      {:verdict :verified :actor (:event/actor e) :key fpr})))
                names)
          {:verdict :failed}))))

(defn ticket-verdicts
  "One ticket's events judged for the anchor: {:covered #{ids a composite
  signature covers, or a trusted manifest delegation names by digest}
  :verdicts {id verdict}}, the verdicts for every other event."
  [trust s ticket-id evs]
  (let [all-names (store/sidecar-names s ticket-id)]
    (reduce (fn [acc e]
              (let [id (:event/id e)
                    cnames (event-signature/sidecar-names all-names id)]
                (if (or (and (seq cnames) (composite-covered? trust s ticket-id e cnames))
                        (delegation-trust/credit-bytes (:manifests (verify/registry-view trust)) e
                                                       (store/event-bytes s ticket-id id)))
                  (update acc :covered conj id)
                  (assoc-in acc [:verdicts id]
                            (classical-verdict trust s ticket-id e
                                               (filterv #(str/starts-with? % (str id ".sig.")) all-names))))))
            {:covered #{} :verdicts {}}
            evs)))

(defn credited
  "The events of `evs` derivation credits under ADR 0055 point 6 once the
  anchor holding `verdicts` is pinned: those in `covered` and those the
  anchor lists `:verified` for the actor the event itself names."
  [evs covered verdicts]
  (filterv (fn [e]
             (let [id (:event/id e)
                   v (get verdicts id)]
               (or (contains? covered id)
                   (and (= :verified (:verdict v))
                        (= (:event/actor e) (:actor v))))))
           evs))

(defn- reached-over
  "The stages `process` reaches over `evs` at `t` with `roles`; none when
  the set holds no create event, since a ticket without one pins no
  process."
  [process evs t roles]
  (if (some #(= :ticket/create (:event/type %)) evs)
    (set (stage/effective-reached process evs t roles))
    #{}))

(defn ticket-change
  "How ticket `id` fares under the anchor: {:ticket :title :events
  :uncredited :before :after :lost :gained :error}. :before is what it
  reaches over every event, :after over the credited ones."
  [s t register id {:keys [covered verdicts]}]
  (try
    (let [{events :log :keys [state process roles]} (ticket-ctx s id {:register register :credit? false})
          kept (credited events covered verdicts)
          before (set (stage/effective-reached process events t roles))
          after (reached-over process kept t roles)]
      {:ticket id
       :title (display-title state)
       :events (count events)
       :uncredited (- (count events) (count kept))
       :before before
       :after after
       :lost (sort-by str (remove after before))
       :gained (sort-by str (remove before after))})
    (catch Exception e
      {:ticket id :error (or (ex-message e) (str (class e)))})))

(defn survey
  "Every ticket of store `s` judged for an anchor made at `t`:
  {:events {id verdict} :covered n :tickets [change …]}. Reads only."
  [s t]
  (let [trust (verify/trust (root) s (registry-events s))
        register (role-register)]
    (reduce (fn [acc id]
              (let [evs (try (store/events s id)
                             (catch Exception e
                               (die (str "ticket " id " is unreadable: " (ex-message e)
                                         " — run tik verify before migrating"))))
                    tv (ticket-verdicts trust s id evs)]
                (-> acc
                    (update :events into (:verdicts tv))
                    (update :covered + (count (:covered tv)))
                    (update :tickets conj (ticket-change s t register id tv)))))
            {:events {} :covered 0 :tickets []}
            (sort (map str (store/ticket-ids s))))))

(defn- verdict-counts
  "How many of the anchor verdicts `events` are each verdict, every one
  named even at zero."
  [events]
  (merge {:verified 0 :unsigned 0 :failed 0}
         (frequencies (map :verdict (vals events)))))

(defn- witness-key!
  "The witness key `TIK_KEY` names, checked before anything is judged or
  written: {:path :fingerprint :actor}. It must be a composite key that
  `actors` registers as a witness key, one granted `tik-anchor` and
  nothing outside `tik-anchor` and `tik-witness`."
  [opts registry]
  (let [path (or (signing-key opts)
                 (die "no key: set TIK_KEY to the witness key that signs the anchor"))
        pk (try (ck/public-key-of path)
                (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        fpr (ck/fingerprint pk)
        reg (get registry fpr)]
    (cond
      (nil? reg)
      (die (str "the key " path " (" fpr ") is not registered in actors; register it"
                " as a witness key: <witness> namespaces=\"tik-anchor,tik-witness\" "
                ck/key-type " <base64>"))
      (not (anchor/witness-key? reg))
      (die (str "the key " path " is registered for " (:actor reg) " with "
                (str/join "," (sort (:namespaces reg)))
                "; only a witness key, granted tik-anchor and nothing beyond tik-witness,"
                " signs a migration anchor"))
      :else {:path path :fingerprint fpr :actor (:actor reg)})))

(defn- print-changes
  "The survey as the maintainer reads it before signing."
  [{:keys [events covered tickets]} at actors-digest]
  (let [{:keys [verified unsigned failed]} (verdict-counts events)
        changed (filterv #(or (:error %) (seq (:lost %)) (seq (:gained %))) tickets)]
    (println (str "migration anchor at " at " over actors " (subs actors-digest 0 16) "…"))
    (println (str "  " covered " event(s) carry a composite signature by their own actor"
                  " and need no anchor"))
    (println (str "  " (count events) " event(s) go into the anchor: " verified " verified, "
                  unsigned " unsigned, " failed " failed"))
    (if (empty? changed)
      (println (str "no ticket's stages change (" (count tickets) " ticket(s))"))
      (do
        (println (str (count changed) " of " (count tickets)
                      " ticket(s) change once only covered events count:"))
        (doseq [{:keys [ticket title error lost gained uncredited events]} changed]
          (if error
            (println (str "  " (sid ticket) " does not derive: " error))
            (do
              (println (str "  " (sid ticket) " " title " (" uncredited " of " events
                            " event(s) uncredited)"))
              (doseq [st lost] (println (str "    - " st " would no longer be reached")))
              (doseq [st gained] (println (str "    + " st " would be reached"))))))))))

(defn- write-anchor!
  "Write the anchor body `b` and its signature by `key` into the store's
  anchors directory; refuse to replace an anchor already there. Returns
  {:file :sidecar :digest}."
  [b {:keys [path]} registry]
  (let [bytes (anchor/emit b)
        stem (anchor/file-stem (:anchor/at b))
        {:keys [name signature]} (try (anchor/signed path stem bytes)
                                      (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        dir (io/file (root) anchor/directory)
        f (io/file dir (anchor/file-name (:anchor/at b)))
        sc (io/file dir ^String name)]
    (when-not (= :verified (:verdict (anchor/judge registry {:stem stem :anchor-bytes bytes
                                                             :name name :signature signature})))
      (die "the anchor signature does not verify as a witness signature; nothing was written"))
    (when (.exists f)
      (die (str f " already exists; nothing was written")))
    (.mkdirs dir)
    ;; the signature lands first: a signature without its anchor credits
    ;; nothing, while an anchor without its signature fails every verifier
    (bfs/atomic-write! (str sc) ^bytes signature)
    (bfs/atomic-write! (str f) bytes)
    {:file (str anchor/directory "/" (.getName f))
     :sidecar (str anchor/directory "/" (.getName sc))
     :digest (anchor/digest bytes)}))

(defn- edn-report
  "The survey as data for --edn: the anchor's instant and actors digest,
  the verdict counts, every ticket that changes, and what was written."
  [{:keys [events covered tickets]} at actors-digest written]
  (cond-> {:anchor/at at
           :anchor/actors actors-digest
           :covered covered
           :counts (verdict-counts events)
           :changes (vec (for [{:keys [error lost gained] :as c} tickets
                               :when (or error (seq lost) (seq gained))]
                           (-> (select-keys c [:ticket :title :events :uncredited :error])
                               (assoc :lost (vec lost) :gained (vec gained)))))}
    written (merge written)))

(defn cmd-composite
  "migrate composite [--dry-run] [--edn]"
  [{:keys [opts]}]
  (when (replica?)
    (die (str "this store is a replica; the migration anchor is a store file,"
              " so run tik migrate composite on the store's own disk")))
  (let [actors-file (io/file (root) "actors")
        _ (when-not (.isFile actors-file)
            (die "no actors file: the anchor records each verdict against actors as it stands"))
        actors-bytes (java.nio.file.Files/readAllBytes (.toPath ^File actors-file))
        registry (event-signature/registry (String. actors-bytes "UTF-8"))
        dry? (boolean (:dry-run opts))
        key (when-not dry? (witness-key! opts registry))
        s (the-store)
        at (canonical/normalize-inst ^Instant (now))
        actors-digest (canonical/sha256-hex-bytes actors-bytes)
        result (with-registry-events s #(survey s at))
        written (when-not dry?
                  (write-anchor! (anchor/body at actors-digest (:events result)) key registry))]
    (if (:edn opts)
      (emit-data opts (edn-report result at actors-digest written))
      (do
        (print-changes result at actors-digest)
        (if written
          (do (println (str "wrote " (:file written) ", signed by the witness " (:actor key)
                            " as " (:sidecar written)))
              (println (str "anchor digest " (:digest written)))
              (println (str "readers pin it: tik verify --expect-anchor " (:digest written)
                            ", :anchor in the store's entry of stores.edn,"
                            " and record it on the migration ticket")))
          (println "dry run: nothing was written"))))))

(defn cmd-migrate
  "migrate <what>: the store migrations tik knows."
  [{:keys [pos] :as parsed}]
  (case (first pos)
    "composite" (cmd-composite parsed)
    (do (println "usage: tik migrate composite [--dry-run] [--edn]")
        (println "  a ticket moves to newer rules with tik reprocess, a store to another backend with tik store migrate")
        (exit! 1))))
