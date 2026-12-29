;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.admin
  "Definition, identity, and signature administration: reprocess (re-pin a
  ticket to a new definition, dry-run by default), process sign (publish a
  definition — archive + sign the canonical bytes), attest (a signed claim
  the kernel ignores), actor add (register a signer in the allowed-signers
  registry), roles (the store's role register), and sign (sign this
  actor's own events). Porcelain over tik.cli-core and tik.sign."
  (:require [briko.edn :as bedn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [actor read-edn-file slurp-existing]]
            [tik.canonical :as canonical]
            [tik.compose :as compose]
            [tik.cli-core :refer [append!* archive-process! archived-definition die load-process publish-definition!
                                  now pin-refusal pq-sidecar registers-actors? pq-signing-key put-signature! resolve-id role-register roles-file
                                  root signing-key stage-delta the-store
                                  ticket-ctx]]
            [tik.composite-key :as ck]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.explain :as explain]
            [tik.identity :as identity]
            [tik.lint :as lint]
            [tik.process :as process]
            [tik.render :refer [print-problems shash]]
            [tik.sign :as sign]
            [tik.stage :as stage]
            [tik.store.protocol :as store])
  (:import (java.io File)))

(defn cmd-reprocess
  "reprocess <id> <new.edn|sha256-…> [--apply]: re-pin a ticket to a new
  process definition, named by its file or by the hash of a definition
  the store has archived. Dry-run BY DEFAULT (ADR 0002): a re-pin is a consequence-
  bearing decision, so show the derived-stage diff under the pinned
  definition vs the proposed one before anyone commits. --apply appends
  the signed :process/migrate event and archives the new definition by
  hash. (Distinct from `store migrate`, which converts the storage
  backend — this changes a ticket's rules, not where events live.)"
  [{:keys [pos opts]}]
  (let [s (the-store)
        id (resolve-id s (first pos))
        target (or (second pos)
                   (die "usage: tik reprocess <id> <new.edn|sha256-…> [--reason R] [--apply]"))
        new-proc (if (store/address? target)
                   (or (archived-definition target)
                       (die (str "no archived definition " target
                                 " in this store - publish it with tik process sign")))
                   (do (when-not (.exists (io/file target)) (die "no such file:" target))
                       (read-edn-file (io/file target))))
        _ (when (print-problems (lint/lint new-proc))
            (die "refusing to migrate to a definition with lint errors"))
        {:keys [events process heads]} (ticket-ctx s id)
        t (now)
        register (role-register)
        old-roles (process/resolve-roles (:process/roles process {}) register)
        new-roles (process/resolve-roles (:process/roles new-proc {}) register)
        before (stage/effective-reached process events t old-roles)
        after (stage/effective-reached new-proc events t new-roles)
        old-hash (process/process-hash process)
        new-hash (process/process-hash new-proc)]
    (when (= old-hash new-hash)
      (die "that is the definition the ticket is already pinned to"))
    (println (str "pinned:   v" (:process/version process) " @ " (shash old-hash) "…"))
    (println (str "proposed: v" (:process/version new-proc) " @ " (shash new-hash) "…"))
    (let [{:keys [gained lost]} (stage-delta before after)]
      (doseq [stage-id lost]
        (println "  - stage" stage-id "would REGRESS (no longer derivable)"))
      (doseq [stage-id gained]
        (println "  + stage" stage-id "would become derivable"))
      (when (= before after)
        (println "  derived stages unchanged")))
    ;; what the new rules would newly demand, for stages lost or blocked
    (doseq [{:keys [stage missing]} (explain/explain new-proc events t new-roles)
            :when (contains? before stage)]
      (println (str "  new blockers for " stage ":"))
      (doseq [r missing]
        (println (str "    ✗ " (explain/reason->text r)))))
    (when-let [{:keys [message]} (pin-refusal new-hash (actor opts) opts)]
      (println (str "  --apply would be refused: " message)))
    (if-not (:apply opts)
      (println "dry run — nothing recorded. Re-run with --apply to migrate.")
      (do (archive-process! new-proc)
          (append!* s (event/migrate-process
                       {:ticket id :actor (actor opts) :at t
                        :parents heads
                        :version (:process/version new-proc)
                        :process-hash new-hash
                        :reason (:reason opts)})
                    opts)
          (println "migrated — ticket now pins" (shash new-hash) "…")))))

(defn cmd-process
  "process sign <name> [--key K]: publish the current definition —
  archive it content-addressed and sign the archived canonical bytes
  with the composite key under the context tik-process (ADR 0015,
  ADR 0055). The hash stays the identity; the signature is the
  authority."
  [{:keys [pos opts]}]
  (let [[sub proc-name] pos]
    (when-not (and (= "sign" sub) proc-name)
      (die "usage: tik process sign <name> [--key K]"))
    (let [key (or (signing-key opts) (die "no key: pass --key or set TIK_KEY"))
          proc (load-process proc-name)
          hash (archive-process! proc)
          sig (publish-definition! key hash)]
      (println "published" proc-name "@" hash)
      (println "signature" (.getName ^File sig)))))

(defn cmd-attest
  "attest <id> <claim-edn> [--body <edn>]: record an attestation — a
  signed claim whose semantics the kernel ignores (ADR 0009), read by
  lenses and by the v2 :attested-within guard."
  [{:keys [pos opts]}]
  (let [[ticket claim-str] pos
        _ (when-not claim-str (die "usage: tik attest <id> <claim-edn>"))
        s (the-store)
        id (resolve-id s ticket)
        claim (canonical/parse claim-str)
        extra (some-> (:body opts) canonical/parse)]
    (append!* s (compose/event-for s nil {:verb :attest :ticket id :claim claim :body extra}
                                   (actor opts) (now))
              opts)
    (println "attested" (pr-str claim) "as" (actor opts))))

(defn- invalid-actor-name!
  "Refuse `actor-name` unless it is one principal."
  [actor-name]
  ;; the name is written verbatim into the actors registry
  ;; (`<name> namespaces="…" <key>`); whitespace, a quote, or a newline
  ;; would split it into a second, attacker-shaped line (binding a victim
  ;; principal to a stray key) or widen the namespace restriction —
  ;; reject it rather than corrupt the trust base
  (when-not (identity/principal? actor-name)
    (die (str "invalid actor name " (pr-str actor-name)
              ": letters, digits and ._@+-, or a canonical SPIFFE ID"
              " spiffe://<trust domain>/<path>, at most 1022 bytes (the name is written"
              " verbatim into the allowed-signers registry, where *, ?,"
              " ! and , are principal patterns)"))))

(defn- composite-registration
  "The actors line registering the composite public key line `pubkey`
  read from `pubkey-file` for `actor-name` in the namespaces `nss` (the
  --namespaces text), refusing a key the registry already names."
  [actor-name pubkey pubkey-file nss]
  (let [pk (or (ck/parse-public-key-line pubkey)
               (die (str pubkey-file " is not one " (str/join " or " (map :type ck/key-types))
                         " public key line ("
                         (str/join " or " (for [{:keys [type scheme]} ck/key-types]
                                            (str type ", base64 of " (:public-key-bytes scheme) " bytes")))
                         ", optional comment) - `tik key generate` prints one")))
        _ (when-not (string? nss)
            (die (str "a composite key is granted namespaces exactly: pass --namespaces"
                      " with one or more of " (str/join "," (sort ck/contexts)))))
        listed (str/split nss #"," -1)
        line (try (ck/actors-line actor-name listed pk)
                  (catch clojure.lang.ExceptionInfo e (die (str "tik actor add: " (ex-message e)))))
        f (io/file (root) "actors")
        fpr (ck/fingerprint pk)]
    (when-let [r (and (.isFile f)
                      (some #(when (= fpr (:fingerprint %)) %)
                            (keep ck/parse-actors-line (str/split-lines (slurp f)))))]
      (die (str "the key " (subs fpr 0 16) " is already registered"
                (when (:actor r) (str " for " (:actor r))) "; a key is registered once")))
    {:line line :fingerprint fpr}))

(defn- add-actor!
  "actor add <name> <pubkey-file> [--namespaces a,b]: append one
  registration to the actors file."
  [actor-name pubkey-file opts]
  (invalid-actor-name! actor-name)
  (let [pubkey (str/trim (slurp-existing "public key" pubkey-file))
        composite? (ck/composite-type? (first (str/split pubkey #"\s+" 2)))
        {:keys [line fingerprint]}
        (if composite?
          (composite-registration actor-name pubkey pubkey-file (:namespaces opts))
          (do (when (str/includes? pubkey "PRIVATE KEY-----")
                (die (str pubkey-file " holds a private key; register its public key line,"
                          " which `tik key public " pubkey-file "` prints")))
              (when-not (identity/public-key-line? pubkey)
                (die (str pubkey-file " is not one OpenSSH public key"
                          " (type, base64 blob, optional comment, one line)")))
              (when (contains? opts :namespaces)
                (die (str "--namespaces is for composite keys; an OpenSSH key is"
                          " registered for tik-* as before")))
              {:line (sign/allowed-signers-line actor-name pubkey)
               :fingerprint (sign/fingerprint pubkey)}))
        f (io/file (root) "actors")
        first-actor? (not (registers-actors?))]
    (spit f (str line "\n") :append true)
    (println "ok" fingerprint)
    (when (and first-actor? (not (.isFile (io/file (root) "definitions.edn"))))
      (binding [*out* *err*]
        (println (str "note: with an actors file, tickets pin only published definitions"
                      " - publish each with `tik process sign <name>`, or declare"
                      " {:pin :any} in definitions.edn if this store does not sign them"))))))

(defn- check-actors!
  "actor check: report every composite key line of the actors file that
  grants nothing, and exit 1 when there is one."
  []
  (let [f (io/file (root) "actors")
        {:keys [keys errors]} (ck/read-actors (when (.isFile f) (slurp f)))]
    (doseq [{:keys [line error]} errors]
      (println (str "actors:" line ": " error)))
    (if (seq errors)
      (die (str (count errors) " composite key line" (when (< 1 (count errors)) "s")
                " grant nothing"))
      (println "ok" (count keys) (str "composite key" (when (not= 1 (count keys)) "s"))))))

(defn cmd-actor
  "actor add <name> <pubkey-file> [--namespaces a,b] | actor check: bind
  an actor to a key in the store's actors registry (identity ladder rung
  1, PLAN §9), or check its composite key lines (ADR 0055, point 5). An
  OpenSSH key is registered for tik-*; a composite key only for the
  namespaces --namespaces lists."
  [{:keys [pos opts]}]
  (let [[sub actor-name pubkey-file & more] pos]
    (cond
      (and (= "check" sub) (nil? actor-name)) (check-actors!)
      (and (= "add" sub) actor-name pubkey-file (empty? more)) (add-actor! actor-name pubkey-file opts)
      :else (die "usage: tik actor add <name> <pubkey-file> [--namespaces a,b] | tik actor check"))))

(defn cmd-role
  "roles add <role> <actor> | roles remove <role> <actor>: the store's
  role register (`roles.edn`), which decides membership for every ticket
  at once instead of per pinned definition. Bare `tik roles` renders the
  view (tik.query/cmd-roles).

  A definition declares which roles exist and who starts in them; who is
  in one today is store state. Editing the register takes effect on
  in-flight tickets immediately — no definition version bump, no
  per-ticket migration — so a departure actually removes authority and a
  hire actually confers it."
  [{:keys [pos]}]
  (let [usage "usage: tik roles [add|remove] <role> <actor>"
        [sub role-name actor-name] pos
        _ (when-not (and (#{"add" "remove"} sub) role-name actor-name)
            (die usage))
        f (roles-file)
        register (or (role-register) {})
        r (keyword role-name)
        members (get-in register [r :members] [])
        write! (fn [m]
                 (spit f (bedn/write-pretty (assoc-in register [r :members] m)
                                            {:width 72 :sort-keys? true}))
                 (println "ok"))]
    (case sub
      "add"
      (do
        (when-not (contains? register r)
          ;; the register owns a role wholly once it names it, so say so
          ;; the first time rather than let a definition's members
          ;; silently stop counting
          (println (str "note: " (name r) " was not in the register;"
                        " from now on the register decides its membership,"
                        " not any process definition — members a definition"
                        " declares stop counting. `tik roles` shows the"
                        " effect.")))
        (if (some #{actor-name} members)
          (println (str actor-name " is already in " (name r)))
          (write! (vec (sort (conj members actor-name))))))

      "remove"
      (do
        (when-not (contains? register r)
          (die (str "role " (name r) " is not in the register — "
                    "`tik roles add " (name r) " <actor>` first, which is"
                    " what moves it out of the pinned definitions")))
        (write! (vec (remove #{actor-name} members)))))))

(defn cmd-sign
  "Sign this actor's OWN events that this key has not signed yet. A
  signature is an authorship claim (ADR 0010), so signing another
  actor's events would assert something false — those are skipped.
  A composite key (ADR 0055) adds `.csig.` sidecars under tik-event; an
  OpenSSH key adds SSHSIG `.sig.` sidecars, which is how an event written
  without a signature gains the classical one a migration anchor credits.
  TIK_PQ_KEY adds the ML-DSA-65 sidecars (ADR 0036) the same way, which
  is how events written before a store took up post-quantum signatures
  gain them."
  [{:keys [pos opts]}]
  (let [s (the-store)
        id (resolve-id s (first pos))
        key (signing-key opts)
        pq-key (pq-signing-key opts)
        _ (when-not (or key pq-key)
            (die "no key: pass --key or set TIK_KEY, or set TIK_PQ_KEY"))
        me (actor opts)
        names (set (store/sidecar-names s id))
        mine (filter #(= me (:event/actor %)) (store/events s id))]
    (when (and key (ck/composite-key-file? key))
      (let [fpr (try (ck/fingerprint (ck/public-key-of key))
                     (catch clojure.lang.ExceptionInfo ex (die (ex-message ex))))
            unsigned (remove #(contains? names (event-signature/sidecar-name (:event/id %) fpr))
                             mine)]
        (doseq [e unsigned
                :let [eid (:event/id e)
                      {:keys [name signature]}
                      (try (event-signature/signed key eid (store/event-bytes s id eid))
                           (catch clojure.lang.ExceptionInfo ex
                             (die (str "cannot sign " (shash eid) "…: " (ex-message ex)))))]]
          (store/put-sidecar! s id name signature))
        (println "signed" (count unsigned) "event(s) as" me
                 (str "(" (count mine) " authored, composite key)"))))
    ;; an OpenSSH key signs classically: the last classical signature a
    ;; store receives before its migration anchor (ADR 0055 point 8)
    (when (and key (not (ck/composite-key-file? key)))
      (let [fpr (sign/fingerprint (sign/pubkey key))
            unsigned (remove #(contains? names (str (:event/id %) ".sig." fpr))
                             mine)]
        (doseq [e unsigned]
          (put-signature! s key id (:event/id e) "sig" sign/namespace-event
                          (store/event-bytes s id (:event/id e))))
        (println "signed" (count unsigned) "event(s) as" me
                 (str "(" (count mine) " authored, key " fpr ")"))))
    (when pq-key
      (let [added (reduce (fn [n e]
                            (let [sc (pq-sidecar pq-key me (:event/id e)
                                                 (store/event-bytes s id (:event/id e)))]
                              (if (contains? names (:name sc))
                                n
                                (do (store/put-sidecar! s id (:name sc) (:signature sc))
                                    (inc n)))))
                          0 mine)]
        (println "signed" added "event(s) post-quantum as" me
                 (str "(" (count mine) " authored)"))))))
