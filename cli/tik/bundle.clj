;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bundle
  "The evidence-bundle format, and re-derivation from a bundle alone.

  A bundle is a file store cut down to one ticket and everything that
  ticket's derivation needs: the events, their detached signatures, the
  hash-pinned definition that judges them, the registry the signatures
  check against, and the key bindings that registry rests on. That is
  what makes it evidence rather than an archive — a recipient recomputes
  the answer instead of being told it.

  Nothing here reads an ambient store. Every function takes the
  directory, so one process can re-derive many bundles at once and none
  of them can reach the machine's own tickets.

  Everything the format promises is checked HERE, against the files,
  never taken from the manifest: the manifest declares the packaging
  version and nothing else, because everything else is derivable. A
  bundle arrives from a stranger, so the reader treats it as hostile —
  the archive is unpacked by this namespace rather than by `tar`, the
  shipped `verify.sh` is never executed, and the definition must lint
  before it is allowed to judge anything."
  (:require [briko.fs :as bfs]
            [briko.tar :as tar]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.credit :as credit]
            [tik.dag :as dag]
            [tik.delegation :as delegation]
            [tik.delegation-trust :as delegation-trust]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.explain :as explain]
            [tik.guard :as guard]
            [tik.identity-trust :as identity-trust]
            [tik.jwks :as jwks]
            [tik.lint :as lint]
            [tik.migration-anchor :as anchor]
            [tik.process :as process]
            [tik.pqsig :as pqsig]
            [tik.sigpolicy :as sigpolicy]
            [tik.reduce :as red]
            [tik.register :as register]
            [tik.register-audit :as register-audit]
            [tik.role-source :as membership]
            [tik.sign :as sign]
            [tik.stage :as stage]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.witness-mark :as witness-mark])
  (:import (java.io File)
           (java.time Instant)))

(def format-name
  "The format's name, so a reader can say what it is holding."
  "tik-evidence-bundle")

(def format-version
  "The on-disk contract's version. Bumped only when a conforming reader
  written against the previous version would compute a different answer
  or fail — see docs/content/evidence/bundle-format.md. Version 2 carries
  composite signatures and the migration anchor of ADR 0055, which a
  version-1 reader would pass over and so credit nothing to. Version 3
  carries delegations that name events by digest (ADR 0068), and a
  version-2 reader would credit nothing to those events. Version 4
  carries the signed role register (ADR 0039) in place of roles.edn, which
  a version-3 reader would pass over and so derive under the definition's
  own members."
  4)

(def readable-versions
  "The format versions this reader knows. A bundle that declares another
  is declined rather than read by the rules of a version it does not
  follow."
  #{1 2 3 4})

(def manifest-name "bundle.edn")

(defn manifest-edn
  "The manifest a producer writes. It declares the packaging contract and
  NOTHING else: the ticket, the process, the head and the stage are all
  derivable from the files, and a bundle that declared them would be
  inviting a reader to believe the producer instead of the evidence."
  []
  (str "{:bundle/format " (pr-str format-name)
       " :bundle/version " format-version "}\n"))

(defn manifest
  "The manifest as data. A bundle without one is version 1 — the format
  as it shipped before it had a name, which is the compatibility
  baseline every later version is measured against."
  [dir]
  (let [f (io/file dir manifest-name)]
    (if-not (.isFile f)
      {:format format-name :version 1 :declared? false}
      (let [m (try (canonical/parse (slurp f)) (catch Exception _ nil))]
        {:format (or (:bundle/format m) format-name)
         :version (or (:bundle/version m) 1)
         :declared? true}))))

;; ------------------------------------------------------- unpacking, safely

(def default-limits
  "What an unpacked bundle may cost. A submitted archive is untrusted
  input, so the ceilings are part of the reader, not an afterthought: a
  few kilobytes of gzip expands without bound otherwise."
  {:max-entries 20000
   :max-bytes (* 64 1024 1024)
   :max-entry-bytes (* 16 1024 1024)})

(defn- refuse!
  "Refuse a bundle that is malformed, saying why in `msg`."
  [msg]
  (throw (ex-info msg {:reason :bundle/malformed})))

(defn untar-gz!
  "Unpack the gzipped tar `tgz` into the existing directory `dest` through
  briko.tar, reading it ourselves rather than handing an untrusted
  archive to `tar`.

  Only regular files and directories travel: a link, a device node or an
  entry type the reader does not know is refused by name rather than
  quietly skipped, because a reader that ignores what it does not
  understand cannot say what it verified. Every name is checked before
  anything is created, nothing is written through a symbolic link, every
  header checksum and the gzip checksum are verified, an archive that
  stops before its end marker is refused, and entry count and byte totals
  are capped by `limits` over `default-limits`. A refusal is an ex-info
  with :reason :bundle/malformed and briko's :type."
  ([tgz dest] (untar-gz! tgz dest default-limits))
  ([tgz dest limits]
   (try
     (tar/unpack! (str tgz) (str dest)
                  (assoc (merge default-limits (select-keys limits (keys default-limits)))
                         :types #{:file :dir}))
     (catch clojure.lang.ExceptionInfo e
       (if (or (tar/refusal? e) (bfs/refusal? e))
         (throw (ex-info (ex-message e) {:reason :bundle/malformed :type (:type (ex-data e))} e))
         (throw e))))))

(defn delete-tree!
  "Remove a directory this namespace created, and everything in it. A
  symbolic link in it, which an unpacked archive may hold, is removed and
  never followed. An entry that cannot be removed is left, because this
  runs on the way out of a call whose own result or error matters more."
  [dir]
  (when dir
    (try (bfs/delete-tree! dir)
         (catch clojure.lang.ExceptionInfo e
           (when-not (bfs/refusal? e) (throw e))))
    nil))

(defn open!
  "A bundle as a directory: `src` may already be one, or a .tgz that is
  unpacked into a fresh temp directory. Returns {:dir :tmp} — :tmp is
  the caller's to delete when the work is done."
  ([src] (open! src default-limits))
  ([src limits]
   (let [f (io/file src)]
     (when-not (.exists f)
       (refuse! (str "no such bundle: " src)))
     (if (.isDirectory f)
       {:dir f}
       ;; the caller removes it through :tmp; briko.fs/private-temp-dir!
       ;; would keep an exit removal registered for every bundle a
       ;; long-running verifier reads
       (let [tmp (.toFile (java.nio.file.Files/createTempDirectory
                           "tik-bundle-read"
                           (into-array java.nio.file.attribute.FileAttribute
                                       [(java.nio.file.attribute.PosixFilePermissions/asFileAttribute
                                         (java.nio.file.attribute.PosixFilePermissions/fromString "rwx------"))])))]
         ;; a refused archive is the caller's error, the half-unpacked
         ;; directory is ours to remove
         (try (untar-gz! f tmp limits)
              (catch Throwable t
                (delete-tree! tmp)
                (throw t)))
         {:dir tmp :tmp tmp})))))

(defn digest
  "The bundle's content address — sha256 over the archive as submitted.
  The cache key a service may keep, because it names bytes that cannot
  change under it."
  [^File f]
  (when (.isFile f)
    (canonical/address-of-bytes (java.nio.file.Files/readAllBytes (.toPath f)))))

;; ---------------------------------------------------------------- layout

(defn- files-under
  "The files in `dir` that satisfy `pred`, sorted by name; none when it is no directory."
  [^File dir pred]
  (if-not (.isDirectory dir)
    []
    (vec (sort-by #(.getName ^File %) (filter pred (.listFiles dir))))))

(defn- edn?
  "Whether `f` is a regular file named *.edn."
  [^File f] (and (.isFile f) (str/ends-with? (.getName f) ".edn")))

(defn layout
  "Where everything is, checked as we go: exactly one ticket directory,
  the definition its create event pinned, the registry, and the optional
  parts (blobs, key bindings, a role register)."
  [dir]
  (let [tickets (io/file dir "tickets")
        tdirs (filter #(.isDirectory ^File %) (or (.listFiles tickets) []))]
    (when-not (.isDirectory tickets)
      (refuse! "no tickets/ directory — an evidence bundle carries one"))
    (when-not (= 1 (count tdirs))
      (refuse! (str "a bundle carries exactly one ticket, found "
                    (count tdirs))))
    (let [^File tdir (first tdirs)]
      {:dir dir
       :ticket (.getName tdir)
       :events-dir (io/file tdir "events")
       :blobs-dir (io/file tdir "blobs")
       :actors (io/file dir "actors")
       :pq-signers (io/file dir "pq-signers")
       :signature-policy (io/file dir "signatures.edn")
       :delegation-policy (io/file dir "delegation.edn")
       :roles (io/file dir "roles.edn")
       :register-dir (io/file dir "register")
       :anchors-dir (io/file dir anchor/directory)
       :identity-dir (io/file dir "identity")
       :definitions-dir (io/file dir "processes" "by-hash")})))

;; ------------------------------------------------------------ the checks

(declare bindings)

(defn- rung-1-text
  "The bundle's `actors` without the lines a key binding earned. The file
  carries both rungs for verify.sh, and only the curated lines may sign a
  delegation (ADR 0037): a key a binding grants cannot delegate."
  [{:keys [actors] :as layout*}]
  (when (.isFile ^File actors)
    (let [earned (keep :public-key (bindings layout*))]
      (str/join "\n" (remove (fn [line] (some #(str/includes? line (str %)) earned))
                             (str/split-lines (slurp actors)))))))

(defn- delegation-policy
  "The producer store's delegation policy, as delegation.edn carries it:
  no file is no touch requirement, and a file that does not parse, or
  holds anything but `{:require-touch bool}`, trusts no delegation."
  [{:keys [delegation-policy]}]
  (if-not (.isFile ^File delegation-policy)
    {:require-touch false}
    (delegation-trust/policy-of
     {:delegation (try (canonical/parse (slurp delegation-policy))
                       (catch Exception _ ::unreadable))})))

(defn- judged-delegations
  "The delegations under identity/, each judged as the store would judge
  it, against the curated actors lines and the travelling policy."
  [{:keys [identity-dir] :as layout*}]
  (let [signers (rung-1-text layout*)
        composite (when signers (event-signature/registry signers))
        policy (delegation-policy layout*)]
    (vec (for [^File f (files-under identity-dir edn?)
               :let [e (try (fstore/read-event f) (catch Exception _ nil))]
               :when e
               d (delegation/delegations [e])
               :let [bytes (java.nio.file.Files/readAllBytes (.toPath f))
                     sidecars (fn [kind]
                                (files-under identity-dir
                                             (fn [^File g]
                                               (and (.isFile g)
                                                    (str/starts-with? (.getName g)
                                                                      (str (:event/id e) "." kind "."))))))
                     sigs (mapv #(java.nio.file.Files/readAllBytes (.toPath ^File %))
                                (sidecars "sig"))
                     csigs (mapv (fn [^File g]
                                   {:name (.getName g)
                                    :signature (java.nio.file.Files/readAllBytes (.toPath g))})
                                 (sidecars event-signature/kind))]]
           (merge d (delegation-trust/judge d {:bytes bytes :sigs sigs :composite-sigs csigs
                                               :signers signers :composite composite
                                               :policy policy}))))))

(defn- ok
  "A passing check reporting `msg`."
  [msg] {:ok? true :msg msg})
(defn- bad
  "A failing check reporting `msg`."
  [msg] {:ok? false :msg msg})
(defn- note
  "A check that neither passes nor fails, reporting `msg`."
  [msg] {:note? true :msg msg})

(defn- hashes-as-named?
  "sha256(bytes) = filename, the property the whole format rests on."
  [^File f strip-edn?]
  (let [bytes (java.nio.file.Files/readAllBytes (.toPath f))
        named (cond-> (.getName f) strip-edn? (str/replace #"\.edn$" ""))]
    (= named (canonical/address-of-bytes bytes))))

(defn integrity-checks
  "L0: every stored file's name is the sha256 of its bytes, its bytes are
  exactly the canonical hashed region, and it parses as an event."
  [{:keys [events-dir blobs-dir definitions-dir identity-dir register-dir]}]
  (let [event-files (concat (files-under events-dir edn?)
                            (mapcat #(files-under (io/file % "events") edn?)
                                    (files-under (io/file register-dir "tickets")
                                                 (fn [^File f] (.isDirectory f))))
                            (files-under identity-dir edn?))]
    (vec
     (concat
      (for [^File f event-files]
        (if-not (hashes-as-named? f true)
          (bad (str (.getName f) " does not hash to its name"))
          (let [stem (str/replace (.getName f) #"\.edn$" "")
                e (try (fstore/read-event f) (catch Exception ex ex))]
            (cond
              (instance? Exception e)
              (bad (str stem " is not readable as an event: "
                        (ex-message ^Exception e)))

              (not= (slurp f) (canonical/emit (dissoc e :event/id)))
              (bad (str stem " is not exactly the canonical hashed region"))

              (not (event/valid? e))
              (bad (str stem " is not a schema-valid event"))

              :else (ok (str stem " hashes to its name and is schema-valid"))))))
      (for [^File f (files-under definitions-dir edn?)]
        (if (hashes-as-named? f true)
          (ok (str (.getName f) " definition bytes hash to their name"))
          (bad (str (.getName f) " definition does not hash to its name"))))
      (for [^File f (files-under blobs-dir (fn [^File f] (.isFile f)))]
        (if (hashes-as-named? f false)
          (ok (str (.getName f) " blob bytes hash to their name"))
          (bad (str (.getName f) " blob does not hash to its name"))))))))

(defn dag-checks
  "Every parent an event names is present, and the ticket has exactly one
  root. A signature binds an event's BYTES, not its PRESENCE, so without
  this a suppressed interior event leaves every remaining file hashing
  and verifying while the history it commits to is gone."
  [events]
  (let [missing (dag/missing-parents events)
        roots (dag/roots events)]
    [(if (empty? missing)
       (ok "every referenced parent is present")
       (bad (str (count missing) " referenced parent(s) missing: "
                 (str/join ", " (sort missing)))))
     (if (= 1 (count roots))
       (ok "exactly one root event")
       (bad (str "expected exactly one root event, found " (count roots))))]))

(defn- sidecar-files
  "The sidecars of kind `kind` (sig, pqsig, ...) of event `id` in `events-dir`, sorted by name."
  [^File events-dir id kind]
  (files-under events-dir
               (fn [^File f]
                 (and (.isFile f)
                      (str/starts-with? (.getName f) (str id "." kind "."))))))

(defn authorship-checks
  "L1, SSHSIG: each `.sig.` sidecar verifies AS THE EVENT'S OWN
  `:event/actor`, never merely as some registered principal — otherwise a
  registered actor forges another's authorship and the audit still
  passes. Which events end up covered is `coverage-checks`' to say.

  Which sidecars are still read (ADR 0055 point 8) follows from :anchors,
  the crediting anchors as `tik.credit/anchor-view` shapes them, and
  :composite, the ids of the events a composite signature by their own
  actor covers. A sidecar an anchor stands for is not verified, and one by
  a key `actors` does not name passes beside such a composite signature."
  [{:keys [events-dir actors] :as layout*} events {:keys [anchors composite]}]
  (cond
    (not (.isFile ^File actors))
    [(note "no actors registry travels with this bundle — authorship is unclaimed")]
    :else
    (let [delegations (delay (judged-delegations layout*))]
      (vec (for [e (red/ordered events)
                 :let [id (:event/id e)]
                 ^File sig (sidecar-files events-dir id "sig")
                 :let [bytes (java.nio.file.Files/readAllBytes
                              (.toPath (io/file events-dir (str id ".edn"))))
                       sb (java.nio.file.Files/readAllBytes (.toPath sig))
                       actor (:event/actor e)
                       superseded (when (and (contains? composite id)
                                             (credit/supersedable? (slurp actors) (.getName sig) sb))
                                    (ok (str (.getName sig) " is superseded by the composite"
                                             " signature of " actor)))]]
                        ;; an event names its own author, and the signature
                        ;; must verify AS THAT ACTOR — an event whose actor
                        ;; is missing or is not a name has nothing to bind
                        ;; a signature to, which is a failure and not an
                        ;; error to raise on
             (cond
               (not (string? actor))
               (bad (str (.getName sig) " covers an event with no"
                         " :event/actor to bind it to"))

               (credit/classical-cover anchors e (.getName sig) sb)
               (ok (str (.getName sig) " is credited by the migration anchor as " actor
                        " (not read)"))

               :else
                          ;; nil is "could not judge" — an unsupported key type
                          ;; with no ssh-keygen to fall back to — and being
                          ;; unable to check is a note, never a failure
               (case (try (sign/verify-bytes actors bytes sb actor)
                          (catch Exception _ false))
                 true (ok (str (.getName sig) " verifies as " actor))
                 false (if-let [d (delegation-trust/credit @delegations e bytes sb)]
                         (ok (str (.getName sig) " verifies as " actor
                                  " (delegated by " (subs (str (:event d)) 0 (min 19 (count (str (:event d))))) "…)"))
                         (or superseded
                             (bad (str (.getName sig) " does not verify as"
                                       " its event's actor (" actor ")"))))
                 (note (str (.getName sig) " is a key type this"
                            " build cannot check, and no ssh-keygen"
                            " is here to ask")))))))))

(defn pq-checks
  "L1, post-quantum half (ADR 0036): every `.pqsig.` sidecar verifies as
  its event's own actor through `pq-signers`. A sidecar without the
  registry, or a registry that does not parse, fails: a signature that
  travels is a claim, and a claim nobody can check is not evidence."
  [{:keys [events-dir pq-signers]} events]
  (let [sidecars (for [e (red/ordered events)
                       ^File f (sidecar-files events-dir (:event/id e) "pqsig")]
                   [e f])
        registry (when (and (seq sidecars) (.isFile ^File pq-signers))
                   (try (pqsig/parse-registry (slurp pq-signers))
                        (catch clojure.lang.ExceptionInfo e e)))]
    (cond
      (empty? sidecars) []
      (nil? registry)
      [(bad (str (count sidecars) " post-quantum signature(s) travel without"
                 " the pq-signers registry that checks them"))]
      (instance? Exception registry) [(bad (ex-message registry))]
      :else
      (vec (for [[e ^File f] sidecars
                 :let [id (:event/id e)
                       actor (:event/actor e)
                       holds? (pqsig/check-event
                               registry
                               {:actor actor
                                :fpr (pqsig/sidecar-fpr (.getName f))
                                :signature (java.nio.file.Files/readAllBytes (.toPath f))
                                :event-bytes (java.nio.file.Files/readAllBytes
                                              (.toPath (io/file events-dir (str id ".edn"))))
                                :namespace sign/namespace-event})]]
             (if holds?
               (ok (str (.getName f) " verifies post-quantum as " actor))
               (bad (str (.getName f) " does not verify post-quantum as its"
                         " event's actor (" actor ")"))))))))

(defn- pq-registry
  "The bundle's post-quantum signer registry, or nil when it has none or it does not parse."
  [{:keys [pq-signers]}]
  (when (.isFile ^File pq-signers)
    (try (pqsig/parse-registry (slurp pq-signers))
         (catch clojure.lang.ExceptionInfo _ nil))))

(defn- event-bytes
  "The stored bytes of event `id` in `events-dir`."
  ^bytes [events-dir id]
  (java.nio.file.Files/readAllBytes (.toPath (io/file events-dir (str id ".edn")))))

(defn- classical-verified?
  "Whether one of the crediting `anchors` lists `e` verified for its own
  actor, or some `.sig.` sidecar of `e` verifies as that actor, directly
  or through a delegation that covers it."
  [{:keys [events-dir actors]} delegations anchors e]
  (let [bytes (event-bytes events-dir (:event/id e))]
    (boolean
     (and (string? (:event/actor e)) (.isFile ^File actors)
          (or (credit/classical-anchor anchors e)
              (some (fn [^File sig]
                      (let [sb (java.nio.file.Files/readAllBytes (.toPath sig))]
                        (or (true? (try (sign/verify-bytes actors bytes sb (:event/actor e))
                                        (catch Exception _ false)))
                            (some? (delegation-trust/credit @delegations e bytes sb)))))
                    (sidecar-files events-dir (:event/id e) "sig")))))))

(defn- pq-verified?
  "Whether some post-quantum sidecar of `e` verifies as its own actor under `registry`."
  [{:keys [events-dir]} registry e]
  (let [bytes (event-bytes events-dir (:event/id e))]
    (boolean
     (some (fn [^File f]
             (pqsig/check-event registry {:actor (:event/actor e)
                                          :fpr (pqsig/sidecar-fpr (.getName f))
                                          :signature (java.nio.file.Files/readAllBytes (.toPath f))
                                          :event-bytes bytes
                                          :namespace sign/namespace-event}))
           (sidecar-files events-dir (:event/id e) "pqsig")))))

;; ------------------------------------------- composite signatures, ADR 0055

(defn- composite-registry
  "The composite keys the bundle's `actors` registers, by fingerprint;
  none without the file."
  [{:keys [actors]}]
  (if (.isFile ^File actors)
    (event-signature/registry (slurp actors))
    {}))

(defn composite-verdicts
  "Every `.csig.` sidecar of `events`, judged as `tik verify` judges it:
  [{:event :file :verdict :delegation}]. A sidecar whose key `actors` does
  not register is credited through a trusted delegation that covers its
  event and names that key, with the verdict :delegated, and keeps
  :unknown-key otherwise."
  [{:keys [events-dir] :as layout*} events]
  (let [registry (composite-registry layout*)
        delegations (delay (judged-delegations layout*))]
    (vec (for [e (red/ordered events)
               ^File f (sidecar-files events-dir (:event/id e) event-signature/kind)
               :let [bytes (event-bytes events-dir (:event/id e))
                     sig (java.nio.file.Files/readAllBytes (.toPath f))
                     {:keys [verdict]} (event-signature/judge
                                        registry
                                        {:actor (:event/actor e) :event-id (:event/id e)
                                         :event-bytes bytes :name (.getName f) :signature sig})
                     d (when (= :unknown-key verdict)
                         (delegation-trust/credit-composite @delegations e bytes sig))]]
           {:event e :file f :verdict (if d :delegated verdict) :delegation d}))))

(defn composite-checks
  "L1, composite (ADR 0055 point 2): every `.csig.` sidecar verifies as
  its own event's actor, through a key `actors` grants `tik-event` or
  through a delegation in `identity/`. A composite signature that travels
  and fails is a failure, whoever it names."
  [verdicts]
  (vec (for [{:keys [event ^File file verdict delegation]} verdicts
             :let [actor (:event/actor event)]]
         (case verdict
           :verified (ok (str (.getName file) " verifies as " actor " (composite)"))
           :delegated (ok (str (.getName file) " verifies as " actor " (composite, delegated by "
                               (subs (str (:event delegation)) 0 (min 19 (count (str (:event delegation)))))
                               "…)"))
           (bad (str (.getName file) " "
                     (case verdict
                       :other-actor (str "names a key actors registers for another actor,"
                                         " not its event's actor (" actor ")")
                       :bad-signature (str "does not verify as its event's actor (" actor
                                           ") under the key it names")
                       (event-signature/verdict-text verdict))))))))

(defn- event-ref
  "The first 19 characters of event id `id`, for a message."
  [id]
  (let [id (str id)] (subs id 0 (min 19 (count id)))))

(defn manifest-verdicts
  "Every event of `events` outside `credited` (ids) that a manifest
  delegation of its own actor under identity/ names by digest (ADR 0068):
  [{:event :delegation :why}]. :why is nil when a trusted delegation names
  it, and otherwise says why the one that does is not trusted. A manifest
  that is not well formed names nothing."
  [{:keys [events-dir] :as layout*} events credited]
  (let [manifests (delay (filterv #(= :manifest (:form %)) (judged-delegations layout*)))]
    (vec (for [e (red/ordered events)
               :when (and (= :fact/assert (:event/type e))
                          (not (contains? credited (:event/id e)))
                          (seq @manifests))
               :let [digest (delegation/digest (event-bytes events-dir (:event/id e)))
                     naming (filter #(delegation/names? % e digest) @manifests)
                     d (or (first (filter :trusted? naming)) (first naming))]
               :when d]
           {:event e :delegation d :why (when-not (:trusted? d) (:why d))}))))

(defn manifest-checks
  "L1 for the events a manifest delegation names (ADR 0068): a trusted
  delegation vouches for the event's bytes as its actor. A delegation that
  travels, names an event nothing else credits and is not trusted is a
  failure, as a signature that does not verify is."
  [verdicts]
  (vec (for [{:keys [event delegation why]} verdicts
             :let [text (str (:event/id event) " is named by the delegation "
                             (event-ref (:event delegation)) "…")]]
         (if why
           (bad (str text ", which is not trusted: " why))
           (ok (str text " as " (:event/actor event) " (by digest)"))))))

(defn parse-expected-anchor
  "The anchor digest a reader pins, as 64 lowercase hex characters, from
  that or `sha256-` followed by it. A prefix is refused for the reason
  `parse-expected-definition` gives."
  [s]
  (let [hex (str/replace (str/trim (str s))
                         (re-pattern (str "^" canonical/address-prefix)) "")]
    (when-not (re-matches #"[0-9a-f]{64}" hex)
      (refuse! (str "--expect-anchor takes the full SHA-256 of the anchor file"
                    " (64 hex characters, optionally after sha256-), not " (pr-str s))))
    hex))

(defn parse-expected-register-root
  "The role register's root fingerprints a reader expects, sorted, from
  their comma-separated list `s`. A value that is no fingerprint is
  refused, never ignored."
  [s]
  (let [roots (vec (sort (distinct (str/split (str s) #"," -1))))]
    (when-not (every? register/fingerprint? roots)
      (refuse! (str "--expect-register-root takes root fingerprints of 64 lower-case hex characters,"
                    " separated by commas")))
    roots))

(defn anchor-report
  "Every migration anchor under `anchors/`, judged:
  [{:stem :digest :body :error :judged :ok?}]. An anchor is ok when it
  reads as a valid body under its own name, at least one witness
  signature travels with it, and every one that does verifies."
  [{:keys [anchors-dir] :as layout*}]
  (let [registry (composite-registry layout*)]
    (vec (for [^File f (files-under anchors-dir edn?)
               :let [stem (str/replace (.getName f) #"\.edn$" "")
                     bytes (java.nio.file.Files/readAllBytes (.toPath f))
                     {:keys [body error]} (anchor/read-anchor stem bytes)
                     judged (vec (for [^File g (files-under anchors-dir
                                                            (fn [^File g]
                                                              (and (.isFile g)
                                                                   (str/starts-with?
                                                                    (.getName g)
                                                                    (str stem "." event-signature/kind ".")))))]
                                   (assoc (anchor/judge registry
                                                        {:stem stem :anchor-bytes bytes
                                                         :name (.getName g)
                                                         :signature (java.nio.file.Files/readAllBytes (.toPath g))})
                                          :name (.getName g))))]]
           {:stem stem
            :digest (anchor/digest bytes)
            :body body
            :error error
            :judged judged
            :ok? (boolean (and body (seq judged) (every? #(= :verified (:verdict %)) judged)))}))))

(defn crediting-anchors
  "The anchors of `report` that may credit events: every one that is ok,
  or only the one whose digest is `pin` when the reader pinned one."
  [report pin]
  (filterv #(and (:ok? %) (or (nil? pin) (= pin (:digest %)))) report))

(defn anchor-checks
  "The migration anchors (ADR 0055 points 8 and 9): each reads as a valid
  anchor under its own name and carries witness signatures that verify,
  by keys `actors` grants `tik-anchor` and nothing beyond `tik-witness`.
  With `pin`, the anchor with that digest must be among them, and no
  other anchor credits anything. `place` is :bundle (the default) or
  :store, which the messages name."
  ([report pin] (anchor-checks report pin :bundle))
  ([report pin place]
  (let [stem-text #(str anchor/directory "/" (:stem %) ".edn")
        bundle? (not= :store place)]
    (vec
     (concat
      (for [{:keys [error judged body] :as a} report
            c (cond
                error [(bad (str (stem-text a) " " error))]
                (empty? judged) [(bad (str (stem-text a) " carries no witness signature"))]
                :else (for [{:keys [name verdict actor]} judged]
                        (if (= :verified verdict)
                          (ok (str name " verifies as the witness " actor
                                   " (anchor of " (count (:anchor/events body)) " event(s))"))
                          (bad (str name " " (anchor/verdict-text verdict))))))]
        c)
      (cond
        pin
        (concat
         [(if (some #(and (:ok? %) (= pin (:digest %))) report)
            (ok (str "the anchor you pinned (" (subs pin 0 16) "…) "
                     (if bundle? "travels" "is in the store") " and verifies"))
            (bad (str "you pinned the anchor " pin ", and no anchor in this "
                      (if bundle? "bundle" "store") " with that digest verifies")))]
         (for [a report
               :when (and (:ok? a) (not= pin (:digest a)))]
           (note (str (stem-text a) " is not the anchor you pinned and credits nothing"))))

        (some :ok? report)
        (for [a report :when (:ok? a)]
          (note (if bundle?
                  (str (stem-text a) " is unpinned (" (:digest a) "): its witness key is"
                       " one this bundle's actors names, so pin the digest you trust")
                  (str (stem-text a) " is unpinned (" (:digest a) "): pin the digest you"
                       " trust with --expect-anchor or :anchor in stores.edn"))))

        :else []))))))

(defn coverage-checks
  "What ADR 0055 point 6 credits, as notes: how many events a composite
  signature by their own actor covers, how many the crediting anchors
  list as verified, how many a trusted delegation of their own actor names
  by digest (`named`, from `manifest-verdicts`), and how many nothing
  covers, which contribute nothing."
  [events verdicts anchors named]
  (let [covered (into #{} (comp (filter #(#{:verified :delegated} (:verdict %)))
                                (map (comp :event/id :event)))
                      verdicts)
        anchored (into #{} (comp (remove #(covered (:event/id %)))
                                 (filter (fn [e] (some #(anchor/credits? (:body %) (:event/id e)
                                                                         (:event/actor e))
                                                       anchors)))
                                 (map :event/id))
                       events)
        delegated (count (remove :why named))
        neither (- (count events) (count covered) (count anchored) delegated)]
    (cond-> []
      (seq covered) (conj (note (str (count covered) " event(s) carry a composite signature"
                                     " by their own actor")))
      (seq anchored) (conj (note (str (count anchored) " event(s) are covered by the"
                                      " migration anchor")))
      (pos? delegated) (conj (note (str delegated " event(s) are named by a delegation of"
                                        " their own actor")))
      (pos? neither) (conj (note (str neither " event(s) carry no composite signature, and no"
                                      " anchor or delegation covers them — ADR 0055 credits them nothing"))))))

(defn pq-witness-checks
  "L3, post-quantum half (ADR 0036 point 7): every `.pqwitness.` sidecar
  verifies through a pq-signers key allowed to witness."
  [{:keys [events-dir] :as layout*} events]
  (let [registry (pq-registry layout*)]
    (vec (for [e events
               ^File f (sidecar-files events-dir (:event/id e) "pqwitness")
               :let [who (when registry
                           (pqsig/check-witness registry
                                                {:fpr (pqsig/sidecar-fpr (.getName f))
                                                 :signature (java.nio.file.Files/readAllBytes (.toPath f))
                                                 :event-bytes (event-bytes events-dir (:event/id e))}))]]
           (if who
             (ok (str (.getName f) " witnesses post-quantum as " who " (whole ancestry)"))
             (bad (str (.getName f) " is not a post-quantum countersignature by a key"
                       " pq-signers allows to witness")))))))

(defn policy-checks
  "What signatures.edn asks of these events (ADR 0036 points 4 and 7):
  every signature it requires, by the event's own actor, and an ML-DSA-65
  witness anchoring each event claimed before it took effect. An event
  one of the `crediting` anchors (`tik.credit/anchor-view`) lists
  verified for its own actor is classically signed."
  [{:keys [signature-policy events-dir] :as layout*} events crediting]
  (if-not (.isFile ^File signature-policy)
    []
    (let [policy (sigpolicy/parse (slurp signature-policy))
          registry (pq-registry layout*)
          delegations (delay (judged-delegations layout*))
          verified (into {} (for [e events]
                              [(:event/id e)
                               (cond-> #{}
                                 (classical-verified? layout* delegations crediting e) (conj :ssh-ed25519)
                                 (and registry (pq-verified? layout* registry e)) (conj :ml-dsa-65))]))
          anchors (for [e events
                        ^File f (sidecar-files events-dir (:event/id e) "pqwitness")
                        :when (and registry
                                   (pqsig/check-witness registry
                                                        {:fpr (pqsig/sidecar-fpr (.getName f))
                                                         :signature (java.nio.file.Files/readAllBytes (.toPath f))
                                                         :event-bytes (event-bytes events-dir (:event/id e))}))]
                    (:event/id e))
          rows (sigpolicy/judge policy events {:verified verified :anchors anchors})
          failed (remove :ok? rows)]
      (if (seq failed)
        (mapv #(bad (:msg %)) failed)
        [(ok (str "every event meets signatures.edn (" (count events) " checked)"))]))))

(defn witness-checks
  "L3: witness marks and countersignatures over a head. One mark
  timestamps the whole ancestry that head commits to. A composite mark
  (`.cwitness.`, ADR 0055 point 9) counts under a dedicated witness key
  the bundle's `actors` registers; an SSHSIG countersignature
  (`.witness.`) under a principal it registers for tik-witness, unless
  one of the crediting `anchors` (`tik.credit/anchor-view`) stands for it,
  which leaves it unread and witnessing nobody."
  [{:keys [events-dir ^File actors]} events anchors]
  (let [heads (dag/heads events)
        by-id (into {} (map (juxt :event/id identity)) events)
        ticket (some :event/ticket events)
        registry (if (.isFile actors) (event-signature/registry (slurp actors)) {})
        marks (for [h heads, ^File sc (sidecar-files events-dir h witness-mark/kind)]
                [h sc])
        pairs (for [h heads, ^File sc (sidecar-files events-dir h "witness")]
                [h sc])]
    (if (and (empty? marks) (empty? pairs))
      [(note "no countersigned heads")]
      (into
       (vec (for [[h ^File sc] marks
                  :let [{:keys [verdict witness at]}
                        (witness-mark/judge registry
                                            {:name (.getName sc) :target h
                                             :expect {:witness/ticket ticket :witness/head h}
                                             :mark-bytes (java.nio.file.Files/readAllBytes (.toPath sc))})]]
              (if (= :verified verdict)
                (ok (str (subs h 0 15) "… witnessed by " witness " at " at
                         " with a composite key (whole ancestry)"))
                (bad (str (subs h 0 15) "… carries a witness mark that "
                          (witness-mark/verdict-text verdict))))))
       (for [[h ^File sc] pairs
             :let [ev (io/file events-dir (str h ".edn"))
                   bytes (java.nio.file.Files/readAllBytes (.toPath ev))
                   sb (java.nio.file.Files/readAllBytes (.toPath sc))
                   who (delay (first (sign/find-principals-bytes
                                      actors bytes sb sign/namespace-witness)))]]
         (cond
           (credit/classical-cover anchors (by-id h) (.getName sc) sb)
           (note (str (subs h 0 15) "… carries a classical countersignature that is not read"
                      " and witnesses nobody: the migration anchor credits the event"))
           (and @who (sign/verify-bytes actors bytes sb @who
                                        sign/namespace-witness))
           (ok (str (subs h 0 15) "… witnessed by " @who
                    " (whole ancestry)"))
           :else
           (bad (str (subs h 0 15) "… carries a countersignature that"
                     " does not verify"))))))))

;; ------------------------------------------------------------ rung 2

(defn- pem-files
  "kid -> the issuer PEMs the bundle carries for it: `<kid>.pem`, and
  `<kid>~<thumbprint>.pem` for each further key under the same kid."
  [{:keys [identity-dir]}]
  (reduce (fn [m ^File f]
            (let [kid (-> (.getName f)
                          (str/replace #"\.pem$" "")
                          (str/replace #"~[A-Za-z0-9_-]{43}$" ""))]
              (update m kid (fnil conj []) (slurp f))))
          {}
          (sort-by #(.getName ^File %)
                   (files-under (io/file identity-dir "keys")
                                (fn [^File f] (and (.isFile f)
                                                   (str/ends-with? (.getName f) ".pem")))))))

(defn bindings
  "The key bindings this bundle carries, read from the excerpted registry
  events under identity/. Their parents are deliberately absent — a
  binding travels as one event, not as its whole registry — so their
  standing rests on L0 plus the issuer's signature, never on the DAG."
  [{:keys [identity-dir]}]
  (vec (for [^File f (files-under identity-dir edn?)
             :let [e (try (fstore/read-event f) (catch Exception _ nil))
                   b (:event/body e)]
             :when (= :identity (:claim b))]
         {:event (str/replace (.getName f) #"\.edn$" "")
          :actor (:identity/actor b)
          :issuer (:identity/issuer b)
          :subject (:identity/subject b)
          :public-key (:identity/public-key b)
          :id-token (:identity/id-token b)
          :at (:event/at e)})))

(defn binding-checks
  "Rung 2, re-earned rather than taken on the producer's word (ADR 0023):
  the id-token must carry the issuer's own signature, be about the
  subject the binding names, have been live when the binding was
  written, and grant a key the registry actually lists.

  An issuer whose key the bundle does not carry is a NOTE: the binding
  grants nothing without it, so it widens no trust — and a bundle that
  failed on it could never be made verifiable again, because events are
  never deleted."
  [{:keys [actors] :as layout*}]
  (let [pems (pem-files layout*)
        registry (when (.isFile ^File actors) (slurp actors))]
    (vec
     (for [b (bindings layout*)
           :let [tok (str (:id-token b))
                 [h p sig] (str/split tok #"\.")
                 parsed (identity-trust/token-claims tok)
                 kid (:kid (try (identity-trust/token-header tok)
                                (catch Exception _ nil)))
                 kid-pems (get pems (str kid))]]
       (cond
         (or (str/blank? (str p)) (str/blank? (str sig)))
         (bad (str "the binding for " (:actor b) " carries a malformed token"))

         (empty? kid-pems)
         (note (str "no pinned key for issuer kid " kid
                    " — the binding for " (:actor b) " grants nothing here"))

         (not (try ((jwks/pem-verifier {(str kid) kid-pems})
                    (str h "." p)
                    (jwks/b64url-bytes sig)
                    (identity-trust/token-header tok))
                   (catch Exception _ false)))
         (bad (str "the issuer did not sign the token in the binding for "
                   (:actor b)))

         (not= (str (:subject b)) (str (:sub parsed)))
         (bad (str "the binding for " (:actor b)
                   " names a subject the token does not"))

         (not= (str (:issuer b)) (str (identity-trust/token-issuer parsed)))
         (bad (str "the binding for " (:actor b)
                   " names an issuer the token does not"))

         (not (identity-trust/token-live-at? parsed (:at b)))
         (bad (str "the token in the binding for " (:actor b)
                   " was not live when the binding was written"))

         ;; a reader judges with no store policy to relax it, and a token
         ;; that names no key could have been copied into this binding
         (not (identity-trust/token-names-key? parsed (:public-key b)))
         (bad (str "the token in the binding for " (:actor b)
                   " does not name the key the binding grants"))

         (not (and registry (str/includes? registry (str (:public-key b)))))
         (bad (str "the binding for " (:actor b)
                   " binds a key the registry does not list"))

         :else
         (ok (str (:actor b) " is bound to its key by " (:subject b)
                  ", per " (:issuer b))))))))

(defn signers
  "Who the signatures in this bundle can be checked against, and on whose
  say-so: a line the producer curated, or a key an issuer's own signature
  earned. Whether that separation matters is the reader's call, which is
  why it is reported rather than collapsed into a verdict."
  [{:keys [actors] :as layout*}]
  (let [earned (into {} (map (juxt :public-key identity)) (bindings layout*))]
    (vec (for [line (str/split-lines (if (.isFile ^File actors)
                                       (slurp actors) ""))
               :when (not (str/blank? line))
               :let [[who] (str/split line #"\s+")
                     b (some (fn [[k v]] (when (str/includes? line (str k)) v))
                             earned)]]
           (cond-> {:actor who}
             b (assoc :earned-by {:issuer (:issuer b) :subject (:subject b)
                                  :id-token (:id-token b)}))))))

;; ------------------------------------------------------------ derivation

(defn definition
  "The definition this ticket pinned, read from the bundle and refused
  unless it lints. A definition is a program in the only sense that
  matters — it decides what these facts mean — and this one arrived from
  a stranger, so it passes the same gate an author's does."
  [{:keys [definitions-dir]} state]
  (let [hash (:process-hash state)
        f (io/file definitions-dir (str hash ".edn"))]
    (cond
      (nil? hash)
      (refuse! "the ticket pins no definition, so nothing can judge it")

      (not (.isFile f))
      (refuse! (str "the definition this ticket pinned (" hash
                    ") does not travel with the bundle"))

      :else
      (let [proc (canonical/parse (slurp f))]
        (when-not (= hash (process/process-hash proc))
          (refuse! (str "the definition in the bundle does not hash to "
                        hash)))
        (when-let [errors (seq (filter #(= :error (:level %)) (lint/lint proc)))]
          (refuse! (str "the pinned definition does not lint: "
                        (str/join "; " (map :msg errors)))))
        proc))))

(defn role-register
  "The bundle's role register, or nil when the bundle carries none.

  An absent `roles.edn` means the producing store keeps no register, so
  the pinned definition's members stand, exactly as they do in that store
  (ADR 0025). A `roles.edn` that is present and does not parse, or parses
  to something other than a register, is refused. The register replaces
  a definition's members role by role, so it is how a departure is
  expressed; reading a broken one as absent would hand every removed
  member their authority back, and a supplier could reach a stage the
  intact register denies by corrupting one file."
  [{:keys [^File roles]}]
  (when (.exists roles)
    (when-not (.isFile roles)
      (refuse! "the bundle's roles.edn is not a regular file"))
    (let [r (try (canonical/parse (slurp roles))
                 (catch Exception e
                   (refuse! (str "the bundle's roles.edn does not parse ("
                                 (or (ex-message e) (.getName (class e)))
                                 "), so nothing can say who is in a role"))))]
      (when-not (process/valid-role-bindings? r)
        (refuse! (str "the bundle's roles.edn is not a role register"
                      " (expected {:role {:members [\"actor\" ...]} ...})")))
      r)))

(defn kind-definitions
  "The definitions among `definitions` a bundle carries beside the pinned
  definition `proc` so that its reader sees the same role kinds the store
  does (tik.process/role-kinds): {hash definition}. For each role of `proc`
  whose kind it does not declare itself, the one of lowest hash that
  declares the kind."
  [proc definitions]
  (let [own (process/role-kinds [proc])
        kinds (process/role-kinds definitions)
        by-hash (into (sorted-map) (map (juxt process/process-hash identity)) definitions)]
    (into (sorted-map)
          (for [role (keys (:process/roles proc))
                :let [kind (get kinds role)]
                :when (and kind (not= kind (get own role)))]
            (first (filter (fn [[_ d]] (= kind (get (process/role-kinds [d]) role))) by-hash))))))

(defn- bundled-definitions
  "Every definition under processes/by-hash/ whose bytes hash to its name:
  the pinned one and those that only declare role kinds."
  [{:keys [definitions-dir]}]
  (into []
        (comp (filter #(hashes-as-named? % true))
              (keep #(try (canonical/parse (slurp %)) (catch Exception _ nil))))
        (files-under definitions-dir edn?)))

(defn- signed-register
  "The bundle's signed role register (ADR 0039), or nil when it carries
  none: {:whole :fold}, both tik.role-source/fold-ticket's answer, over
  every event and at `now`. A `register/` that does not hold exactly one
  register ticket, lacks a genesis every root signed, or stands beside a
  roles.edn is refused: reading it as absent would let the definition's
  members stand where the register says otherwise."
  [{:keys [^File register-dir ^File roles]} version now]
  (when (.exists register-dir)
    (when (< (long version) 4)
      (refuse! (str "a bundle of version " version " carries no register/")))
    (when (.exists roles)
      (refuse! "the bundle carries both a signed role register and a roles.edn"))
    (let [tickets (files-under (io/file register-dir "tickets") (fn [^File f] (.isDirectory f)))
          _ (when-not (= 1 (count tickets))
              (refuse! (str "the bundle's register/ carries " (count tickets)
                            " register tickets, not one")))
          id (or (parse-uuid (.getName ^File (first tickets)))
                 (refuse! "the bundle's register ticket directory is not a uuid"))
          s (fstore/file-store (str register-dir))
          whole (membership/fold-ticket s id nil)]
      (when-not (:genesis whole)
        (refuse! (str (or (some #(:msg (register-audit/problem-row id %)) (:problems whole))
                          (str "role register " id " has no genesis whose roots name it"))
                      ", so nothing can say who is in a role")))
      {:whole whole :fold (membership/fold-ticket s id now)})))

(defn- authenticated
  "The ids of the `events` a composite key pinned in `humans` ({actor
  [fingerprint]}) for their author stands behind, as
  tik.credit/authenticated answers for a store: the key that signed the
  event, or one that signed a trusted delegation covering it."
  [{:keys [events-dir] :as layout*} events humans]
  (let [trusted (delay (filterv :trusted? (judged-delegations layout*)))
        manifests (delay (delegation-trust/manifest-index @trusted))
        verdicts (group-by (comp :event/id :event) (composite-verdicts layout* events))]
    (set (for [{id :event/id :as e} events
                :let [pins (set (get humans (:event/actor e)))
                      pinned? (fn [d] (some pins (:fingerprints d)))]
                :when (and (seq pins)
                           (= :fact/assert (:event/type e))
                           (let [bytes (event-bytes events-dir id)]
                             (or (some (fn [{:keys [^File file verdict]}]
                                         (case verdict
                                           :verified (pins (event-signature/sidecar-fingerprint id (.getName file)))
                                           :delegated (delegation-trust/credit-composite
                                                       (filter pinned? @trusted) e bytes
                                                       (java.nio.file.Files/readAllBytes (.toPath file)))
                                           nil))
                                       (get verdicts id))
                                 (some pinned? (delegation-trust/naming @manifests e bytes)))))]
            id))))

(defn- reserves-a-role?
  "Whether one of the definitions `procs` declares a role `:admits :humans`."
  [procs]
  (boolean (some (fn [proc] (some #(and (map? %) (= :humans (:admits %)))
                                  (let [roles (:process/roles proc)] (when (map? roles) (vals roles)))))
                 (filter map? procs))))

(defn- register-checks
  "The rows of the signed register `register` (`signed-register`; nil for
  none), for the pinned definition `proc` under the role `kinds` the bundle
  declares and the roots `pin` the reader expects. `reserved?` says whether
  a definition of the bundle admits only humans to a role. They are what
  tik.register-audit reports of a store's register, as far as it concerns
  this ticket's roles."
  [{:keys [whole]} proc kinds pin reserved?]
  (cond
    (and (nil? whole) pin)
    [(bad (str "this bundle carries no signed role register, and you expect the roots "
               (str/join ", " pin)))]
    (and (nil? whole) reserved?)
    [(note (str "a definition here reserves a role for humans, and no signed role register travels:"
                " nothing checks whose key stands behind its facts, and only --expect-register-root"
                " tells a store without one from a bundle it was removed from"))]
    (nil? whole) []
    :else
    (let [{:keys [ticket events roots]} whole
          missing (dag/missing-parents events)]
      (concat
       [(ok (str "the role register " ticket " has a genesis every root signed"))
        (cond
          (nil? pin) (note (str "the role register's roots are " (str/join ", " roots)
                                ": compare them with the authorities' keys, or pin them with"
                                " --expect-register-root"))
          (= pin (vec (sort roots))) (ok "the role register has the roots you expect")
          :else (bad (str "the role register's roots are " (str/join ", " roots)
                          ", not the expected " (str/join ", " pin))))]
       (when (seq missing)
         [(bad (str "the role register lacks " (count missing) " referenced parent(s): "
                    (str/join ", " (sort missing))))])
       (for [{:keys [level msg]} (register-audit/edit-rows whole)]
         (if (= :fail level) (bad msg) (note msg)))
       (for [{:keys [event role actors]} (register/kind-violations whole events kinds)
             :when (contains? (:process/roles proc) role)]
         (bad (str "role register edit " event " puts " (str/join ", " actors)
                   ", whom the register does not declare human, into " (name role)
                   ", which admits humans only")))))))

(defn stage-report
  "Each reached stage with the guards that judged it, and whether they
  still hold at `now`. A sticky stage is carried by the fold, so it stays
  reached after its guards stop holding — that is the intent, and saying
  so is the difference between naming a derivation and implying one."
  [proc events reached roles now]
  (let [state (red/ticket-state events)
        ctx {:state state :process proc :now now :roles roles
             :reached reached :fact-memo (volatile! {})}
        sticky (stage/sticky-ids proc)]
    (vec (for [s (:process/stages proc)
               :when (contains? reached (:stage/id s))
               :let [evaluated (mapv (fn [g] [g (guard/eval-guard g ctx)])
                                     (:guards s []))]]
           {:stage (:stage/id s)
            :sticky? (contains? sticky (:stage/id s))
            :holds-now? (every? (comp :satisfied? second) evaluated)
            :guards (mapv (fn [[g r]] {:guard g :satisfied? (:satisfied? r)})
                          evaluated)}))))

(defn checks
  "Every check the format promises, in ladder order. `:ok? false`
  anywhere means the bundle failed. `opts` may carry the :anchor digest
  the reader pins (`parse-expected-anchor`)."
  ([layout* events] (checks layout* events {}))
  ([layout* events {:keys [anchor]}]
   (let [verdicts (composite-verdicts layout* events)
         report (anchor-report layout*)
         crediting (crediting-anchors report anchor)
         anchors (mapv #(credit/anchor-view (:digest %) (:body %)) crediting)
         composite (into #{} (comp (filter #(#{:verified :delegated} (:verdict %)))
                                   (map (comp :event/id :event)))
                         verdicts)
         anchored (into #{} (comp (filter #(credit/classical-anchor anchors %)) (map :event/id)) events)
         named (manifest-verdicts layout* events (into composite anchored))]
     (vec (concat (integrity-checks layout*)
                  (dag-checks events)
                  (composite-checks verdicts)
                  (anchor-checks report anchor)
                  (manifest-checks named)
                  (authorship-checks layout* events {:anchors anchors :composite composite})
                  (pq-checks layout* events)
                  (policy-checks layout* events anchors)
                  (binding-checks layout*)
                  (witness-checks layout* events anchors)
                  (pq-witness-checks layout* events)
                  (coverage-checks events verdicts crediting named))))))

;; --------------------------------------------------- what a consumer expects

(defn- normalize-stage
  "The stage `s` written as a keyword's text, with its leading colon."
  [s]
  (let [t (str/trim (str s))]
    (if (str/starts-with? t ":") t (str ":" t))))

(defn parse-expected-definition
  "The definition hash a consumer pins, as the full `sha256-…` form.

  A PREFIX is refused. Everywhere else in tik an abbreviated hash is a
  convenient way to LOOK something up; here it is the whole assertion,
  and eight hex characters is thirty-two bits for whoever writes the
  definition to collide with deliberately. It is pasted into a workflow
  file once, so the full form costs nothing worth having."
  [s]
  (let [hex (str/replace (str/trim (str s))
                         (re-pattern (str "^" canonical/address-prefix)) "")]
    (when-not (re-matches #"[0-9a-f]{64}" hex)
      (refuse! (str "--expect-definition takes a full definition hash"
                    " (sha256- followed by 64 hex characters), not "
                    (pr-str s)
                    " — a prefix is short enough to collide with on purpose,"
                    " and pinning is this flag's whole job")))
    (str canonical/address-prefix hex)))

(defn- binding-expectations
  "Each signer's binding judged by the reader's `policy` and against
  `issuer-keys`, issuer -> the key set the reader pinned for it. The
  bundle ships the issuer keys its bindings verified with, and whoever
  built the bundle chose them; a token signed by a key the supplier made
  up would name any issuer and subject it liked. So a binding counts for
  this reader only when a key the reader pinned signed its token."
  [signers {:keys [policy issuer-keys]}]
  (when-not (map? policy)
    (refuse! (str "--expect-bindings needs a file whose :bindings parses"
                  " (actor names to [{:issuer … :subject …}]); "
                  (if (nil? policy) "it declares none" "it does not parse")
                  " — and a policy that says nothing would pass every bundle")))
  (let [earned (filter :earned-by signers)]
    (if (empty? earned)
      [(ok "no signer in this bundle rests on a binding")]
      (for [{:keys [actor earned-by]} earned
            :let [{:keys [issuer subject]} earned-by]]
        (cond
          (not (identity-trust/permitted? policy {:actor actor :issuer issuer
                                                  :subject subject}))
          (bad (str actor " is bound by " subject " per " issuer
                    ", which your policy does not permit"))

          (nil? (get issuer-keys issuer))
          (bad (str actor " is bound per " issuer ", and you pinned no keys"
                    " for that issuer to check its token against"))

          (not (identity-trust/token-signed-by? (get issuer-keys issuer)
                                                (:id-token earned-by)))
          (bad (str "no key you pinned for " issuer " signed the token that"
                    " binds " actor))

          :else
          (ok (str actor " is bound by " subject ", which your policy permits,"
                   " with a token your pinned keys verify")))))))

(defn expectations
  "What a consumer asserted about a bundle, checked against what was
  derived — in the same shape as every other check, so one renderer
  prints them all.

  Pinning the definition is what makes a stage assertion mean anything.
  A bundle carries the rules that judged it, so a supplier who chooses
  those rules can reach any stage they like; `:published` is a claim
  about a process only once the reader says WHICH process.

  `:bindings` is the reader's own `{:policy :issuer-keys}`, the policy in
  the shape `oidc.edn` gives it (ADR 0026). The bundle carries only
  bindings that verified under the supplier's policy and keys, and the
  supplier chose both; a key earned through a binding counts for this
  reader only when their policy permits the issuer and subject behind
  it and their own pinned issuer key signed its token."
  [{:keys [reached process-hash signers]}
   {:keys [stages definition] :as expected}]
  (vec (concat
        (when (contains? expected :bindings)
          (binding-expectations signers (:bindings expected)))
        (when definition
          (let [want (parse-expected-definition definition)]
            [(if (= want process-hash)
               (ok (str "judged by the definition you pinned (" want ")"))
               (bad (str "judged by " process-hash
                         ", and you pinned " want)))]))
        (for [s stages
              :let [want (normalize-stage s)]]
          (if (contains? reached want)
            (ok (str "stage " want " is reached"))
            (bad (str "stage " want " is NOT reached — this bundle reaches "
                      (if (seq reached) (str/join ", " reached) "nothing"))))))))

(defn re-derive
  "Read a bundle directory, check it, and re-derive what its facts imply
  at `now`.

  `now` is an argument because the answer depends on it: a guard with a
  freshness window (`:attested-within`, `:elapsed-since`) is satisfied by
  today's evidence and unsatisfied by the same evidence next month, which
  is the property that makes this worth re-deriving rather than
  recording. Whoever renders the result names the instant.

  `opts` may carry the :anchor digest the reader pins
  (`parse-expected-anchor`); then only that migration anchor credits
  events, and the bundle fails unless it carries it. Its :register-root
  (`parse-expected-register-root`) names the roots the bundle's role
  register must have."
  ([dir now] (re-derive dir now {}))
  ([dir now opts]
   (let [m (manifest dir)
         _ (when-not (and (= format-name (:format m)) (contains? readable-versions (:version m)))
             (refuse! (str "this reader knows " format-name " versions "
                           (str/join ", " (sort readable-versions)) ", and the bundle declares "
                           (pr-str (:format m)) " version " (pr-str (:version m)))))
         layout* (layout dir)
         s (fstore/file-store (str dir))
         id (parse-uuid (:ticket layout*))
         _ (when-not id (refuse! (str "the ticket directory is not a uuid: "
                                      (:ticket layout*))))
         events (store/events s id)
         _ (when (empty? events) (refuse! "the bundle carries no events"))
         state (red/ticket-state events)
         proc (definition layout* state)
         register (signed-register layout* (:version m) now)
         kinds (process/role-kinds (if register (bundled-definitions layout*) [proc]))
         source (if register
                  {:source :register :register (:fold register) :kinds kinds
                   :humans (:humans (:fold register))}
                  {:source :file :file (role-register layout*)})
         roles (membership/roles-for source (:process/roles proc {})
                                     #(authenticated layout* events %))
         reached (stage/effective-reached proc events now roles)
         cs (vec (concat (checks layout* events opts)
                         (register-checks register proc kinds (:register-root opts)
                                          (reserves-a-role? (bundled-definitions layout*)))
                         (map (comp bad register-audit/unpinned-text)
                              (register-audit/unpinned-facts proc roles events))))]
     {:format m
      :ticket id
      :title (:title state)
      :process (:process state)
      :process-hash (:process-hash state)
      :derived-at now
      :events (count events)
      :head (vec (sort (dag/heads events)))
      :reached (into (sorted-set) (map str) reached)
      :current (into (sorted-set) (map str) (stage/current-stages proc reached))
      :stages (stage-report proc events reached roles now)
      :missing (explain/explain proc events now roles reached)
      :signers (signers layout*)
      :register-roots (get-in register [:whole :roots])
      :verified? (every? #(or (:ok? %) (:note? %)) cs)
      :checks cs})))

(defn read-bundle
  "`re-derive` over a .tgz or a directory, with the archive's content
  address attached and any temporary directory cleaned up. The one entry
  point porcelain needs."
  ([src] (read-bundle src (Instant/now) default-limits))
  ([src now] (read-bundle src now default-limits))
  ([src now limits] (read-bundle src now limits {}))
  ([src now limits opts]
   (let [{:keys [dir tmp]} (open! src limits)]
     (try (assoc (re-derive dir now opts) :digest (digest (io/file src)))
          (finally (delete-tree! tmp))))))
