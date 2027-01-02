;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.audit
  "The audit surface: the verify ladder (L0 hash / L1 signatures / L3
  definitions) over one ticket or the whole store, witness/root
  countersignatures, the self-contained evidence bundle (events +
  signatures + a coreutils verify.sh), and export. All read-side: it
  proves what the signed log says, and never writes authoritative state."
  (:require [briko.edn :as edn]
            [briko.fs :as bfs]
            [briko.process :as proc]
            [clojure.java.io :as io]
            [tik.credit :as credit]
            [clojure.string :as str]
            [tik.admit :as admit]
            [tik.bundle :as bundle]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [admission-ctx anchor-pin blob-dir call-with-temp-dir credit-context db-path die exit! load-pinned-process load-ticket
                                  cache-flush! now pq-signing-key registry-events
                                  registry-tickets resolve-id
                                  register-pin role-source roles-for root root-dir-roots
                                  with-registry-events
                                  signing-key sidecar-names-for store-root-doc
                                  the-store]]
            [tik.composite-key :as composite-key]
            [tik.dag :as dag]
            [tik.delegation :as delegation]
            [tik.delegation-trust :as delegation-trust]
            [tik.event-signature :as event-signature]
            [tik.identity-trust :as identity-trust]
            [tik.jwks :as jwks]
            [tik.migration-anchor :as anchor]
            [tik.pqsig :as pqsig]
            [tik.process :as process]
            [tik.register-audit :as register-audit]
            [tik.render :refer [emit-data shash sid tint]]
            [tik.role-source :as membership]
            [tik.sign :as sign]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.verify :as verify]
            [tik.witness-mark :as witness-mark])
  (:import (java.io File)))

(declare verify-ticket cmd-verify-store verify-one check-identity-bindings)

(defn- bundle-events
  "Every event file under `dir`, checked against its own name before it
  is believed. An import reads material somebody else produced, so the
  content address is verified HERE rather than trusted — a file whose
  bytes do not hash to its filename is not an event, it is a claim about
  one. The events of its role register are left out."
  [^File dir]
  (let [evdirs (filter #(and (.isDirectory ^File %)
                             (= "events" (.getName ^File %))
                             (not (admit/register-events? %)))
                       (file-seq dir))]
    (for [^File d evdirs
          ^File f (.listFiles d)
          :when (and (.isFile f) (str/ends-with? (.getName f) ".edn"))]
      (let [bytes (java.nio.file.Files/readAllBytes (.toPath f))
            named (str/replace (.getName f) #"\.edn$" "")
            actual (canonical/address-of-bytes bytes)]
        (when-not (= named actual)
          (die (str "refusing to import " (.getName f)
                    ": its bytes hash to " actual)))
        (let [e (canonical/parse (String. ^bytes bytes "UTF-8"))]
          {:event (assoc e :event/id named) :file f :dir d})))))

(defn- bundle-definitions
  "The archived definitions under a bundle root:
  processes/by-hash/<hash>.edn files."
  [^File root-dir]
  (filterv (fn [^File f]
             (and (.isFile f)
                  (str/ends-with? (.getName f) ".edn")
                  (= "by-hash" (some-> f .getParentFile .getName))
                  (= "processes" (some-> f .getParentFile .getParentFile .getName))))
           (file-seq root-dir)))

(defn- import-definitions!
  "Copy the definitions the bundle at `root-dir` archives, with their
  publication signatures, into this store. Each must hash to its own
  name, checked before anything is written."
  [^File root-dir]
  (let [defs (bundle-definitions root-dir)]
    (doseq [^File d defs
            :let [want (subs (.getName d) 0 (- (count (.getName d)) 4))
                  have (canonical/address-of-bytes (java.nio.file.Files/readAllBytes (.toPath d)))]
            :when (not= want have)]
      (die (str "the bundle's definition " (.getName d) " does not hash to its name"
                " (" have ") — nothing imported")))
    ;; with each definition, its publication signatures <hash>.csig.* and
    ;; <hash>.sig.*
    (doseq [^File d defs
            :let [stem (subs (.getName d) 0 (- (count (.getName d)) 4))]
            ^File f (cons d (filter #(or (str/starts-with? (.getName ^File %) (str stem ".csig."))
                                         (str/starts-with? (.getName ^File %) (str stem ".sig.")))
                                    (or (.listFiles (.getParentFile d)) [])))
            :let [dest (io/file (root) "processes" "by-hash" (.getName f))]
            :when (not (.exists dest))]
      (io/make-parents dest)
      (io/copy f dest))))

(defn- bundle-blobs
  "Every blob under the bundle at `root-dir` as {:ticket :hash :bytes},
  each checked against its own name before it is believed, like the
  events: a blob whose bytes do not hash to its name stops the import
  before anything is written."
  [^File root-dir]
  (vec
   (for [^File bd (filter #(and (.isDirectory ^File %)
                                (= "blobs" (.getName ^File %)))
                          (file-seq root-dir))
         ^File b (.listFiles bd)
         :when (.isFile b)]
     (let [dir-name (.getName (.getParentFile bd))
           tid (or (parse-uuid dir-name)
                   (die (str "the bundle's blob " (.getName b) " sits under " dir-name
                             ", which is no ticket id — nothing imported")))
           bytes (java.nio.file.Files/readAllBytes (.toPath b))
           have (canonical/address-of-bytes bytes)]
       (when-not (= (.getName b) have)
         (die (str "the bundle's blob " (.getName b) " does not hash to its name"
                   " (" have ") — nothing imported")))
       {:ticket tid :hash have :bytes bytes}))))

(defn- import-blobs!
  "Store the `blobs` of a bundle through the store `s`, which names each
  in a replica's outbox. Blobs are addressed by hash like everything
  else, so a re-import finds them present."
  [s blobs]
  (doseq [{:keys [ticket hash bytes]} blobs]
    (store/put-blob! s ticket hash bytes)))

(defn- event-sidecars
  "The sidecar files beside the event `event` in the bundle directory
  `dir`: every file whose name starts with the event id and a dot, other
  than the event itself."
  [event ^File dir]
  (filterv (fn [^File sc]
             (and (.isFile sc)
                  (str/starts-with? (.getName sc) (str (:event/id event) "."))
                  (not (str/ends-with? (.getName sc) ".edn"))))
           (or (.listFiles dir) [])))

(defn composite-refusals
  "Why `new-events` ({:event :file :dir}) stay out of this store, as
  messages. An import is a write, so every event it adds must carry a
  composite signature by its own actor (ADR 0055), or be named by a
  delegation in `manifests` (tik.delegation-trust/manifest-index of the
  delegations this store holds, ADR 0068), and every `.csig.` sidecar
  beside it must verify through the composite keys `registry` holds
  (tik.event-signature/registry of this store's `actors`). The keys and
  the delegations a bundle carries are never consulted, so a bundle cannot
  vouch for itself. Empty when every event is covered."
  [registry manifests new-events]
  (vec (mapcat
        (fn [{:keys [event ^File file dir]}]
          (let [csigs (filterv #(event-signature/sidecar? (.getName ^File %))
                               (event-sidecars event dir))
                who (str (shash (:event/id event)) "… by " (:event/actor event) ": ")
                bytes (java.nio.file.Files/readAllBytes (.toPath file))]
            (if (empty? csigs)
              (when-not (delegation-trust/credit-bytes manifests event bytes)
                [(str who "carries no composite signature"
                      (when (= :fact/assert (:event/type event))
                        ", and no trusted delegation in this store names its digest"))])
              (for [^File sc csigs
                    :let [{:keys [verdict]}
                          (event-signature/judge registry
                                                 {:actor (:event/actor event)
                                                  :event-id (:event/id event)
                                                  :event-bytes bytes
                                                  :name (.getName sc)
                                                  :signature (java.nio.file.Files/readAllBytes (.toPath sc))})]
                    :when (not= :verified verdict)]
                (str who (.getName sc) " " (event-signature/verdict-text verdict))))))
        new-events)))

(defn- import-dir!
  "The import of the bundle `src`, unpacked at `root-dir`."
  [src ^File root-dir opts]
  (let [s (the-store)
        found (bundle-events root-dir)
        present (into #{} (mapcat #(map :event/id (store/events s %)))
                      (store/ticket-ids s))
        new-events (remove #(contains? present (:event/id (:event %))) found)
        blobs (bundle-blobs root-dir)]
    (when (empty? found)
      (die (str "no events found under " src)))
    ;; a composite signature is checked on the way in, against this
    ;; store's actors, before anything is written (ADR 0055)
    (when-let [refusals (seq (composite-refusals (or (verify/composite-registry (root)) {})
                                                 (credit/manifests (credit-context s))
                                                 new-events))]
      (die (str "refusing to import " src ": every event needs a composite signature by its"
                " actor that this store's actors grants tik-event, or a trusted delegation in"
                " this store that names it - nothing imported\n  "
                (str/join "\n  " refusals))))
    ;; the definitions the tickets pin travel with them
    (import-definitions! root-dir)
    ;; the admission gate's steps 1 to 3, which every replica of this
    ;; store runs on what it pulls: what it refuses is named and stays out.
    ;; Sidecars ride along or the import lands unsigned: a signature is a
    ;; separate file over the same bytes (ADR 0007)
    (let [batch (admit/read-batch root-dir)
          result (admit/admit (assoc (admission-ctx opts) :store-only true :write? true
                                     :covered-classical? true)
                              batch)
          admitted (admit/admitted-events batch result)
          stored (set (map :event/id admitted))
          imported (filter #(stored (:event/id (:event %))) new-events)
          refused (admit/refused result)]
      (doseq [e admitted]
        (store/append! s e)
        (when (:verbose opts)
          (println (str "  + " (shash (:event/id e)) "… " (:event/type e)))))
      (doseq [{:keys [ticket name bytes]} (admit/admitted-sidecars batch result)]
        (store/put-sidecar! s ticket name bytes))
      (import-blobs! s blobs)
      (cache-flush!)
      (doseq [{:keys [id name step reason detail]} refused]
        (println (str "  REFUSED " (if id (str (shash id) "…") name)
                      " step " step " " reason ": " detail)))
      (println (str "imported " (count imported) " event(s)"
                    (let [dup (- (count found) (count new-events))]
                      (when (pos? dup)
                        (str "; " dup " already present")))
                    (when (seq refused)
                      (str "; " (count (filter :id refused)) " refused"))))
      (doseq [tid (distinct (map #(:event/ticket (:event %)) imported))]
        (println (str "  " (sid tid))))
      (when (seq imported)
        (println "run `tik verify` to check signatures and re-derive"))
      (exit! (if (seq refused) 3 0)))))

(defn print-admission
  "Print `result` for people: each refusal with its step and reason, then
  the counts. `verb` names what happened to admitted entries."
  [result verb]
  (doseq [{:keys [id name step reason detail]} (admit/refused result)]
    (println (str "  REFUSED " (if id (str (shash id) "…") name)
                  " step " step " " reason ": " detail)))
  (let [by (frequencies (map :verdict (:events result)))
        sc (frequencies (map :verdict (:sidecars result)))]
    (println (str (get by :admitted 0) " event(s) " verb ", "
                  (get by :present 0) " already present, "
                  (get by :refused 0) " refused; "
                  (get sc :admitted 0) " sidecar(s) " verb ", "
                  (get sc :present 0) " already present, "
                  (get sc :refused 0) " refused"))))

(defn- import-verified!
  "The import of the bundle `src`, unpacked at `root-dir`, through the
  admission gate: what it admits is stored, what it refuses is named."
  [src ^File root-dir opts]
  (let [s (the-store)
        batch (admit/read-batch root-dir)
        blobs (bundle-blobs root-dir)]
    ;; a batch of sidecars alone, such as a witness countersignature over
    ;; an event this store holds, is judged like any other
    (when (and (empty? (:events batch)) (empty? (:sidecars batch)))
      (die (str "no events found under " src)))
    ;; the gate derives the frontier of gated actors, which needs the
    ;; definitions the tickets pin
    (import-definitions! root-dir)
    (let [result (admit/admit (assoc (admission-ctx opts) :write? true :covered-classical? true) batch)]
      (doseq [e (admit/admitted-events batch result)]
        (store/append! s e)
        (when (:verbose opts)
          (println (str "  + " (shash (:event/id e)) "… " (:event/type e)))))
      (doseq [{:keys [ticket name bytes]} (admit/admitted-sidecars batch result)]
        (store/put-sidecar! s ticket name bytes))
      (import-blobs! s blobs)
      (cache-flush!)
      (when-not (emit-data opts result)
        (print-admission result "imported"))
      (exit! (if (seq (admit/refused result)) 3 0)))))

(defn- with-batch-dir
  "(f dir) on the batch `src` names: a directory as it is, a bundle
  unpacked into a temporary directory."
  [src f]
  (let [file (io/file src)]
    (when-not (.exists file) (die (str "no such bundle: " src)))
    (if (.isDirectory file)
      (f file)
      (call-with-temp-dir
       "tik-import"
       (fn [d]
         ;; unpacked by tik.bundle rather than by `tar`: an import reads an
         ;; archive somebody else produced, and a path that climbs out of
         ;; the temp directory would write wherever it liked
         (try (bundle/untar-gz! file d)
              (catch clojure.lang.ExceptionInfo e
                (die (str "cannot unpack " src ": " (ex-message e)))))
         (f d))))))

(defn cmd-import
  "import <bundle.tgz|dir> [--verify] [--as A]: bring somebody else's
  events into this store.

  The inverse of `export`, and the reason an evidence bundle is worth
  more than an archive: a release records itself in a store CI cannot
  push to, and this is how that record reaches the store that cares.

  Merge is union by content address (ADR 0020): an event already present
  is a no-op, so importing twice, or importing two overlapping bundles,
  converges without anyone deciding a winner. Nothing is overwritten and
  no history is rewritten — the reducer sorts the union by (at, id) and
  derives whatever now follows.

  Verification happens on the way IN. Every event's bytes must hash to
  its own name, and every event the import adds must carry a composite
  signature (ADR 0055) by its own actor that this store's `actors` grants
  `tik-event`, or be named by digest in a trusted delegation this store
  already holds (ADR 0068), with every composite signature beside it
  verifying, before anything is appended: an import is a write. The bundle's own `actors`
  is not consulted, since it would let a bundle vouch for itself. Every
  event and sidecar then passes the admission gate's steps 1 to 3
  (bytes, parents, signatures), the steps every replica of the store
  runs, before it is stored. `tik verify` afterwards re-checks signatures
  and re-derives, and a binding imported alongside makes a foreign
  signer's events verifiable here (ADR 0023). --verify adds the steps
  that judge who submits (`tik admit`): the actor --as names and the
  store's write policy. Refusals are named, the rest is stored, and the
  command exits 3."
  [{:keys [pos opts]}]
  (let [src (or (first pos) (die "usage: tik import <bundle.tgz|dir> [--verify] [--as A]"))]
    (with-batch-dir src (fn [d]
                          (if (:verify opts)
                            (import-verified! src d opts)
                            (import-dir! src d opts))))))

(defn cmd-admit
  "admit <bundle.tgz|dir> [--as A] [--edn]: judge a batch by the
  admission gate of ADR 0050 part 3 against this store, and write
  nothing. Prints every refusal with its step and reason and exits 3 when
  there is one; --edn prints every verdict. --as names the actor the
  connection proved, which every event of the batch must be by."
  [{:keys [pos opts]}]
  (let [src (or (first pos) (die "usage: tik admit <bundle.tgz|dir> [--as A] [--edn]"))]
    (with-batch-dir
      src
      (fn [d]
        (let [batch (admit/read-batch d)]
          (when (empty? (:events batch))
            (die (str "no events found under " src)))
          (let [result (admit/admit (assoc (admission-ctx opts) :write? true) batch)]
            (when-not (emit-data opts result)
              (print-admission result "admissible"))
            (exit! (if (seq (admit/refused result)) 3 0))))))))

(defn cmd-export
  "Materialize the current store (whatever backend) as a file/git store
  at <dir> — the auditor-grade interchange format where sha256sum(file)
  = filename. Events AND their detached signature/witness sidecars travel
  (so the export verifies authorship standalone, like `store migrate`);
  blobs and the actors registry are filesystem artifacts under TIK_ROOT
  and copy with cp."
  [{:keys [pos]}]
  (let [target (or (first pos) (die "usage: tik export <dir>"))
        dir (io/file target)
        _ (when (and (not (.isDirectory dir)) (not (.mkdirs dir)))
            (die (str "cannot create export directory: " target)))
        src (the-store)
        dest (fstore/file-store target)
        [n sc]
        (try
          (let [ids (store/ticket-ids src)
                n (reduce (fn [n id]
                            (reduce (fn [n e] (store/append! dest e) (inc n))
                                    n (store/events src id)))
                          0 ids)
                sc (reduce (fn [c id]
                             (reduce (fn [c name]
                                       (store/put-sidecar!
                                        dest id name (store/read-sidecar src id name))
                                       (inc c))
                                     c (store/sidecar-names src id)))
                           0 ids)]
            [n sc])
          (catch java.io.IOException e
            (die (str "export to " target " failed: " (ex-message e)))))]
    (println "exported" n "event(s)," sc "sidecar(s) to" target)))

(defn cmd-witness
  "witness <id> [--key K]: countersign every current head with the
  dedicated composite witness key (ADR 0055 point 9) - a detached
  <head>.cwitness.<fpr> mark whose signed body names the ticket, the head
  and the instant. One mark timestamps the entire ancestry the head
  commits to (ADR 0004); observation, not authorship, hence its own
  context string tik-witness."
  [{:keys [pos opts]}]
  (let [s (the-store)
        id (resolve-id s (first pos))
        key (or (signing-key opts) (die "no key: pass --key or set TIK_KEY"))
        heads (dag/heads (store/events s id))
        at (now)
        have (set (store/sidecar-names s id))]
    (doseq [head heads
            :let [{:keys [name bytes]}
                  (try (witness-mark/sign key head (witness-mark/head-body id head at))
                       (catch clojure.lang.ExceptionInfo e
                         (die (str "cannot witness " (shash head) "…: " (ex-message e)))))]]
      (when-not (contains? have name)
        (store/put-sidecar! s id name bytes))
      (println "witnessed" (shash head) "…"))
    (println (count heads) "head(s) countersigned — each timestamps its"
             "entire ancestry")))

(defn cmd-anchor
  "anchor: countersign every head of every ticket with the ML-DSA-65 key
  TIK_PQ_KEY names, as <head>.pqwitness.<fpr> (ADR 0036 point 7). Run it
  when signatures.edn takes effect: each countersignature seals the whole
  ancestry its head commits to, so classical history up to that moment
  stays checkable once Ed25519 can be forged. Re-running adds sidecars
  only to heads that carry none from this key."
  [_parsed]
  (let [s (the-store)
        key-path (or (pq-signing-key {}) (die "no key: set TIK_PQ_KEY to an ML-DSA-65 PKCS#8 PEM"))
        private-key (try (pqsig/read-private-key (slurp key-path))
                         (catch Exception e (die (str "TIK_PQ_KEY " key-path ": " (ex-message e)))))
        registry-file (io/file (root) "pq-signers")
        registry (when (.exists registry-file)
                   (try (pqsig/parse-registry (slurp registry-file))
                        (catch clojure.lang.ExceptionInfo e (die (ex-message e)))))
        entry (pqsig/entry-of-private-key registry private-key)]
    (when-not (and entry (pqsig/namespace-allowed? (:namespaces entry) sign/namespace-witness))
      (die (str "TIK_PQ_KEY is not a key pq-signers allows to witness - add its public key:"
                " <witness> namespaces=\"" sign/namespace-witness "\" ml-dsa-65 <base64 DER>")))
    (let [added (atom 0) heads-seen (atom 0)]
      (doseq [id (store/ticket-ids s)
              head (dag/heads (store/events s id))
              :let [name (str head ".pqwitness." (:fpr entry))]]
        (swap! heads-seen inc)
        (when-not (some #{name} (store/sidecar-names s id))
          (store/put-sidecar! s id name (pqsig/sign-witness private-key (store/event-bytes s id head)))
          (swap! added inc)))
      (println (str "anchored " @added " head(s) of " @heads-seen " as " (:actor entry)
                    " - each seals its entire ancestry post-quantum")))))

(defn cmd-root
  "root [--witness [--key K]]: one hash for the whole store. Two
  replicas agree iff their roots agree — O(1) comparison over millions
  of tickets; a witness countersignature over the root timestamps
  everything at once. Only the SIDECAR is kept (roots/): the root
  document is derived and regenerates byte-identically, so verification
  re-derives it and checks the signature against fresh bytes. --anchor
  runs `ots` through the briko.process Runner `runner` (the local one
  when nil)."
  [{:keys [opts runner]}]
  (let [s (the-store)
        doc (store-root-doc s)
        bytes (canonical/emit doc)
        root (canonical/address-of-text bytes)]
    (println root (str "(" (count doc) " tickets)"))
    (when (:witness opts)
      (let [key (or (signing-key opts) (die "no key: pass --key or set TIK_KEY"))
            dir (io/file (root-dir-roots))
            {:keys [name bytes]}
            (try (witness-mark/sign key root (witness-mark/root-body root (now)))
                 (catch clojure.lang.ExceptionInfo e
                   (die (str "cannot witness the root: " (ex-message e)))))
            target (io/file dir name)]
        ;; the root document regenerates; only the mark is worth keeping,
        ;; and its body names the root it observed
        (io/make-parents target)
        (when-not (.exists target) (io/copy ^bytes bytes target))
        (println "witnessed" (shash root) "… ->" (.getName target))))
    (when (:anchor opts)
      ;; DELIBERATELY light integration: anchoring shells out to the
      ;; external `ots` tool if — and only if — the operator installed
      ;; it. tik ships no timestamping dependency, mentions no chain in
      ;; its surfaces, and works identically without this flag; the
      ;; .ots sidecar is just one more detached endorsement for those
      ;; who want third-party timestamping (PLAN §10).
      (when-not (zero? (long (:exit (proc/run ["sh" "-c" "command -v ots"] {:runner runner}))))
        (die (str "--anchor needs the external `ots` tool"
                  " (opentimestamps-client) — entirely optional;"
                  " everything else works without it")))
      (let [dir (io/file (root-dir-roots))
            f (io/file dir (str root ".edn"))
            ots-target (io/file dir (str root ".ots"))]
        (io/make-parents f)
        (spit f bytes)
        ;; ots asks public calendar servers; five minutes covers a slow
        ;; one without letting an unreachable one hold the witness run
        (let [r (proc/run ["ots" "stamp" (str f)] {:timeout-ms 300000 :runner runner})]
          (if (and (zero? (long (:exit r)))
                   (.exists (io/file (str f ".ots"))))
            (do (.renameTo (io/file (str f ".ots")) ots-target)
                (println "anchored" (shash root)
                         "… ->" (.getName ots-target)
                         "(upgrade after ~1 block: ots upgrade)"))
            (println "anchor failed (calendars unreachable?):"
                     (str/trim (str (:err r))))))
        (io/delete-file f)))))

(defn verify-roots
  "Every kept root mark must name the root it sits beside, and verify
  under a dedicated witness key `actors` registers. A mark over the
  store's current root is checked; one over an earlier root is a note,
  since roots are moments and the store has grown since. An SSHSIG root
  countersignature (`<root>.witness.<fpr>`) is checked the same way
  against the regenerated root document."
  [s check]
  (let [dir (root-dir-roots)]
    (when (.isDirectory dir)
      (println "roots")
      (let [current-root (canonical/address-of-text (canonical/emit (store-root-doc s)))
            registry (or (verify/composite-registry (root)) {})]
        (doseq [^File sc (sort (.listFiles dir))
                :let [n (.getName sc)]]
          (cond
            (witness-mark/mark-name? n)
            (let [attested (first (str/split n #"\.cwitness\."))
                  {:keys [verdict witness]}
                  (witness-mark/judge registry {:name n :target attested
                                                :expect {:witness/root attested}
                                                :mark-bytes (java.nio.file.Files/readAllBytes (.toPath sc))})]
              (if (= attested current-root)
                (check (= :verified verdict)
                       (str (shash attested) "… CURRENT root witnessed by "
                            (or witness (str "nobody: the mark "
                                             (witness-mark/verdict-text verdict)))))
                (println (str "  note  " (shash attested)
                              "… witnessed root is historical (store has"
                              " grown since)"))))

            ;; SSHSIG countersignatures stay readable until every store
            ;; has migrated (ADR 0055 point 8)
            (str/includes? n ".witness.")
            (let [attested (first (str/split n #"\.witness\."))
                  signers (io/file (root) "actors")]
              (if (= attested current-root)
                (let [tmp (io/file dir (str attested ".edn"))]
                  (spit tmp (canonical/emit (store-root-doc s)))
                  (let [who (and (.exists signers)
                                 (first (sign/find-principals signers tmp sc sign/namespace-witness)))]
                    (check (boolean (and who (sign/verify signers tmp sc who sign/namespace-witness)))
                           (str (shash attested) "… CURRENT root witnessed by "
                                (or who "<unregistered>"))))
                  (io/delete-file tmp))
                (println (str "  note  " (shash attested)
                              "… witnessed root is historical (store has"
                              " grown since)"))))))))))

(def bundle-verify-sh
  "POSIX shell + coreutils + OpenSSL 3.5 or later, which checks composite
  signatures (ADR 0055), the migration anchor and identity bindings, plus
  ssh-keygen for SSHSIG signatures — no tik required. The bundle is evidence
  precisely because the recipient needs nothing of ours to check it,
  and that is why a rung-2 key is re-earned here from the issuer's own
  signature rather than taken from a list we wrote.

  Joined from two literals, because a class file holds a string constant of
  at most 65535 bytes."
  (str "#!/bin/sh
# Verifies this tik evidence bundle. Requires coreutils and OpenSSL 3.5 or
# later, which checks composite signatures (ML-DSA-87 with ECDSA P-384,
# RFC 10073), the migration anchor and identity bindings, plus ssh-keygen
# (OpenSSH 8.2+) if the bundle carries SSHSIG signatures.
# Run from anywhere:
#   ./verify.sh [--expect-anchor <sha256>] [--expect-register-root <fpr,...>]
#
# --expect-anchor pins the migration anchor by the SHA-256 of its file:
# the bundle fails unless it carries that anchor with a verifying witness
# signature, and no other anchor covers an event.
#
# --expect-register-root pins the role register by its roots' fingerprints,
# separated by commas: the bundle fails unless its register has exactly them.
#
# The last line and the exit status say what came of it:
#   0  bundle: PASS       every check ran and held
#   1  bundle: FAIL       at least one check failed
#   2                     wrong arguments
#   3  bundle: UNCHECKED  nothing failed, and at least one signature needs
#                         an OpenSSL this host does not have
#
# This script is a COPY of the checks the format publishes, shipped for
# convenience. The checks are what the bundle promises; the script is one
# implementation of them, and it travels inside the very archive it
# checks. Read it before running it, or run the published checklist
# yourself — https://tik.projects.metio.wtf/evidence/bundle-format/
set -u
usage='usage: ./verify.sh [--expect-anchor <sha256>] [--expect-register-root <fpr,...>]'
expect_anchor=
expect_root=
while [ $# -gt 0 ]; do
  case $1 in
    --expect-anchor)
      [ $# -ge 2 ] || { echo \"$usage\"; exit 2; }
      expect_anchor=$2; shift 2 ;;
    --expect-anchor=*) expect_anchor=${1#--expect-anchor=}; shift ;;
    --expect-register-root)
      [ $# -ge 2 ] && [ -n \"$2\" ] || { echo \"$usage\"; exit 2; }
      expect_root=$2; shift 2 ;;
    --expect-register-root=?*) expect_root=${1#--expect-register-root=}; shift ;;
    *) echo \"$usage\"; exit 2 ;;
  esac
done
expect_anchor=${expect_anchor#sha256-}
case $expect_anchor in
  *[!0-9a-f]*)
    echo '--expect-anchor takes the full SHA-256 of the anchor file (64 hex characters)'; exit 2 ;;
esac
if [ -n \"$expect_anchor\" ] && [ ${#expect_anchor} -ne 64 ]; then
  echo '--expect-anchor takes the full SHA-256 of the anchor file (64 hex characters)'; exit 2
fi
if [ -n \"$expect_root\" ]; then
  if printf '%s\\n' \"$expect_root\" | tr ',' '\\n' | grep -qv '^[0-9a-f]\\{64\\}$'; then
    echo '--expect-register-root takes root fingerprints of 64 lower-case hex characters, separated by commas'; exit 2
  fi
  expect_root=$(printf '%s\\n' \"$expect_root\" | tr ',' '\\n' | LC_ALL=C sort -u | paste -s -d, -)
fi
cd \"$(dirname \"$0\")\"
fail=0

# A signature this host's openssl cannot check is neither good nor bad: it
# is counted here, every other check still runs, and the bundle does not
# pass. The exit status rests on the counter alone; the file beside it only
# names the kinds for the message at the end.
vdir=$(mktemp -d)
unchecked=0
unchecked() { # $1 the kind of signature left unchecked
  unchecked=$((unchecked + 1))
  echo \"$1\" >> \"$vdir/unchecked\"
}
# what the checks below established: the ids whose signatures verified, the
# anchors that credit events, and beside each set, as <set>.unchecked, what
# would join it if the signatures left unchecked verify. behind holds
# `<event id> <fingerprint>` for each composite key that signed an event.
for set in classical pq anchors composite anchors_ok manifest behind; do
  : > \"$vdir/$set\"
  : > \"$vdir/$set.unchecked\"
done
sig_algs=$(openssl list -signature-algorithms 2>/dev/null)
openssl_has() { # $1 a signature algorithm: whether the openssl on PATH knows it
  printf '%s\\n' \"$sig_algs\" | grep -qi -e \"$1\"
}

# The packaging version. Everything else about this bundle is derived
# from its files; the manifest declares only which contract they follow.
version=1
if [ -f bundle.edn ]; then
  echo \"note  $(cat bundle.edn)\"
  version=$(sed -n 's/.*:bundle\\/version \\([0-9]*\\).*/\\1/p' bundle.edn)
  case $version in
    1|2|3|4) ;;
    *) echo 'FAIL  bundle.edn declares a version this script does not know (1, 2, 3 or 4)'; fail=1; version=4 ;;
  esac
else
  echo 'note  no bundle.edn — reading this as tik-evidence-bundle version 1'
fi
tickets=$(find tickets -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l | tr -d ' ')
if [ \"$tickets\" = 1 ]; then
  echo 'ok    exactly one ticket, as the format requires'
else
  echo \"FAIL  a bundle carries exactly one ticket, found $tickets\"
  fail=1
fi

# L0 integrity: every stored file's name IS the sha256 of its bytes.
for f in tickets/*/events/*.edn register/tickets/*/events/*.edn identity/*.edn processes/by-hash/*.edn; do
  [ -e \"$f\" ] || continue
  base=$(basename \"$f\" .edn)
  sum=$(sha256sum \"$f\" | cut -d' ' -f1)
  if [ \"sha256-$sum\" = \"$base\" ]; then
    echo \"ok    $base bytes match their name\"
  else
    echo \"FAIL  $f bytes do not match their name\"; fail=1
  fi
done
for f in tickets/*/blobs/*; do
  [ -e \"$f\" ] || continue
  base=$(basename \"$f\")
  sum=$(sha256sum \"$f\" | cut -d' ' -f1)
  if [ \"sha256-$sum\" = \"$base\" ]; then
    echo \"ok    $base blob bytes match their name\"
  else
    echo \"FAIL  $f blob bytes do not match their name\"; fail=1
  fi
done

# L1 authenticity: detached signatures against the actors registry.
# A security-key signature counts only when the authenticator saw a
# touch: its flags byte, fifth from the end of the signature blob and
# covered by the signature, carries user presence as bit 0x01.
# ssh-keygen -Y verify does not look at it, so this does.
sk_untouched() { # $1 sidecar: true for a security-key signature made without a touch
  t=$(mktemp)
  sed '1d;$d' \"$1\" | tr -d '\\n\\r' | base64 -d > \"$t\" 2>/dev/null
  if LC_ALL=C grep -aq -e 'sk-ssh-ed25519@openssh.com' -e 'sk-ecdsa-sha2-nistp256@openssh.com' \"$t\"; then
    flags=$(tail -c 5 \"$t\" | head -c 1 | od -An -tu1 | tr -d ' ')
    rm -f \"$t\"
    [ $(( ${flags:-0} % 2 )) -eq 0 ]
  else
    rm -f \"$t\"; return 1
  fi
}
check_sig() { # $1 sidecar, $2 target file, $3 namespace
  p=$(ssh-keygen -Y find-principals -f actors -n \"$3\" -s \"$1\" < \"$2\" 2>/dev/null)
  if [ -z \"$p\" ]; then
    echo \"FAIL  $1 signed by a key the registry does not grant\"; fail=1; return
  fi
  if sk_untouched \"$1\"; then
    echo \"FAIL  $1 was made by a security key nobody touched\"; fail=1
  elif ssh-keygen -Y verify -f actors -I \"$p\" -n \"$3\" -s \"$1\" < \"$2\" >/dev/null 2>&1; then
    echo \"ok    $(basename \"$1\") verifies as $p\"
  else
    echo \"FAIL  $1 does not verify\"; fail=1
  fi
}
# ADR 0037: a signature by a key outside the registry still counts for a
# verdict a delegation in identity/ covers. The delegation must verify as
# its actor through the curated actors lines alone - never a key a binding
# earned - be touched where delegation.edn requires it, stay within five
# minutes, and name the event's ticket and a parent in its scope and the
# event's fact path in its facts. Sets dlg to the delegation's id.
epoch_ms() { # $1 an RFC 3339 instant: seconds, at most three fraction digits, Z or a UTC offset
  printf '%s\\n' \"$1\" | awk '
    !/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](\\.[0-9]([0-9][0-9]?)?)?(Z|[-+][0-9][0-9]:[0-9][0-9])$/ { exit }
    { y = substr($0, 1, 4) + 0; m = substr($0, 6, 2) + 0; d = substr($0, 9, 2) + 0
      hh = substr($0, 12, 2) + 0; mi = substr($0, 15, 2) + 0; ss = substr($0, 18, 2) + 0
      rest = substr($0, 20); frac = 0
      if (substr(rest, 1, 1) == \".\") {
        match(rest, /^\\.[0-9]+/); f = substr(rest, 2, RLENGTH - 1); frac = f + 0
        for (i = length(f); i < 3; i++) frac *= 10
        rest = substr(rest, RLENGTH + 1)
      }
      off = 0
      if (rest != \"Z\") {
        oh = substr(rest, 2, 2) + 0; om = substr(rest, 5, 2) + 0
        if (om > 59 || oh > 18 || (oh == 18 && om > 0)) exit
        off = (oh * 60 + om) * 60; if (substr(rest, 1, 1) == \"-\") off = -off
      }
      if (m < 1 || m > 12) exit
      dim = substr(\"312831303130313130313031\", 2 * m - 1, 2) + 0
      if (m == 2 && y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) dim = 29
      if (y < 1970 || d < 1 || d > dim || hh > 23 || mi > 59 || ss > 59) exit
      if (m <= 2) { y--; m += 12 }
      days = 365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + d - 719469
      printf \"%d\\n\", ((days * 86400 + hh * 3600 + mi * 60 + ss) - off) * 1000 + frac }'
}
# Composite signatures (ADR 0055): RFC 10073 id-MLDSA87-ECDSA-P384-SHA512.
# A composite public key is the 2592-byte ML-DSA-87 key followed by the
# 97-byte uncompressed P-384 point; a signature is the 4627-byte ML-DSA-87
# signature followed by a DER ECDSA signature. Both halves sign
#   M' = \"CompositeAlgorithmSignatures2025\" || label || len(ctx) || ctx || SHA-512(M)
# where the label is COMPSIG-MLDSA87-ECDSA-P384-SHA512 and ctx the
# object's context string (tik-event, tik-anchor). ML-DSA-87 signs M' with
# the label as its FIPS 204 context string, ECDSA signs M' with SHA-384, and
# the signature counts only when both verify. One bad half is enough to
# refuse it, so the ECDSA half is checked even by an openssl without
# ML-DSA-87, which only OpenSSL 3.5 or later has.
composite_verify() { # $1 base64 composite public key, $2 context string, $3 message file, $4 signature file: 0 verifies, 1 does not, 2 cannot be checked here
  command -v openssl >/dev/null 2>&1 || return 2
  cv=$(mktemp -d)
  cv_ok=1
  printf %s \"$1\" | base64 -d > \"$cv/pk\" 2>/dev/null
  cv_pk=$(wc -c < \"$cv/pk\" | tr -d ' ')
  cv_sig=$(wc -c < \"$4\" | tr -d ' ')
  if [ \"$cv_pk\" = 2689 ] && [ \"$cv_sig\" -ge 4635 ] && [ \"$cv_sig\" -le 4731 ] \\
     && [ \"$(tail -c 97 \"$cv/pk\" | head -c 1 | od -An -tx1 | tr -d ' ')\" = 04 ]; then
    { printf 'CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512'
      printf \"\\\\$(printf %03o \"${#2}\")\"
      printf %s \"$2\"
      openssl dgst -sha512 -binary < \"$3\"; } > \"$cv/m\"
    # SubjectPublicKeyInfo headers: id-ml-dsa-87 with a 2592-byte key, and
    # id-ecPublicKey on secp384r1 with a 97-byte point
    { printf '\\060\\202\\012\\062\\060\\013\\006\\011\\140\\206\\110\\001\\145\\003\\004\\003\\023\\003\\202\\012\\041\\000'
      head -c 2592 \"$cv/pk\"; } > \"$cv/mldsa.der\"
    { printf '\\060\\166\\060\\020\\006\\007\\052\\206\\110\\316\\075\\002\\001\\006\\005\\053\\201\\004\\000\\042\\003\\142\\000'
      tail -c 97 \"$cv/pk\"; } > \"$cv/ec.der\"
    { echo '-----BEGIN PUBLIC KEY-----'
      base64 < \"$cv/ec.der\" | tr -d '\\n' | fold -w 64; echo
      echo '-----END PUBLIC KEY-----'; } > \"$cv/ec.pem\"
    head -c 4627 \"$4\" > \"$cv/mldsa.sig\"
    tail -c +4628 \"$4\" > \"$cv/ec.sig\"
    if openssl dgst -sha384 -verify \"$cv/ec.pem\" -signature \"$cv/ec.sig\" \"$cv/m\" >/dev/null 2>&1; then
      if ! openssl_has ml-dsa-87; then
        cv_ok=2
      elif openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey \"$cv/mldsa.der\" \\
             -in \"$cv/m\" -sigfile \"$cv/mldsa.sig\" \\
             -pkeyopt hexcontext-string:434f4d505349472d4d4c44534138372d45434453412d503338342d534841353132 \\
             >/dev/null 2>&1; then
        cv_ok=0
      fi
    fi
  fi
  rm -rf \"$cv\"
  return $cv_ok
}
# Whether a name may stand as an actor: at most 1022 bytes, and either
# letters, digits and ._@+- or a canonical SPIFFE ID, spiffe://<trust
# domain>/<path>, whose path has at least one segment and none that is
# empty, . or .. (tik.identity/principal?). The characters are listed one by
# one because a range such as a-z follows the collation of the locale.
principal_ok() { # $1 a name
  case $1 in
    '') return 1 ;;
    spiffe://*/*)
      po_rest=${1#spiffe://}
      po_td=${po_rest%%/*}
      po_path=/${po_rest#*/}
      case $po_td in ''|*[!abcdefghijklmnopqrstuvwxyz0123456789._-]*) return 1 ;; esac
      [ ${#po_td} -le 255 ] || return 1
      case $po_path in *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*) return 1 ;; esac
      case $po_path/ in *//*|*/./*|*/../*) return 1 ;; esac
      ;;
    *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._@+-]*) return 1 ;;
  esac
  [ ${#1} -le 1022 ]
}
# The composite keys an actors file registers, one line each:
#   <fingerprint> <actor> <namespaces> <base64 key>
# A line counts only as `<actor> namespaces=\"<list>\" mldsa87-p384 <base64>
# [comment]`: no control character, an actor principal_ok accepts,
# namespaces listed exactly, once each, from the closed set, and the key
# the canonical base64 of 2689 bytes whose P-384 half is uncompressed. A
# key named on more than one line grants nothing on any of them. The
# fingerprint is the hex SHA-256 of the raw key.
composite_keys() { # $1 an actors file
  ck=$(mktemp -d)
  : > \"$ck/all\"
  if [ -f \"$1\" ]; then
    LC_ALL=C grep -v '[[:cntrl:]]' \"$1\" | while read -r ck_who ck_opts ck_alg ck_key ck_rest; do
      [ \"$ck_alg\" = mldsa87-p384 ] || continue
      case $ck_who in ''|'#'*) continue ;; esac
      principal_ok \"$ck_who\" || continue
      case $ck_opts in 'namespaces=\"'*'\"') ;; *) continue ;; esac
      ck_nss=${ck_opts#namespaces=\\\"}; ck_nss=${ck_nss%\\\"}
      case $ck_nss in ''|,*|*,|*,,*|*[!a-z,-]*) continue ;; esac
      ck_seen=,
      ck_good=yes
      for ck_n in $(printf %s \"$ck_nss\" | tr ',' ' '); do
        case $ck_n in
          tik-event|tik-process|tik-witness|tik-anchor|tik-skill-manifest|tik-evidence-bundle|tik-actor-proof) ;;
          *) ck_good=no ;;
        esac
        case $ck_seen in *\",$ck_n,\"*) ck_good=no ;; esac
        ck_seen=\"$ck_seen$ck_n,\"
      done
      [ \"$ck_good\" = yes ] || continue
      printf %s \"$ck_key\" | base64 -d > \"$ck/k\" 2>/dev/null || continue
      [ \"$(wc -c < \"$ck/k\" | tr -d ' ')\" = 2689 ] || continue
      [ \"$(base64 < \"$ck/k\" | tr -d '\\n')\" = \"$ck_key\" ] || continue
      [ \"$(tail -c 97 \"$ck/k\" | head -c 1 | od -An -tx1 | tr -d ' ')\" = 04 ] || continue
      printf '%s %s %s %s\\n' \"$(sha256sum \"$ck/k\" | cut -d' ' -f1)\" \"$ck_who\" \"$ck_nss\" \"$ck_key\"
    done > \"$ck/all\"
  fi
  awk 'NR == FNR { n[$1]++; next } n[$1] == 1' \"$ck/all\" \"$ck/all\"
  rm -rf \"$ck\"
}
composite_key_for() { # $1 a fingerprint, $2 the output of composite_keys: its line, if any
  awk -v f=\"$1\" '$1 == f { print; exit }' \"$2\"
}
# Whether a delegation in identity/ is trusted: 0 when it verifies as its
# actor through the curated actors lines alone and is touched where
# delegation.edn requires it, 1 when it does not, 2 when it would if the
# signatures left unchecked verify.
delegation_trusted() { # $1 a delegation .edn, $2 its actor
  if [ ! -f \"$vdir/rung1\" ]; then
    sed -n 's/.*:identity\\/public-key \"\\([^\"]*\\)\".*/\\1/p' identity/*.edn 2>/dev/null > \"$vdir/earned\"
    grep -v -F -f \"$vdir/earned\" actors > \"$vdir/rung1\" 2>/dev/null
    composite_keys \"$vdir/rung1\" > \"$vdir/rung1.ckeys\"
  fi
  touch_needed=no
  if [ -f delegation.edn ]; then
    case $(tr '\\t\\r\\n' '   ' < delegation.edn | tr -s ' ' | sed 's/^ //;s/ $//') in
      '{:require-touch true}') touch_needed=yes ;;
      '{:require-touch false}') ;;
      *) return 1 ;;
    esac
  fi
  for ds in \"${1%.edn}\".sig.*; do
    [ -e \"$ds\" ] || continue
    ssh-keygen -Y verify -f \"$vdir/rung1\" -I \"$2\" -n tik-event -s \"$ds\" < \"$1\" >/dev/null 2>&1 || continue
    sk_untouched \"$ds\" && continue
    if [ \"$touch_needed\" = yes ]; then
      sed '1d;$d' \"$ds\" | tr -d '\\n\\r' | base64 -d 2>/dev/null \\
        | LC_ALL=C grep -aq -e 'sk-ssh-ed25519@openssh.com' -e 'sk-ecdsa-sha2-nistp256@openssh.com' || continue
    fi
    return 0
  done
  # a composite signature by the delegator trusts it too, unless a touch
  # is required, which only a security key's SSHSIG can show
  [ \"$touch_needed\" = no ] || return 1
  dt_status=1
  for ds in \"${1%.edn}\".csig.*; do
    [ -e \"$ds\" ] || continue
    dk=$(composite_key_for \"${ds##*.csig.}\" \"$vdir/rung1.ckeys\")
    [ -n \"$dk\" ] || continue
    [ \"$(printf %s \"$dk\" | cut -d' ' -f2)\" = \"$2\" ] || continue
    case \",$(printf %s \"$dk\" | cut -d' ' -f3),\" in *,tik-event,*) ;; *) continue ;; esac
    composite_verify \"$(printf %s \"$dk\" | cut -d' ' -f4)\" tik-event \"$1\" \"$ds\"
    case $? in
      0) return 0 ;;
      2) dt_status=2 ;;
    esac
  done
  return $dt_status
}
# Whether a delegation has the key form: its body holds no :delegation/events
# key. One that does is a manifest whatever else it holds, so the key it
# names covers nothing. Strings go first and nested collections after them,
# which leaves the body's own keys and scalars to read.
key_form() { # $1 a delegation .edn
  dbody=$(sed -E -n -e 's/\"([^\"\\\\]|\\\\.)*\"//g' \\
    -e 's/^[{]:event\\/actor  :event\\/at #inst  :event\\/body [{](.*)[}] :event\\/parents #[{][^}]*[}] :event\\/ticket #uuid  :event\\/type :attestation\\/add[}]$/\\1/p' \"$1\" \\
    | sed -E -e ':a' -e 's/[[({][^][(){}]*[])}]//g' -e 'ta')
  case \" $dbody \" in
    *' :delegation/events '*) return 1 ;;
    ' :claim :delegation '*) return 0 ;;
  esac
  return 1
}
# 0 when a delegation covers the event and everything verifies, 1 when none
# does, 2 when one would if the signatures left unchecked verify. With
# dlg_only set, only the delegations whose ids that file lists are asked.
dlg_only=
delegated() { # $1 sidecar, $2 event .edn, $3 actor, $4 ssh or composite: the kind of $1
  dlg=
  dlg_status=1
  [ -d identity ] || return 1
  dt=$(mktemp -d)
  etype=$(sed -n 's/.*:event\\/type \\(:[^ }]*\\)}$/\\1/p' \"$2\")
  eat=$(epoch_ms \"$(sed -n 's/.*:event\\/at #inst \"\\([^\"]*\\)\".*/\\1/p' \"$2\")\")
  etk=$(sed -n 's/.*:event\\/ticket #uuid \"\\([^\"]*\\)\".*/\\1/p' \"$2\")
  eparents=$(sed -n 's/.*:event\\/parents #{\\([^}]*\\)}.*/\\1/p' \"$2\")
  epath=$(sed -n 's/.*:event\\/body {:fact\\/path \\(\\[[^]]*\\]\\).*/\\1/p' \"$2\")
  [ \"$etype\" = \":fact/assert\" ] || { rm -rf \"$dt\"; return 1; }
  for d in identity/*.edn; do
    [ -e \"$d\" ] || continue
    grep -q ':event/body {:claim :delegation ' \"$d\" || continue
    key_form \"$d\" || continue
    [ -z \"$dlg_only\" ] || grep -qxF \"$(basename \"$d\" .edn)\" \"$dlg_only\" || continue
    [ \"$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$d\")\" = \"$3\" ] || continue
    delegation_trusted \"$d\" \"$3\"
    case $? in
      0) signed=yes ;;
      2) signed=unchecked ;;
      *) continue ;;
    esac
    dat=$(epoch_ms \"$(sed -n 's/.*:event\\/at #inst \"\\([^\"]*\\)\".*/\\1/p' \"$d\")\")
    dna=$(epoch_ms \"$(sed -n 's/.*:delegation\\/not-after #inst \"\\([^\"]*\\)\".*/\\1/p' \"$d\")\")
    [ -n \"$dat\" ] && [ -n \"$dna\" ] && [ -n \"$eat\" ] || continue
    [ $((dna - dat)) -le 300000 ] && [ \"$dna\" -ge \"$dat\" ] || continue
    [ \"$eat\" -ge \"$dat\" ] && [ \"$eat\" -le \"$dna\" ] || continue
    scoped=no
    for p in $eparents; do
      grep -qF \"[#uuid \\\"$etk\\\" $p]\" \"$d\" && { scoped=yes; break; }
    done
    [ \"$scoped\" = yes ] || continue
    facts=$(sed -n 's/.*:delegation\\/facts #{\\([^}]*\\)}.*/\\1/p' \"$d\")
    case \" $facts \" in *\"$epath\"*) ;; *) continue ;; esac
    [ -n \"$epath\" ] || continue
    pub=$(sed -n 's/.*:delegation\\/public-key \"\\([^\"]*\\)\".*/\\1/p' \"$d\")
    if [ \"$4\" = composite ]; then
      case $pub in \"mldsa87-p384 \"*) ;; *) continue ;; esac
      composite_verify \"${pub#mldsa87-p384 }\" tik-event \"$2\" \"$1\"
      by_key=$?
    else
      printf '%s namespaces=\"tik-event\" %s\\n' \"$3\" \"$pub\" > \"$dt/throwaway\"
      ssh-keygen -Y verify -f \"$dt/throwaway\" -I \"$3\" -n tik-event -s \"$1\" < \"$2\" >/dev/null 2>&1
      by_key=$?
      # 2 means unchecked here, which ssh-keygen never leaves
      [ \"$by_key\" = 0 ] || by_key=1
    fi
    case $by_key,$signed in
      0,yes) dlg=$(basename \"$d\" .edn); rm -rf \"$dt\"; return 0 ;;
      0,unchecked|2,*) dlg_status=2 ;;
    esac
  done
  rm -rf \"$dt\"; return $dlg_status
}
listed() { # $1 an event id, $2 its actor, $3 a file of anchors: whether one lists the event as verified for that actor, and the key it recorded, in anchor_key
  anchor_key=
  [ -n \"$2\" ] || return 1
  while read -r a; do
    entry=$(grep -o \"\\\"$1\\\" {[^}]*}\" \"$a\" | head -n 1)
    case $entry in
      \"\\\"$1\\\" {:actor \\\"$2\\\" :key \\\"\"*\"\\\" :verdict :verified}\")
        anchor_key=$(printf %s \"$entry\" | sed 's/.* :key \"\\([^\"]*\\)\".*/\\1/')
        return 0 ;;
    esac
  done < \"$3\"
  return 1
}
# Whether the anchor stands for a classical sidecar, which is then not read
# (ADR 0055 point 8): the sidecar's name carries the first 16 hex digits of
# the key digest the anchor recorded, and it is at most 4096 bytes long.
# Whether its bytes embed that key is for tik verify and admission to say.
anchored_sidecar() { # $1 sidecar, $2 event .edn, $3 actor, $4 a file of anchors
  listed \"$(basename \"$2\" .edn)\" \"$3\" \"$4\" || return 1
  case $anchor_key in SHA256:*) ;; *) return 1 ;; esac
  kfpr=$(printf '%s=' \"${anchor_key#SHA256:}\" | base64 -d 2>/dev/null | od -An -tx1 | tr -d ' \\n' | cut -c1-16)
  [ ${#kfpr} -eq 16 ] && [ \"${1##*.}\" = \"$kfpr\" ] && [ \"$(wc -c < \"$1\" | tr -d ' ')\" -le 4096 ]
}
# Whether a classical sidecar by a key the registry does not grant may
# stand beside a composite signature that verifies, which alone credits
# the event. One left unchecked keeps the bundle from passing by itself.
superseded() { # $1 sidecar, $2 event .edn
  [ \"$(wc -c < \"$1\" | tr -d ' ')\" -le 4096 ] || return 1
  if grep -qxF \"$(basename \"$2\" .edn)\" \"$vdir/composite\"; then
    echo \"ok    $(basename \"$1\") superseded by its composite signature\"
  elif grep -qxF \"$(basename \"$2\" .edn)\" \"$vdir/composite.unchecked\"; then
    echo \"note  $(basename \"$1\") stands only if the composite signature left unchecked verifies\"
  else
    return 1
  fi
}
# An event names its own author in :event/actor; the signature must
# verify AS THAT ACTOR, not merely as some registered principal —
# else a registered actor forges another's authorship and the audit
# still passes. This binds -I to the claimed author, matching the
# in-process L1 check (sign/verify-bytes uses -I actor). Canonical
# bytes sort :event/actor first, so it always leads the file.
check_event_sig() { # $1 sidecar, $2 event .edn
  actor=$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$2\")
  if [ -z \"$actor\" ]; then
    echo \"FAIL  $2 has no :event/actor to bind its signature to\"; fail=1; return
  fi
  if anchored_sidecar \"$1\" \"$2\" \"$actor\" \"$vdir/anchors_ok\"; then
    echo \"ok    $(basename \"$1\") credited by the migration anchor as $actor (not read)\"; return
  elif anchored_sidecar \"$1\" \"$2\" \"$actor\" \"$vdir/anchors_ok.unchecked\"; then
    echo \"note  $(basename \"$1\") is not read: only the anchor left unchecked credits it\"; return
  fi
  # find-principals only sharpens the diagnostic (registered? vs bad sig);
  # the verification DECISION binds to the claimed actor below, never to
  # whoever happened to sign — that is the whole point.
  if ! ssh-keygen -Y find-principals -f actors -n tik-event -s \"$1\" < \"$2\" >/dev/null 2>&1; then
    delegated \"$1\" \"$2\" \"$actor\" ssh
    case $? in
      0) echo \"ok    $(basename \"$1\") verifies as $actor (delegated by $(printf %s \"$dlg\" | cut -c1-19)…)\"
         basename \"$2\" .edn >> \"$vdir/classical\" ;;
      2) unchecked 'event signature'
         basename \"$2\" .edn >> \"$vdir/classical.unchecked\" ;;
      *) superseded \"$1\" \"$2\" || { echo \"FAIL  $1 signed by a key the registry does not grant\"; fail=1; } ;;
    esac
    return
  fi
  if sk_untouched \"$1\"; then
    echo \"FAIL  $1 was made by a security key nobody touched\"; fail=1
  elif ssh-keygen -Y verify -f actors -I \"$actor\" -n tik-event -s \"$1\" < \"$2\" >/dev/null 2>&1; then
    echo \"ok    $(basename \"$1\") verifies as $actor\"
    basename \"$2\" .edn >> \"$vdir/classical\"
  else
    echo \"FAIL  $1 does not verify as its event's actor ($actor)\"; fail=1
  fi
}
for sig in processes/by-hash/*.sig.*; do
  [ -e \"$sig\" ] || continue
  check_sig \"$sig\" \"${sig%%.sig.*}.edn\" tik-process
done

# L1, composite (ADR 0055): <id>.csig.<fpr> is a composite signature over
# the event's stored bytes under the context tik-event, by the key whose
# raw bytes hash to <fpr>. It must verify as the event's own actor, through
# a key actors grants tik-event or through a delegation in identity/.
composite_keys actors > \"$vdir/ckeys\"
check_csig() { # $1 sidecar, $2 event .edn
  actor=$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$2\")
  fpr=${1##*.csig.}
  case $fpr in
    *[!0-9a-f]*|'') echo \"FAIL  $1 is not named <event-id>.csig.<fingerprint>\"; fail=1; return ;;
  esac
  if [ ${#fpr} -ne 64 ]; then
    echo \"FAIL  $1 is not named <event-id>.csig.<fingerprint>\"; fail=1; return
  fi
  if [ -z \"$actor\" ]; then
    echo \"FAIL  $2 has no :event/actor to bind its signature to\"; fail=1; return
  fi
  reg=$(composite_key_for \"$fpr\" \"$vdir/ckeys\")
  if [ -z \"$reg\" ]; then
    delegated \"$1\" \"$2\" \"$actor\" composite
    case $? in
      0) echo \"ok    $(basename \"$1\") verifies as $actor (composite, delegated by $(printf %s \"$dlg\" | cut -c1-19)…)\"
         basename \"$2\" .edn >> \"$vdir/composite\" ;;
      2) unchecked 'event signature'
         basename \"$2\" .edn >> \"$vdir/composite.unchecked\" ;;
      *) echo \"FAIL  $1 names a key actors does not register\"; fail=1 ;;
    esac
    return
  fi
  if [ \"$(printf %s \"$reg\" | cut -d' ' -f2)\" != \"$actor\" ]; then
    echo \"FAIL  $1 names a key actors registers for another actor, not its event's actor ($actor)\"; fail=1
    return
  fi
  case \",$(printf %s \"$reg\" | cut -d' ' -f3),\" in
    *,tik-event,*) ;;
    *) echo \"FAIL  $1 names a key actors does not grant tik-event\"; fail=1; return ;;
  esac
  composite_verify \"$(printf %s \"$reg\" | cut -d' ' -f4)\" tik-event \"$2\" \"$1\"
  case $? in
    0) echo \"ok    $(basename \"$1\") verifies as $actor (composite)\"
       basename \"$2\" .edn >> \"$vdir/composite\"
       echo \"$(basename \"$2\" .edn) $fpr\" >> \"$vdir/behind\" ;;
    2) unchecked 'event signature'
       basename \"$2\" .edn >> \"$vdir/composite.unchecked\"
       echo \"$(basename \"$2\" .edn) $fpr\" >> \"$vdir/behind.unchecked\" ;;
    *) echo \"FAIL  $1 does not verify as its event's actor ($actor) under the key it names\"; fail=1 ;;
  esac
}
for sig in tickets/*/events/*.csig.*; do
  [ -e \"$sig\" ] || continue
  check_csig \"$sig\" \"${sig%%.csig.*}.edn\"
done

# L3, composite (ADR 0055 point 9): <head>.cwitness.<fpr> is a witness mark,
# one line of canonical EDN
#   {:witness/at #inst \"<instant>\" :witness/head \"<head>\" :witness/signature \"<base64>\" :witness/ticket #uuid \"<ticket>\"}
# whose signature is a composite signature under the context tik-witness over
# the same line without :witness/signature, by a key actors grants
# tik-witness and nothing beyond tik-witness and tik-anchor.
for m in tickets/*/events/*.cwitness.*; do
  [ -e \"$m\" ] || continue
  head=$(basename \"${m%%.cwitness.*}\")
  ticket=$(basename \"$(dirname \"$(dirname \"$m\")\")\")
  fpr=${m##*.cwitness.}
  case $fpr in
    *[!0-9a-f]*|'') echo \"FAIL  $m is not named <head>.cwitness.<fingerprint>\"; fail=1; continue ;;
  esac
  if [ ${#fpr} -ne 64 ]; then
    echo \"FAIL  $m is not named <head>.cwitness.<fingerprint>\"; fail=1; continue
  fi
  at=$(sed -n 's/^{:witness\\/at #inst \"\\([0-9]\\{4\\}-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]\\(\\.[0-9]\\{3\\}\\)\\{0,1\\}Z\\)\" :witness\\/head \"[^\"]*\" :witness\\/signature \"[A-Za-z0-9+\\/]\\{1,\\}=\\{0,2\\}\" :witness\\/ticket #uuid \"[^\"]*\"}$/\\1/p' \"$m\")
  mhead=$(sed -n 's/^{:witness\\/at #inst \"[^\"]*\" :witness\\/head \"\\([^\"]*\\)\" :witness\\/signature .*/\\1/p' \"$m\")
  mticket=$(sed -n 's/.* :witness\\/ticket #uuid \"\\([^\"]*\\)\"}$/\\1/p' \"$m\")
  case $at in *.000Z) at= ;; esac
  if [ -z \"$at\" ] || [ \"$mhead\" != \"$head\" ] || [ \"$mticket\" != \"$ticket\" ] || [ \"$(wc -l < \"$m\" | tr -d ' ')\" != 0 ]; then
    echo \"FAIL  $m is not a witness mark over this head\"; fail=1; continue
  fi
  reg=$(composite_key_for \"$fpr\" \"$vdir/ckeys\")
  nss=$(printf %s \"$reg\" | cut -d' ' -f3)
  witness=no
  case \",$nss,\" in *,tik-witness,*) witness=yes ;; esac
  for n in $(printf %s \"$nss\" | tr ',' ' '); do
    case $n in tik-witness|tik-anchor) ;; *) witness=no ;; esac
  done
  if [ -z \"$reg\" ]; then
    echo \"FAIL  $m names a key actors does not register\"; fail=1; continue
  fi
  if [ \"$witness\" = no ]; then
    echo \"FAIL  $m names a key actors does not grant tik-witness as a witness key\"; fail=1; continue
  fi
  sed -n 's/^.* :witness\\/signature \"\\([^\"]*\\)\".*$/\\1/p' \"$m\" | base64 -d > \"$vdir/msig\" 2>/dev/null
  printf '{:witness/at #inst \"%s\" :witness/head \"%s\" :witness/ticket #uuid \"%s\"}' \"$at\" \"$head\" \"$ticket\" > \"$vdir/mbody\"
  composite_verify \"$(printf %s \"$reg\" | cut -d' ' -f4)\" tik-witness \"$vdir/mbody\" \"$vdir/msig\"
  case $? in
    0) echo \"ok    $(printf %s \"$head\" | cut -c1-15)… witnessed by $(printf %s \"$reg\" | cut -d' ' -f2) at $at with a composite key (whole ancestry)\" ;;
    2) unchecked 'witness mark' ;;
    *) echo \"FAIL  $m does not verify under the key it names\"; fail=1 ;;
  esac
done

# L1, composite definitions (ADR 0055 point 2): <hash>.csig.<fpr> beside a
# definition is its publication, a composite signature over the definition's
# bytes under the context tik-process, by a key actors grants tik-process.
for s in processes/by-hash/*.csig.*; do
  [ -e \"$s\" ] || continue
  def=\"${s%%.csig.*}.edn\"
  fpr=${s##*.csig.}
  case $fpr in
    *[!0-9a-f]*|'') echo \"FAIL  $s is not named <hash>.csig.<fingerprint>\"; fail=1; continue ;;
  esac
  if [ ${#fpr} -ne 64 ] || [ ! -f \"$def\" ]; then
    echo \"FAIL  $s is not named <hash>.csig.<fingerprint> beside its definition\"; fail=1; continue
  fi
  reg=$(composite_key_for \"$fpr\" \"$vdir/ckeys\")
  if [ -z \"$reg\" ]; then
    echo \"FAIL  $s names a key actors does not register\"; fail=1; continue
  fi
  case \",$(printf %s \"$reg\" | cut -d' ' -f3),\" in
    *,tik-process,*) ;;
    *) echo \"FAIL  $s names a key actors does not grant tik-process\"; fail=1; continue ;;
  esac
  composite_verify \"$(printf %s \"$reg\" | cut -d' ' -f4)\" tik-process \"$def\" \"$s\"
  case $? in
    0) echo \"ok    $(basename \"$s\") publishes the definition as $(printf %s \"$reg\" | cut -d' ' -f2) (composite)\" ;;
    2) unchecked 'definition publication' ;;
    *) echo \"FAIL  $s does not verify under the key it names\"; fail=1 ;;
  esac
done

# The migration anchor (ADR 0055 points 8 and 9): anchors/<instant>.edn is
# one line of canonical EDN,
#   {:anchor/actors \"<hex>\" :anchor/at #inst \"<instant>\" :anchor/events {...} :anchor/format 1}
# whose :anchor/events maps each event id to {:actor \"<actor>\" :key \"<key>\"
# :verdict :verified}, {:verdict :unsigned} or {:verdict :failed}. A witness
# key signs it under the context tik-anchor as anchors/<instant>.csig.<fpr>:
# a key actors grants tik-anchor and nothing beyond tik-anchor and
# tik-witness. An anchor that verifies covers each event it lists
# :verified for that event's own actor.
pinned=no
for a in anchors/*.edn; do
  [ -e \"$a\" ] || continue
  stem=$(basename \"$a\" .edn)
  digest=$(sha256sum \"$a\" | cut -d' ' -f1)
  at=$(sed -n 's/^{:anchor\\/actors \"[0-9a-f]\\{64\\}\" :anchor\\/at #inst \"\\([^\"]*\\)\" :anchor\\/events {.*} :anchor\\/format 1}$/\\1/p' \"$a\")
  entries=$(sed -n 's/^{:anchor\\/actors \"[0-9a-f]\\{64\\}\" :anchor\\/at #inst \"[^\"]*\" :anchor\\/events {\\(.*\\)} :anchor\\/format 1}$/\\1/p' \"$a\" \\
    | LC_ALL=C sed -e 's/\"sha256-[0-9a-f]\\{64\\}\" {:actor \"[A-Za-z0-9._@+:\\/-]\\{1,\\}\" :key \"[A-Za-z0-9+\\/=:._-]\\{1,\\}\" :verdict :verified}//g' \\
          -e 's/\"sha256-[0-9a-f]\\{64\\}\" {:verdict :unsigned}//g' \\
          -e 's/\"sha256-[0-9a-f]\\{64\\}\" {:verdict :failed}//g' \\
    | tr -d ' ')
  # the actor each entry names: the text between the quotes after {:actor
  bad_actor=$(LC_ALL=C tr '\"' '\\n' < \"$a\" \\
    | LC_ALL=C awk 'named { print; named = 0 } $0 == \" {:actor \" || $0 == \"{:actor \" { named = 1 }' \\
    | LC_ALL=C sort -u \\
    | while IFS= read -r who; do principal_ok \"$who\" || { echo yes; break; }; done)
  if [ -z \"$at\" ] || [ -n \"$entries\" ] || [ -n \"$bad_actor\" ] || [ \"$(wc -l < \"$a\" | tr -d ' ')\" != 0 ]; then
    echo \"FAIL  $a is not a migration anchor of format 1\"; fail=1; continue
  fi
  if [ \"$at\" != \"$stem\" ]; then
    echo \"FAIL  $a is named $stem but made at $at\"; fail=1; continue
  fi
  signed=0
  good=yes
  for s in \"anchors/$stem\".csig.*; do
    [ -e \"$s\" ] || continue
    signed=$((signed + 1))
    sfpr=${s##*.csig.}
    sreg=$(composite_key_for \"$sfpr\" \"$vdir/ckeys\")
    snss=$(printf %s \"$sreg\" | cut -d' ' -f3)
    # namespaces from composite_keys hold only a-z, - and commas
    witness=no
    case \",$snss,\" in *,tik-anchor,*) witness=yes ;; esac
    for n in $(printf %s \"$snss\" | tr ',' ' '); do
      case $n in tik-anchor|tik-witness) ;; *) witness=no ;; esac
    done
    if [ -z \"$sreg\" ]; then
      echo \"FAIL  $s names a key actors does not register\"; fail=1; good=no
    elif [ \"$witness\" = no ]; then
      echo \"FAIL  $s names a key actors does not grant tik-anchor as a witness key\"; fail=1; good=no
    else
      composite_verify \"$(printf %s \"$sreg\" | cut -d' ' -f4)\" tik-anchor \"$a\" \"$s\"
      case $? in
        0) echo \"ok    $(basename \"$s\") verifies as the witness $(printf %s \"$sreg\" | cut -d' ' -f2)\" ;;
        2) unchecked 'anchor signature'
           [ \"$good\" = no ] || good=unchecked ;;
        *) echo \"FAIL  $s does not verify under the key it names\"; fail=1; good=no ;;
      esac
    fi
  done
  if [ \"$signed\" = 0 ]; then
    echo \"FAIL  $a carries no witness signature\"; fail=1; continue
  fi
  case $good in
    yes) credits=$vdir/anchors_ok ;;
    unchecked) credits=$vdir/anchors_ok.unchecked ;;
    *) continue ;;
  esac
  if [ -z \"$expect_anchor\" ]; then
    echo \"note  $a is unpinned ($digest): its witness key is one this bundle's actors names, so pin the digest you trust\"
    echo \"$a\" >> \"$credits\"
  elif [ \"$digest\" = \"$expect_anchor\" ]; then
    pinned=$good
    echo \"$a\" >> \"$credits\"
  else
    echo \"note  $a is not the anchor you pinned and credits nothing\"
  fi
done
if [ -n \"$expect_anchor\" ]; then
  if [ \"$pinned\" = yes ]; then
    echo \"ok    the anchor you pinned ($(printf %s \"$expect_anchor\" | cut -c1-16)…) travels and verifies\"
  elif [ \"$pinned\" = unchecked ]; then
    echo \"note  the anchor you pinned ($(printf %s \"$expect_anchor\" | cut -c1-16)…) travels, and its witness signature is left unchecked\"
  else
    echo \"FAIL  you pinned the anchor $expect_anchor, and no anchor in this bundle with that digest verifies\"; fail=1
  fi
fi

"
       "# L1, events a delegation names (ADR 0068): a delegation whose body is
#   {:claim :delegation :delegation/events #{\"sha512-<128 hex>\" ...}}
# and nothing else, 1 to 4096 digests, vouches for each :fact/assert event
# of its own actor whose stored bytes have one of these SHA-512 digests.
# An event a composite signature or an anchor already covers needs none.
# One line per listed digest: digest, delegation, actor, and 0, 1 or 2 as
# delegation_trusted answers.
: > \"$vdir/listed\"
for d in identity/*.edn; do
  [ -e \"$d\" ] || continue
  sed -n 's/^{:event\\/actor \"[^\"]*\" :event\\/at #inst \"[^\"]*\" :event\\/body {:claim :delegation :delegation\\/events #{\\([^}]*\\)}} :event\\/parents #{[^}]*} :event\\/ticket #uuid \"[^\"]*\" :event\\/type :attestation\\/add}$/\\1/p' \"$d\" \\
    | tr ' ' '\\n' > \"$vdir/names\"
  [ -s \"$vdir/names\" ] || continue
  dactor=$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$d\")
  if ! principal_ok \"$dactor\" || grep -qv '^\"sha512-[0-9a-f]\\{128\\}\"$' \"$vdir/names\" \\
     || [ \"$(wc -l < \"$vdir/names\" | tr -d ' ')\" -gt 4096 ]; then
    echo \"note  $d is not a well-formed delegation and names nothing\"; continue
  fi
  delegation_trusted \"$d\" \"$dactor\"
  dstatus=$?
  tr -d '\"' < \"$vdir/names\" | awk -v d=\"$(basename \"$d\" .edn)\" -v a=\"$dactor\" -v s=\"$dstatus\" \\
    '{ print $1, d, a, s }' >> \"$vdir/listed\"
done
if [ -s \"$vdir/listed\" ] && ! command -v openssl >/dev/null 2>&1; then
  echo 'note  a delegation names events by SHA-512, which takes an openssl to compute'
  unchecked 'delegated event digest'
elif [ -s \"$vdir/listed\" ]; then
  # <file> <actor> of every fact assertion by a well-formed actor, and <digest> <file> of every
  # event, each from as few processes as the argument limit allows
  find tickets -path '*/events/*.edn' -exec awk '
    / :event\\/type :fact\\/assert[}]$/ && match($0, /^[{]:event\\/actor \"[A-Za-z0-9._@+:\\/-]+\"/) {
      print FILENAME, substr($0, 16, RLENGTH - 16) }' {} + > \"$vdir/asserts\"
  find tickets -path '*/events/*.edn' -exec openssl dgst -sha512 -r {} + \\
    | sed 's/^\\([0-9a-f]\\{128\\}\\) [* ]/sha512-\\1 /' > \"$vdir/digests\"
  # <event file> <delegation> <status> <actor>, the best answer per event:
  # trusted, then unchecked, then not trusted
  awk 'FILENAME == ARGV[1] { actor[$1] = $2; next }
       FILENAME == ARGV[2] { file[$1] = $2; next }
       ($1 in file) && actor[file[$1]] == $3 {
         f = file[$1]; r = ($4 == 0) ? 0 : ($4 == 2) ? 1 : 2
         if (!(f in rank) || r < rank[f]) { rank[f] = r; by[f] = $2; st[f] = $4 }
       }
       END { for (f in by) print f, by[f], st[f], actor[f] }' \\
    \"$vdir/asserts\" \"$vdir/digests\" \"$vdir/listed\" | sort > \"$vdir/named\"
  while read -r f by st actor; do
    id=$(basename \"$f\" .edn)
    grep -qxF \"$id\" \"$vdir/composite\" && continue
    listed \"$id\" \"$actor\" \"$vdir/anchors_ok\" && continue
    if [ \"$st\" = 0 ]; then
      echo \"ok    $id is named by the delegation $(printf %s \"$by\" | cut -c1-19)… as $actor (by digest)\"
      echo \"$id\" >> \"$vdir/manifest\"
      continue
    fi
    # a signature left unchecked may still cover the event
    grep -qxF \"$id\" \"$vdir/composite.unchecked\" && continue
    listed \"$id\" \"$actor\" \"$vdir/anchors_ok.unchecked\" && continue
    if [ \"$st\" = 2 ]; then
      grep -qxF \"$by\" \"$vdir/open_delegations\" 2>/dev/null || {
        echo \"$by\" >> \"$vdir/open_delegations\"
        unchecked 'delegation signature'
      }
      echo \"$id\" >> \"$vdir/manifest.unchecked\"
    else
      echo \"FAIL  $id is named by the delegation $(printf %s \"$by\" | cut -c1-19)…, which is not trusted\"; fail=1
    fi
  done < \"$vdir/named\"
fi

# L1 and L3, classical: an event's .sig. and a head's .witness. sidecars.
# They come after the composite signatures and the anchor, which decide
# what of them is still read.
for sig in tickets/*/events/*.sig.*; do
  [ -e \"$sig\" ] || continue
  check_event_sig \"$sig\" \"${sig%%.sig.*}.edn\"
done
for sig in tickets/*/events/*.witness.*; do
  [ -e \"$sig\" ] || continue
  ev=\"${sig%%.witness.*}.edn\"
  actor=$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$ev\")
  if anchored_sidecar \"$sig\" \"$ev\" \"$actor\" \"$vdir/anchors_ok\" \\
     || anchored_sidecar \"$sig\" \"$ev\" \"$actor\" \"$vdir/anchors_ok.unchecked\"; then
    echo \"note  $(basename \"$sig\") is not read and witnesses nobody: the migration anchor credits its event\"
    continue
  fi
  check_sig \"$sig\" \"$ev\" tik-witness
done

# L1, post-quantum half (ADR 0036): <id>.pqsig.<fpr> is the raw FIPS 204
# ML-DSA-65 signature over the bytes tik-event-v1, a NUL, then the event,
# by the pq-signers key whose DER hashes to <fpr>. The key is judged by
# any host; the signature needs an openssl with ML-DSA-65.
# A pq-signers pattern knows one wildcard, `*`, for any run of characters;
# every other character is literal. Each pattern becomes an anchored
# basic regular expression, so the shell never globs it against files.
pq_allows() { # $1 the comma-separated namespaces= patterns, $2 a namespace, $3 a scratch dir
  printf %s \"$1\" | tr ',' '\\n' | sed -e '/^$/d' -e 's/[].[\\^$]/\\\\&/g' -e 's/\\*/.*/g' > \"$3/pats\"
  printf '%s\\n' \"$2\" | grep -qx -f \"$3/pats\"
}
for sig in tickets/*/events/*.pqsig.*; do
  [ -e \"$sig\" ] || continue
  if [ ! -f pq-signers ]; then
    echo \"FAIL  $sig travels without the pq-signers registry that checks it\"; fail=1; continue
  fi
  ev=\"${sig%%.pqsig.*}.edn\"
  fpr=\"${sig##*.pqsig.}\"
  actor=$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$ev\")
  t=$(mktemp -d)
  holder=
  patterns=
  while read -r who opts alg key rest; do
    case \"$who\" in ''|'#'*) continue ;; esac
    [ \"$alg\" = ml-dsa-65 ] || continue
    printf %s \"$key\" | base64 -d > \"$t/k.der\" 2>/dev/null || continue
    if [ \"$(sha256sum \"$t/k.der\" | cut -d' ' -f1)\" = \"$fpr\" ]; then
      holder=$who
      patterns=${opts#namespaces=\\\"}
      patterns=${patterns%\\\"}
      break
    fi
  done < pq-signers
  allowed=
  pq_allows \"$patterns\" tik-event \"$t\" && allowed=yes
  { printf 'tik-event-v1\\000'; cat \"$ev\"; } > \"$t/m\"
  if [ -z \"$holder\" ]; then
    echo \"FAIL  $sig is signed by a key pq-signers does not hold (post-quantum)\"; fail=1
  elif [ \"$holder\" != \"$actor\" ]; then
    echo \"FAIL  $sig is a post-quantum key of $holder, not of its event's actor ($actor)\"; fail=1
  elif [ -z \"$allowed\" ]; then
    echo \"FAIL  $sig is a post-quantum key pq-signers does not allow to sign events\"; fail=1
  elif ! openssl_has ml-dsa-65; then
    unchecked 'event signature'
    basename \"$ev\" .edn >> \"$vdir/pq.unchecked\"
  elif openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey \"$t/k.der\" \\
         -in \"$t/m\" -sigfile \"$sig\" >/dev/null 2>&1; then
    echo \"ok    $(basename \"$sig\") verifies post-quantum as $actor\"
    basename \"$ev\" .edn >> \"$vdir/pq\"
  else
    echo \"FAIL  $sig does not verify post-quantum as its event's actor ($actor)\"; fail=1
  fi
  rm -rf \"$t\"
done

# L3, post-quantum half (ADR 0036 point 7): <id>.pqwitness.<fpr> is an
# ML-DSA-65 countersignature over the bytes tik-witness-v1, a NUL, then
# the event, by a pq-signers key allowed the tik-witness namespace. It
# seals the event's whole ancestry; the ids it seals feed the signature
# policy below.
for sig in tickets/*/events/*.pqwitness.*; do
  [ -e \"$sig\" ] || continue
  if [ ! -f pq-signers ]; then
    echo \"FAIL  $sig travels without the pq-signers registry that checks it\"; fail=1; continue
  fi
  ev=\"${sig%%.pqwitness.*}.edn\"
  fpr=\"${sig##*.pqwitness.}\"
  t=$(mktemp -d)
  holder=
  patterns=
  while read -r who opts alg key rest; do
    case \"$who\" in ''|'#'*) continue ;; esac
    [ \"$alg\" = ml-dsa-65 ] || continue
    printf %s \"$key\" | base64 -d > \"$t/k.der\" 2>/dev/null || continue
    if [ \"$(sha256sum \"$t/k.der\" | cut -d' ' -f1)\" = \"$fpr\" ]; then
      holder=$who
      patterns=${opts#namespaces=\\\"}
      patterns=${patterns%\\\"}
      break
    fi
  done < pq-signers
  allowed=
  pq_allows \"$patterns\" tik-witness \"$t\" && allowed=yes
  { printf 'tik-witness-v1\\000'; cat \"$ev\"; } > \"$t/m\"
  if [ -z \"$holder\" ] || [ -z \"$allowed\" ]; then
    echo \"FAIL  $sig is not by a key pq-signers allows to witness\"; fail=1
  elif ! openssl_has ml-dsa-65; then
    unchecked 'witness mark'
    basename \"$ev\" .edn >> \"$vdir/anchors.unchecked\"
  elif openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey \"$t/k.der\" \\
         -in \"$t/m\" -sigfile \"$sig\" >/dev/null 2>&1; then
    echo \"ok    $(basename \"$sig\") witnesses post-quantum as $holder (whole ancestry)\"
    basename \"$ev\" .edn >> \"$vdir/anchors\"
  else
    echo \"FAIL  $sig does not verify as a post-quantum countersignature\"; fail=1
  fi
  rm -rf \"$t\"
done

# Rung 2: every key this bundle's signers file grants through an
# identity BINDING must be earned, not asserted. A bundle that simply
# listed those keys would be asking you to trust us — the point is the
# opposite. So each binding travels with its id-token and the issuer's
# public key, and the token is verified HERE: the IdP said this subject
# holds this key, and the signers entry says no more than that.
if [ -d identity ]; then
  b64url() { # base64url -> raw bytes on stdout
    v=$(printf %s \"$1\" | tr '_-' '/+')
    case $(( ${#v} % 4 )) in 2) v=\"$v==\";; 3) v=\"$v=\";; esac
    printf %s \"$v\" | base64 -d 2>/dev/null
  }
  # a JSON claim of the token payload: a string (with \\/ unescaped) or
  # an integer; anything else reads as absent, which fails closed
  claim_str() {
    printf %s \"$1\" | sed -n \"s/.*\\\"$2\\\" *: *\\\"\\\\([^\\\"]*\\\\)\\\".*/\\\\1/p\" | sed 's|\\\\/|/|g'
  }
  claim_num() {
    printf %s \"$1\" | sed -n \"s/.*\\\"$2\\\" *: *\\\\([0-9][0-9]*\\\\)[,} ].*/\\\\1/p\"
  }
  # seconds since the epoch of an ISO-8601 UTC instant, by the civil
  # calendar, so the script needs no GNU date
  epoch() {
    printf %s \"$1\" | awk -F'[-T:.Z]' 'NF >= 6 { y = $1 + 0; m = $2 + 0; d = $3 + 0
      if (m <= 2) { y--; m += 12 }
      days = 365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + d - 719469
      print days * 86400 + $4 * 3600 + $5 * 60 + int($6) }'
  }
  for b in identity/*.edn; do
    [ -e \"$b\" ] || continue
    # a delegation travels here too, and is judged where it is used
    grep -q ':event/body {:claim :delegation ' \"$b\" && continue
    tok=$(sed -n 's/.*:identity\\/id-token \"\\([^\"]*\\)\".*/\\1/p' \"$b\")
    who=$(sed -n 's/.*:identity\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$b\")
    pub=$(sed -n 's/.*:identity\\/public-key \"\\([^\"]*\\)\".*/\\1/p' \"$b\")
    if [ -z \"$tok\" ] || [ -z \"$who\" ] || [ -z \"$pub\" ]; then
      echo \"FAIL  $b is not a readable key binding\"; fail=1; continue
    fi
    if ! command -v openssl >/dev/null 2>&1; then
      unchecked 'key binding'; continue
    fi
    hdr=${tok%%.*}; rest=${tok#*.}; pay=${rest%%.*}; sig=${rest#*.}
    kid=$(b64url \"$hdr\" | sed -n 's/.*\"kid\":\"\\([^\"]*\\)\".*/\\1/p')
    alg=$(b64url \"$hdr\" | sed -n 's/.*\"alg\":\"\\([^\"]*\\)\".*/\\1/p')
    # RS256 signs PKCS#1; ES256/ES384 sign the raw r||s pair, which openssl
    # reads only as DER, so it is rebuilt as SEQUENCE { INTEGER r, INTEGER s }
    case \"$alg\" in
      RS256) dgst=-sha256; half=0 ;;
      ES256) dgst=-sha256; half=32 ;;
      ES384) dgst=-sha384; half=48 ;;
      *) echo \"FAIL  the token in $b is signed with $alg, which this script cannot check\"
         fail=1; continue ;;
    esac
    have=0; signed=0
    si=$(mktemp); sf=$(mktemp)
    printf '%s.%s' \"$hdr\" \"$pay\" > \"$si\"
    b64url \"$sig\" > \"$sf\"
    if [ \"$half\" -gt 0 ]; then
      hex=$(od -An -v -tx1 \"$sf\" | tr -d ' \\n')
      if [ \"${#hex}\" -ne $((4 * half)) ]; then
        echo \"FAIL  the $alg signature in $b has the wrong length\"; fail=1
        rm -f \"$si\" \"$sf\"; continue
      fi
      cf=$(mktemp)
      printf 'asn1=SEQUENCE:sig\\n[sig]\\nr=INTEGER:0x%s\\ns=INTEGER:0x%s\\n' \\
        \"$(printf %s \"$hex\" | cut -c1-$((2 * half)))\" \\
        \"$(printf %s \"$hex\" | cut -c$((2 * half + 1))-)\" > \"$cf\"
      openssl asn1parse -genconf \"$cf\" -out \"$sf\" -noout >/dev/null 2>&1
      rm -f \"$cf\"
    fi
    # every key pinned under this kid: <kid>.pem, then <kid>~<thumbprint>.pem
    # for further material an issuer published under the same name. A token
    # naming no kid, as a SPIFFE JWT-SVID may, is tried against every key.
    if [ -n \"$kid\" ]; then
      set -- \"identity/keys/$kid.pem\" \"identity/keys/$kid\"~*.pem
    else
      set -- identity/keys/*.pem
    fi
    for pem in \"$@\"; do
      [ -f \"$pem\" ] || continue
      have=1
      if openssl dgst \"$dgst\" -verify \"$pem\" -signature \"$sf\" \"$si\" >/dev/null 2>&1; then
        signed=1; break
      fi
    done
    if [ \"$have\" = 0 ]; then
      echo \"FAIL  no issuer key for kid $kid — cannot check $b\"; fail=1
      rm -f \"$si\" \"$sf\"; continue
    fi
    if [ \"$signed\" = 1 ]; then
      # the token must be for the subject and issuer the binding names,
      # and live when the binding was written: a token without exp never
      # is, and the leeway is the 60 s tik allows for clock skew
      claims=$(b64url \"$pay\")
      sub=$(claim_str \"$claims\" sub)
      iss=$(claim_str \"$claims\" iss)
      if [ -z \"$iss\" ]; then
        # a SPIFFE JWT-SVID may omit iss; its trust domain is the issuer
        iss=$(printf %s \"$sub\" | sed -n 's|^\\(spiffe://[^/?#]*\\).*|\\1|p')
      fi
      exp=$(claim_num \"$claims\" exp); nbf=$(claim_num \"$claims\" nbf); iat=$(claim_num \"$claims\" iat)
      bsub=$(sed -n 's/.*:identity\\/subject \"\\([^\"]*\\)\".*/\\1/p' \"$b\")
      biss=$(sed -n 's/.*:identity\\/issuer \"\\([^\"]*\\)\".*/\\1/p' \"$b\")
      when=$(epoch \"$(sed -n 's/.*:event\\/at #inst \"\\([^\"]*\\)\".*/\\1/p' \"$b\")\")
      if [ \"$sub\" != \"$bsub\" ]; then
        echo \"FAIL  the token in $b is for subject $sub, not $bsub\"; fail=1
      elif [ \"$iss\" != \"$biss\" ]; then
        echo \"FAIL  the token in $b was issued by $iss, not $biss\"; fail=1
      elif [ -z \"$exp\" ] || [ -z \"$when\" ] || [ \"$when\" -gt $((exp + 60)) ] \\
           || { [ -n \"$nbf\" ] && [ \"$when\" -lt $((nbf - 60)) ]; } \\
           || { [ -n \"$iat\" ] && [ \"$when\" -lt $((iat - 60)) ]; }; then
        echo \"FAIL  the token in $b was not live when the binding was written\"; fail=1
      elif ! { kc=\"tik-key-$(printf '%s %s' $(printf %s \"$pub\" | cut -d' ' -f1,2 | tr ' ' '\\n') | sha256sum | cut -d' ' -f1)\"
               printf %s \"$claims\" | grep -qF \"\\\"nonce\\\":\\\"$kc\\\"\" ||
               printf %s \"$claims\" | grep -qF \"#$kc\\\"\"; }; then
        echo \"FAIL  the token in $b does not name the key the binding grants\"; fail=1
      elif grep -qF \"$pub\" actors; then
        echo \"ok    $who is bound to its key by $sub, per the issuer\"
      else
        echo \"FAIL  $b binds a key the registry does not list\"; fail=1
      fi
    else
      echo \"FAIL  the issuer did not sign the token in $b\"; fail=1
    fi
    rm -f \"$si\" \"$sf\"
  done
fi

# DAG completeness: every referenced parent must be present, and there
# must be exactly one root (empty :event/parents). A signature binds an
# event's BYTES, not its PRESENCE — without this, deleting a referenced
# interior event leaves every remaining file hashing and verifying, yet
# suppresses history the Merkle DAG is meant to commit to. This mirrors
# what `tik verify` enforces (all parents present, exactly one root).
present=$(mktemp)
for f in tickets/*/events/*.edn; do
  [ -e \"$f\" ] || continue
  basename \"$f\" .edn >> \"$present\"
done
roots=0
for f in tickets/*/events/*.edn; do
  [ -e \"$f\" ] || continue
  pids=$(grep -o ':event/parents #{[^}]*}' \"$f\" | grep -o 'sha256-[0-9a-f]\\{64\\}')
  if [ -z \"$pids\" ]; then
    roots=$((roots + 1))
  else
    for pid in $pids; do
      if ! grep -qxF \"$pid\" \"$present\"; then
        echo \"FAIL  $(basename \"$f\") references missing parent $pid\"; fail=1
      fi
    done
  fi
done
rm -f \"$present\"
if [ \"$roots\" != 1 ]; then
  echo \"FAIL  expected exactly one root event (empty parents), found $roots\"; fail=1
fi

# Signature policy (ADR 0036 points 4 and 7): signatures.edn names which
# signatures an event needs - ssh-ed25519 always, ml-dsa-65 from :from on
# where it is required - and, where it requires ml-dsa-65, that every
# event claimed before :from lies in the ancestry of a post-quantum
# witness. A policy that does not read as exactly that shape fails.
if [ -f signatures.edn ]; then
  pol=$(tr '\\n\\t' '  ' < signatures.edn)
  req=$(printf %s \"$pol\" | sed -n 's/.*:require #{\\([^}]*\\)}.*/\\1/p')
  from_text=$(printf %s \"$pol\" | sed -n 's/.*:from \\(#inst \\)\\{0,1\\}\"\\([^\"]*\\)\".*/\\2/p')
  rest=$(printf %s \"$pol\" | sed 's/:require #{[^}]*}//; s/:from \\(#inst \\)\\{0,1\\}\"[^\"]*\"//' | tr -d ' {},')
  bad_alg=$(printf %s \"$req\" | tr ', ' '\\n\\n' | grep -v -x -e '' -e ':ssh-ed25519' -e ':ml-dsa-65')
  from_ms=$(epoch_ms \"$from_text\")
  if [ -z \"$req\" ] || [ -n \"$rest\" ] || [ -n \"$bad_alg\" ] || [ -z \"$from_ms\" ] \\
     || ! printf %s \"$req\" | grep -q ':ssh-ed25519'; then
    echo \"FAIL  signatures.edn is not {:require #{:ssh-ed25519 [:ml-dsa-65]} :from <instant>}\"; fail=1
  else
    need_pq=no
    printf %s \"$req\" | grep -q ':ml-dsa-65' && need_pq=yes
    # the ancestry of every anchor, walked through :event/parents
    ancestry() { # $1 a file of event ids, $2 the file that gets them and all their ancestors
      : > \"$2\"
      cp \"$1\" \"$vdir/frontier\"
      while [ -s \"$vdir/frontier\" ]; do
        : > \"$vdir/next\"
        while read -r a; do
          grep -qxF \"$a\" \"$2\" && continue
          echo \"$a\" >> \"$2\"
          for f in tickets/*/events/\"$a\".edn; do
            [ -f \"$f\" ] || continue
            sed -n 's/.*:event\\/parents #{\\([^}]*\\)}.*/\\1/p' \"$f\" | tr -d '\"' | tr ' ' '\\n' \\
              | grep -v '^$' >> \"$vdir/next\"
          done
        done < \"$vdir/frontier\"
        mv \"$vdir/next\" \"$vdir/frontier\"
      done
    }
    ancestry \"$vdir/anchors\" \"$vdir/sealed\"
    ancestry \"$vdir/anchors.unchecked\" \"$vdir/sealed.unchecked\"
    policy_open=no
    lacks() { # $1 an event id, $2 a set: true when no signature here can put the id in it
      grep -qxF \"$1\" \"$vdir/$2\" && return 1
      grep -qxF \"$1\" \"$vdir/$2.unchecked\" || return 0
      policy_open=yes; return 1
    }
    lacks_classical() { # $1 an event id, $2 its actor: an anchor's entry counts as the signature
      listed \"$1\" \"$2\" \"$vdir/anchors_ok\" && return 1
      lacks \"$1\" classical || return 1
      listed \"$1\" \"$2\" \"$vdir/anchors_ok.unchecked\" || return 0
      policy_open=yes; return 1
    }
    policy_failed=0
    for f in tickets/*/events/*.edn; do
      [ -e \"$f\" ] || continue
      id=$(basename \"$f\" .edn)
      at_ms=$(epoch_ms \"$(sed -n 's/.*:event\\/at #inst \"\\([^\"]*\\)\".*/\\1/p' \"$f\")\")
      if [ -n \"$at_ms\" ] && [ \"$at_ms\" -lt \"$from_ms\" ]; then before=yes; else before=no; fi
      actor=$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$f\")
      if lacks_classical \"$id\" \"$actor\"; then
        echo \"FAIL  $id lacks a verifying ssh-ed25519 signature by its actor, which signatures.edn requires\"
        fail=1; policy_failed=1
      elif [ \"$before\" = no ] && [ \"$need_pq\" = yes ] && lacks \"$id\" pq; then
        echo \"FAIL  $id is claimed from $from_text on and lacks a verifying ml-dsa-65 signature by its actor\"
        fail=1; policy_failed=1
      elif [ \"$before\" = yes ] && [ \"$need_pq\" = yes ] && lacks \"$id\" sealed; then
        echo \"FAIL  $id is claimed before $from_text and no post-quantum witness anchors it\"
        fail=1; policy_failed=1
      fi
    done
    if [ \"$policy_failed\" = 0 ] && [ \"$policy_open\" = yes ]; then
      echo 'note  whether every event meets signatures.edn depends on signatures left unchecked'
    elif [ \"$policy_failed\" = 0 ]; then
      echo 'ok    every event meets signatures.edn'
    fi
  fi
fi

# The role register (ADR 0039), where the store keeps one: one ticket's
# events and signatures under register/tickets/<uuid>/events/. Its genesis
# is the [:register :authorities] assertion with no such assertion among its
# ancestors. It counts when every key it names signed it, and the ticket's id
# is the name UUID of those keys' fingerprints. Every other event under an
# authority's actor must carry that authority's composite signature under
# tik-event and, where its entry names a :touch-key, that security key's
# SSHSIG with a touch; the keys come from the register and never from actors.
# An event by anybody else counts for nothing. Thresholds and causal
# revocation are left to tik rederive, which folds the register as tik does.
if [ -e register ] && [ \"$version\" -lt 4 ]; then
  echo \"FAIL  a bundle of version $version carries no register/\"; fail=1
fi
if [ -e register ] && [ -e roles.edn ]; then
  echo 'FAIL  a bundle carries a signed role register or a roles.edn, not both'; fail=1
fi
reg_parents() { # $1 a register event id: its parents, one per line
  sed -n 's/.*:event\\/parents #{\\([^}]*\\)}.*/\\1/p' \"$rt/events/$1.edn\" | tr -d '\"' | tr ' ' '\\n' | grep -v '^$'
}
reg_ancestors() { # $1 a register event id: names the file of its strict ancestors in reg_forebears
  reg_forebears=$rdir/forebears.$1
  [ ! -f \"$reg_forebears\" ] || return 0
  : > \"$reg_forebears\"
  reg_parents \"$1\" > \"$rdir/frontier\"
  while [ -s \"$rdir/frontier\" ]; do
    : > \"$rdir/next\"
    while read -r ra; do
      grep -qxF \"$ra\" \"$reg_forebears\" && continue
      echo \"$ra\" >> \"$reg_forebears\"
      [ ! -f \"$rt/events/$ra.edn\" ] || reg_parents \"$ra\" >> \"$rdir/next\"
    done < \"$rdir/frontier\"
    mv \"$rdir/next\" \"$rdir/frontier\"
  done
}
reg_actor() { # $1 a register event id
  sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$rt/events/$1.edn\"
}
# The authority entries an event names, one line each: actor, fingerprint,
# composite key, type and blob of the touch key or two dashes. Nothing when
# an entry does not read, so a half-understood event names no authority.
reg_entries() { # $1 a register event id
  grep -o '{:actor \"[^\" ]*\" :key \"mldsa87-p384 [A-Za-z0-9+/=]*\"}' \"$rt/events/$1.edn\" > \"$rdir/plain\"
  grep -o '{:actor \"[^\" ]*\" :key \"mldsa87-p384 [A-Za-z0-9+/=]*\" :touch-key \"sk-[^\" ]* [A-Za-z0-9+/=]*\"}' \"$rt/events/$1.edn\" > \"$rdir/touched\"
  [ \"$(cat \"$rdir/plain\" \"$rdir/touched\" | wc -l | tr -d ' ')\" = \"$(grep -o '{:actor ' \"$rt/events/$1.edn\" | wc -l | tr -d ' ')\" ] || return 0
  { sed 's/^{:actor \"\\([^\"]*\\)\" :key \"mldsa87-p384 \\([^\"]*\\)\"}$/\\1 \\2 - -/' \"$rdir/plain\"
    sed 's/^{:actor \"\\([^\"]*\\)\" :key \"mldsa87-p384 \\([^\"]*\\)\" :touch-key \"\\([^\"]*\\)\"}$/\\1 \\2 \\3/' \"$rdir/touched\"
  } | while read -r en_actor en_key en_type en_blob; do
    printf '%s %s %s %s %s\\n' \"$en_actor\" \"$(printf %s \"$en_key\" | base64 -d 2>/dev/null | sha256sum | cut -d' ' -f1)\" \\
      \"$en_key\" \"$en_type\" \"$en_blob\"
  done
}
reg_signed() { # $1 a register event id, then one line of reg_entries: 0 that authority signed it, 1 it did not, 2 cannot be checked here
  [ -f \"$rt/events/$1.csig.$3\" ] || return 1
  composite_verify \"$4\" tik-event \"$rt/events/$1.edn\" \"$rt/events/$1.csig.$3\"
  rs=$?
  [ \"$rs\" != 1 ] || return 1
  [ \"$5\" != - ] || return $rs
  printf 'register namespaces=\"tik-event\" %s %s\\n' \"$5\" \"$6\" > \"$rdir/touch-key\"
  for ts in \"$rt/events/$1\".sig.*; do
    [ -e \"$ts\" ] || continue
    sk_untouched \"$ts\" && continue
    ssh-keygen -Y verify -f \"$rdir/touch-key\" -I register -n tik-event -s \"$ts\" < \"$rt/events/$1.edn\" >/dev/null 2>&1 \\
      && return $rs
  done
  return 1
}
reg_accepted() { # $1 a register event id: whether an authority in $rdir/trusted signed it as its own actor, answered as reg_signed does
  ra_actor=$(reg_actor \"$1\")
  ra_best=1
  while read -r ra_who ra_fpr ra_key ra_type ra_blob; do
    [ \"$ra_who\" = \"$ra_actor\" ] || continue
    reg_signed \"$1\" \"$ra_who\" \"$ra_fpr\" \"$ra_key\" \"$ra_type\" \"$ra_blob\"
    case $? in
      0) return 0 ;;
      2) ra_best=2 ;;
    esac
  done < \"$rdir/trusted\"
  return $ra_best
}
register_id() { # $1 sorted root fingerprints joined by commas: the name UUID they give the register
  ri=$(printf 'tik/role-register %s' \"$1\" | sha256sum | cut -c1-32)
  rv=$(printf '%x' $(( (0x$(printf %s \"$ri\" | cut -c17) & 3) | 8 )))
  printf %s \"$ri\" | sed \"s/^\\(.\\{8\\}\\)\\(.\\{4\\}\\).\\(.\\{3\\}\\).\\(.\\{3\\}\\)\\(.\\{12\\}\\)$/\\1-\\2-8\\3-$rv\\4-\\5/\"
}
reg_latest() { # $1 a fact path: the accepted edits of it that no other accepted edit of it follows
  : > \"$rdir/edits\"
  while read -r re; do
    ! grep -qF \":event/body {:fact/path $1 :fact/value \" \"$rt/events/$re.edn\" || echo \"$re\" >> \"$rdir/edits\"
  done < \"$rdir/accepted\"
  while read -r re; do
    followed=no
    while read -r ro; do
      reg_ancestors \"$ro\"
      ! grep -qxF \"$re\" \"$reg_forebears\" || { followed=yes; break; }
    done < \"$rdir/edits\"
    [ \"$followed\" = yes ] || echo \"$re\"
  done < \"$rdir/edits\"
}
register_ok=no
if [ ! -d register ]; then
  if [ -n \"$expect_root\" ]; then
    echo \"FAIL  this bundle carries no signed role register, and you expect the roots $expect_root\"; fail=1
  elif grep -qsF '{:admits :humans' processes/by-hash/*.edn; then
    echo 'note  a definition here reserves a role for humans, and no signed role register travels: nothing checks whose key stands behind its facts, and only --expect-register-root tells a store without one from a bundle it was removed from'
  fi
else
  rdir=$vdir/register
  mkdir \"$rdir\"
  rcount=$(find register/tickets -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l | tr -d ' ')
  if [ \"$rcount\" != 1 ]; then
    echo \"FAIL  register/ carries $rcount register tickets, not one\"; fail=1
  else
    rt=$(find register/tickets -mindepth 1 -maxdepth 1 -type d)
    rid=$(basename \"$rt\")
    : > \"$rdir/authorities\"
    for f in \"$rt\"/events/*.edn; do
      [ -e \"$f\" ] || continue
      id=$(basename \"$f\" .edn)
      for p in $(reg_parents \"$id\"); do
        [ -f \"$rt/events/$p.edn\" ] || { echo \"FAIL  register event $id references missing parent $p\"; fail=1; }
      done
      ! grep -q ':event/body {:fact/path \\[:register :authorities\\] :fact/value .*:event/type :fact/assert}$' \"$f\" \\
        || echo \"$id\" >> \"$rdir/authorities\"
    done
    genesis=
    why='is signed by every key it names'
    while read -r g; do
      reg_ancestors \"$g\"
      grep -qxF -f \"$rdir/authorities\" \"$reg_forebears\" && continue
      reg_entries \"$g\" > \"$rdir/entries\"
      [ -s \"$rdir/entries\" ] || continue
      signed=yes
      while read -r en; do
        # shellcheck disable=SC2086 # the five fields of an entry hold no blank
        reg_signed \"$g\" $en
        case $? in
          1) signed=no; break ;;
          2) signed=unchecked ;;
        esac
      done < \"$rdir/entries\"
      [ \"$signed\" != no ] || continue
      groots=$(cut -d' ' -f2 \"$rdir/entries\" | LC_ALL=C sort -u | paste -s -d, -)
      if [ \"$(register_id \"$groots\")\" != \"$rid\" ]; then
        why=\"carries the id of its roots ($groots)\"; continue
      fi
      gvalue=$(sed -n 's/.*:fact\\/value \\({.*}\\)} :event\\/parents .*/\\1/p' \"$rt/events/$g.edn\")
      if [ -n \"$genesis\" ] && [ \"$gvalue\" != \"$value\" ]; then
        genesis=; why='names the same authorities as another one'; break
      fi
      genesis=$g; roots=$groots; value=$gvalue; gsigned=$signed
      cp \"$rdir/entries\" \"$rdir/trusted\"
    done < \"$rdir/authorities\"
    if [ -z \"$genesis\" ]; then
      echo \"FAIL  the role register $rid has no genesis that $why\"; fail=1
    else
      register_ok=yes
      if [ \"$gsigned\" = yes ]; then
        echo \"ok    the role register's genesis is signed by every root ($roots)\"
      else
        unchecked 'role register signature'
      fi
      if [ -z \"$expect_root\" ]; then
        echo \"note  the role register's roots are $roots: compare them with the authorities' keys, or pin them with --expect-register-root\"
      elif [ \"$expect_root\" = \"$roots\" ]; then
        echo \"ok    the role register has the roots you expect\"
      else
        echo \"FAIL  the role register's roots are $roots, not the expected $expect_root\"; fail=1
      fi
      # the authorities later edits add, as far as authorities signed them
      echo \"$genesis\" > \"$rdir/accepted\"
      grown=yes
      while [ \"$grown\" = yes ]; do
        grown=no
        while read -r g; do
          grep -qxF \"$g\" \"$rdir/accepted\" && continue
          reg_accepted \"$g\"
          [ $? != 1 ] || continue
          echo \"$g\" >> \"$rdir/accepted\"
          reg_entries \"$g\" >> \"$rdir/trusted\"
          grown=yes
        done < \"$rdir/authorities\"
      done
      echo \"$genesis\" > \"$rdir/accepted\"
      for f in \"$rt\"/events/*.edn; do
        id=$(basename \"$f\" .edn)
        [ \"$id\" != \"$genesis\" ] || continue
        actor=$(reg_actor \"$id\")
        if ! cut -d' ' -f1 \"$rdir/trusted\" | grep -qxF \"$actor\"; then
          echo \"note  register event $id by $actor counts for nothing: $actor is no authority\"; continue
        fi
        reg_accepted \"$id\"
        case $? in
          0) echo \"ok    register event $id is signed by the authority $actor\"
             echo \"$id\" >> \"$rdir/accepted\" ;;
          2) unchecked 'role register signature'
             echo \"$id\" >> \"$rdir/accepted\" ;;
          *) echo \"FAIL  register event $id claims the authority $actor without its signature, or without the touch its entry asks for\"; fail=1 ;;
        esac
      done
    fi
  fi
fi

# Facts in a role the pinned definition reserves for humans (ADR 0039 point
# 6): `:admits :humans` counts a fact only when a composite key the register
# pins for its author stands behind it, the key that signed the event or the
# key that signed a delegation covering it. The last fact on a path such a
# role must sign fails without one, when its author is a member: whoever
# wrote it held another key that passes for that human's.
reg_in_all() { # $1 a file of register edits, $2 a pattern for grep: whether each of them, and at least one, matches
  [ -s \"$1\" ] || return 1
  while read -r ria; do
    grep -q -e \"$2\" \"$rt/events/$ria.edn\" || return 1
  done < \"$1\"
}
behind_pinned() { # $1 an event .edn, $2 its actor; $rdir/pins holds the actor's fingerprints: 0 a pinned key stands behind it, 1 none, 2 cannot be checked here
  bp=1
  bid=$(basename \"$1\" .edn)
  : > \"$rdir/delegations.0\"
  : > \"$rdir/delegations.2\"
  while read -r pf; do
    ! grep -qxF \"$bid $pf\" \"$vdir/behind\" || return 0
    ! grep -qxF \"$bid $pf\" \"$vdir/behind.unchecked\" || bp=2
    for d in identity/*.edn; do
      [ -f \"${d%.edn}.csig.$pf\" ] || continue
      grep -q ':event/body {:claim :delegation ' \"$d\" || continue
      [ \"$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$d\")\" = \"$2\" ] || continue
      delegation_trusted \"$d\" \"$2\"
      dtrust=$?
      [ \"$dtrust\" != 1 ] || continue
      pk=$(composite_key_for \"$pf\" \"$vdir/rung1.ckeys\")
      [ \"$(printf %s \"$pk\" | cut -d' ' -f2)\" = \"$2\" ] || continue
      case \",$(printf %s \"$pk\" | cut -d' ' -f3),\" in *,tik-event,*) ;; *) continue ;; esac
      composite_verify \"$(printf %s \"$pk\" | cut -d' ' -f4)\" tik-event \"$d\" \"${d%.edn}.csig.$pf\"
      case $?,$dtrust in
        0,0) basename \"$d\" .edn >> \"$rdir/delegations.0\" ;;
        1,*) ;;
        *) basename \"$d\" .edn >> \"$rdir/delegations.2\" ;;
      esac
    done
  done < \"$rdir/pins\"
  for bs in 0 2; do
    [ -s \"$rdir/delegations.$bs\" ] || continue
    if [ -f \"$vdir/digests\" ]; then
      bdigest=$(awk -v f=\"$1\" '$2 == f { print $1; exit }' \"$vdir/digests\")
      if [ -n \"$bdigest\" ] && awk -v g=\"$bdigest\" -v a=\"$2\" '$1 == g && $3 == a { print $2 }' \"$vdir/listed\" \\
           | grep -qxF -f \"$rdir/delegations.$bs\"; then
        [ \"$bs\" != 0 ] || return 0
        bp=2
      fi
    fi
    for s in \"${1%.edn}\".csig.*; do
      [ -e \"$s\" ] || continue
      dlg_only=$rdir/delegations.$bs
      delegated \"$s\" \"$1\" \"$2\" composite
      bd=$?
      dlg_only=
      [ \"$bd\" != 1 ] || continue
      [ \"$bs,$bd\" != 0,0 ] || return 0
      bp=2
    done
  done
  return $bp
}
pin_in_force() { # the definition hash the ticket pins: the one its last create or migrate event names, by instant and then id
  for f in tickets/*/events/*.edn; do
    [ -e \"$f\" ] || continue
    pf=$(tr '\\n' ' ' < \"$f\" | sed -n \\
      -e 's/.*:event\\/body {.*:ticket\\/process-hash \"\\(sha256-[0-9a-f]\\{64\\}\\)\".*:event\\/type :ticket\\/create} *$/\\1/p' \\
      -e 's/.*:event\\/body {.*:process\\/hash \"\\(sha256-[0-9a-f]\\{64\\}\\)\".*:event\\/type :process\\/migrate} *$/\\1/p')
    [ -n \"$pf\" ] || continue
    echo \"$(epoch_ms \"$(sed -n 's/.*:event\\/at #inst \"\\([^\"]*\\)\".*/\\1/p' \"$f\" | head -n 1)\") $(basename \"$f\" .edn) $pf\"
  done | LC_ALL=C sort -k1,1n -k2,2 | tail -n 1 | cut -d' ' -f3
}
if [ \"$register_ok\" = yes ]; then
  phash=$(pin_in_force)
  def=processes/by-hash/$phash.edn
  : > \"$rdir/guards\"
  if [ -f \"$def\" ]; then
    grep -o '\\[:signed-by :[^] ]* \\[[^]]*\\]\\]' \"$def\" | LC_ALL=C sort -u > \"$rdir/guards\"
  else
    echo \"FAIL  the definition the ticket pins (${phash:-none}) does not travel, so nothing says which facts only a human may assert\"; fail=1
  fi
  reg_latest '[:register :humans]' > \"$rdir/humans\"
  while read -r g; do
    role=$(printf %s \"$g\" | sed 's/^\\[:signed-by \\(:[^ ]*\\) .*/\\1/')
    path=$(printf %s \"$g\" | sed 's/^\\[:signed-by :[^ ]* \\(.*\\)\\]$/\\1/')
    grep -qF \"$role {:admits :humans\" \"$def\" || continue
    f=$(for f in tickets/*/events/*.edn; do
          grep -qF \":event/body {:fact/path $path\" \"$f\" || continue
          echo \"$(epoch_ms \"$(sed -n 's/.*:event\\/at #inst \"\\([^\"]*\\)\".*/\\1/p' \"$f\")\") $f\"
        done | LC_ALL=C sort -k1,1n -k2,2 | tail -n 1 | cut -d' ' -f2)
    [ -n \"$f\" ] || continue
    grep -q ':event/type :fact/assert}$' \"$f\" || continue
    id=$(basename \"$f\" .edn)
    actor=$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$f\")
    principal_ok \"$actor\" || continue
    quoted=$(printf %s \"$actor\" | sed 's/[.]/\\\\./g')
    reg_latest \"[:role $role :members]\" > \"$rdir/members\"
    if [ -s \"$rdir/members\" ]; then
      reg_in_all \"$rdir/members\" \":fact/value \\[[^]]*\\\"$quoted\\\"[^]]*\\]} :event/parents \" || continue
    else
      grep -F \"$role {:admits :humans\" \"$def\" | grep -q \"$role {:admits :humans :members \\[[^]]*\\\"$quoted\\\"\" || continue
    fi
    reg_in_all \"$rdir/humans\" \"\\\"$quoted\\\" \\[\" || continue
    # the fingerprints every one of the edits pins for the actor
    while read -r h; do
      grep -o \"\\\"$quoted\\\" \\[[^]]*\\]\" \"$rt/events/$h.edn\" | grep -o '[0-9a-f]\\{64\\}' | LC_ALL=C sort -u
    done < \"$rdir/humans\" | LC_ALL=C sort | uniq -c \\
      | awk -v n=\"$(wc -l < \"$rdir/humans\" | tr -d ' ')\" '$1 == n { print $2 }' > \"$rdir/pins\"
    behind_pinned \"$f\" \"$actor\"
    case $? in
      0) echo \"ok    $id asserts $path in the humans-only role $role with a key the register pins for $actor\" ;;
      2) unchecked \"pinned human's signature\" ;;
      *) echo \"FAIL  $id asserts $path as $actor in the role $role, which counts humans only, and no key the role register pins for $actor stands behind it\"; fail=1 ;;
    esac
  done < \"$rdir/guards\"
fi

# Coverage (ADR 0055 point 6): an event counts when a composite signature
# by its own actor covers it, a crediting anchor lists it as verified for
# that actor, or a delegation of that actor names its digest. Every other
# event contributes nothing; that is a note rather than a failure, since
# its bytes are still what they claim to be.
# An event only an unchecked signature would cover is counted apart.
covered=0; anchored=0; named=0; open=0; neither=0
for f in tickets/*/events/*.edn; do
  [ -e \"$f\" ] || continue
  id=$(basename \"$f\" .edn)
  actor=$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$f\")
  if grep -qxF \"$id\" \"$vdir/composite\"; then
    covered=$((covered + 1))
  elif listed \"$id\" \"$actor\" \"$vdir/anchors_ok\"; then
    anchored=$((anchored + 1))
  elif grep -qxF \"$id\" \"$vdir/manifest\"; then
    named=$((named + 1))
  elif grep -qxF \"$id\" \"$vdir/composite.unchecked\" \\
       || grep -qxF \"$id\" \"$vdir/manifest.unchecked\" \\
       || listed \"$id\" \"$actor\" \"$vdir/anchors_ok.unchecked\"; then
    open=$((open + 1))
  else
    neither=$((neither + 1))
  fi
done
[ \"$covered\" = 0 ] || echo \"note  $covered event(s) carry a composite signature by their own actor\"
[ \"$anchored\" = 0 ] || echo \"note  $anchored event(s) are covered by the migration anchor\"
[ \"$named\" = 0 ] || echo \"note  $named event(s) are named by a delegation of their own actor\"
[ \"$open\" = 0 ] || echo \"note  $open event(s) are covered only by signatures left unchecked\"
[ \"$neither\" = 0 ] || echo \"note  $neither event(s) carry no composite signature, and no anchor or delegation covers them — ADR 0055 credits them nothing\"

if [ \"$unchecked\" != 0 ]; then
  echo
  echo \"UNCHECKED  $unchecked signature(s) need OpenSSL 3.5 or later (ML-DSA) to check:\"
  sort \"$vdir/unchecked\" | uniq -c | sed 's/^ */             /'
  if command -v openssl >/dev/null 2>&1; then
    echo \"           The openssl here is $(command -v openssl) ($(openssl version 2>/dev/null)).\"
  else
    echo '           There is no openssl on PATH.'
  fi
  echo '           Run this again with OpenSSL 3.5 or later first on PATH. The openssl of'
  echo '           macOS is LibreSSL, which has no ML-DSA; Homebrew has one that does:'
  echo '             brew install openssl@3'
  echo '             PATH=\"$(brew --prefix openssl@3)/bin:$PATH\" ./verify.sh'
  echo
fi
rm -rf \"$vdir\"

if [ \"$fail\" != 0 ]; then echo 'bundle: FAIL'; exit 1; fi
if [ \"$unchecked\" != 0 ]; then echo 'bundle: UNCHECKED'; exit 3; fi
echo 'bundle: PASS'
"))


(defn bundle-readme
  "The README.md of a bundle of ticket `id` titled `title`: what the files are and how to verify them."
  [id title process-hash]
  (str "<!--\nSPDX-FileCopyrightText: The tik Authors\n"
       "SPDX-License-Identifier: 0BSD\n-->\n\n"
       "# Evidence bundle: " title "\n\n"
       "Format `" bundle/format-name "` version " bundle/format-version
       " — the contract these files\nfollow is published at\n"
       "<https://tik.projects.metio.wtf/evidence/bundle-format/>.\n\n"
       "Ticket `" id "` as a self-contained, independently verifiable\n"
       "artifact. Nothing here requires tik or trusts its producer:\n\n"
       "- `tickets/…/events/*.edn` — the append-only log. Each file's\n"
       "  NAME is the sha256 of its BYTES, and parents inside each event\n"
       "  chain them into a Merkle DAG: one head commits to all history.\n"
       "- `*.csig.*` — composite authorship signatures (RFC 10073\n"
       "  ML-DSA-87 with ECDSA P-384), checked with OpenSSL 3.5 or later.\n"
       "- `*.sig.*` — SSHSIG authorship signatures (`ssh-keygen -Y`).\n"
       "- `*.pqsig.*` — ML-DSA-65 authorship signatures beside them,\n"
       "  checked against `pq-signers` with OpenSSL 3.5 or later.\n"
       "- `*.cwitness.*` — witness marks over a head by a dedicated\n"
       "  composite witness key, checked with OpenSSL 3.5 or later.\n"
       "- `*.witness.*` — third-party countersignatures over a head:\n"
       "  one signature timestamps the entire ancestry.\n"
       "- `*.pqwitness.*` — ML-DSA-65 countersignatures that seal an\n"
       "  ancestry against a future forged Ed25519 signature.\n"
       "- `signatures.edn` — which signatures each event needs, when the\n"
       "  store sets a policy.\n"
       "- `processes/by-hash/" process-hash ".edn` — the exact ruleset\n"
       "  the ticket pinned at creation, plus publication signatures.\n"
       "- `actors` — the allowed-signers registry the signatures check\n"
       "  against. Verify its keys out of band; it names who, the\n"
       "  signatures prove that they, and the hashes prove what.\n"
       "- `identity/` — the key bindings behind any actor the registry\n"
       "  lists on an issuer's say-so, with that issuer's public key, so\n"
       "  the grant is re-earned here rather than taken on our word.\n"
       "- `identity/` also holds the delegations behind any verdict of a\n"
       "  `tik review --batch`, which name its events by SHA-512 or a\n"
       "  throwaway key that signed them, and `delegation.edn` the store's\n"
       "  policy for them (whether a security-key touch is required).\n"
       "- `anchors/` — the migration anchor: the verdict each event's\n"
       "  classical signature earned when the store moved to composite\n"
       "  signatures, signed by a witness key. Pin it by its SHA-256.\n"
       "- `register/` — the store's signed role register, who is in which\n"
       "  role and by whose signature, where the store keeps one. Compare\n"
       "  its roots with the keys of the people who govern the store.\n"
       "- `roles.edn` — the unsigned membership file of a store without a\n"
       "  signed register. Without either, the definition's own declared\n"
       "  members stand.\n"
       "- `bundle.edn` — the packaging version, and nothing else.\n\n"
       "## Verify\n\n"
       "```sh\n./verify.sh [--expect-anchor <sha256>] [--expect-register-root <fpr,…>]\n```\n\n"
       "coreutils and OpenSSL 3.5 or later, plus ssh-keygen when this\n"
       "bundle carries SSHSIG signatures. The last line and the exit\n"
       "status give the result:\n\n"
       "- 0, `bundle: PASS` — every check ran and held.\n"
       "- 1, `bundle: FAIL` — at least one check failed.\n"
       "- 2 — wrong arguments.\n"
       "- 3, `bundle: UNCHECKED` — nothing failed, and at least one\n"
       "  signature needs an OpenSSL this host does not have. This is\n"
       "  not a pass.\n\n"
       "The `openssl` of macOS is LibreSSL, which has no ML-DSA.\n"
       "Homebrew's `openssl@3` does, and has to come first on `PATH`:\n\n"
       "```sh\nbrew install openssl@3\n"
       "PATH=\"$(brew --prefix openssl@3)/bin:$PATH\" ./verify.sh\n```\n\n"
       "The released `tik` binary checks the same signatures without\n"
       "openssl: `tik rederive <this bundle>`.\n\n"
       "## Re-derive\n\n"
       "Checking the bytes says these facts are genuine. Re-deriving says\n"
       "what they add up to — which stages the pinned rules grant, and\n"
       "which guards are still satisfied today:\n\n"
       "```sh\ntik rederive <this bundle>\n```\n\n"
       "Derivation is a pure function of these files and the instant you\n"
       "ask, so any tik, anywhere, derives the same answer — and a guard\n"
       "with a freshness window answers differently next month, on the\n"
       "same evidence, which is the point.\n"))

(defn- write-bundle!
  "Assemble ticket `id`'s bundle in the directory `work` and pack it to
  `out` with tar, run through the briko.process Runner `runner` (the
  local one when nil)."
  [s id state phash ^File out runner ^File work]
  (let [bdir (io/file work "bundle")
        copy! (fn [^File src ^File dst]
                (when (.exists src)
                  (if (.isDirectory src)
                    (doseq [^File f (.listFiles src)
                            :when (.isFile f)]
                      (io/make-parents (io/file dst (.getName f)))
                      (io/copy f (io/file dst (.getName f))))
                    (do (io/make-parents dst) (io/copy src dst)))))]
    ;; materialize LOOSE <id>.edn events (event-bytes is pack-aware) plus
    ;; their sidecars, rather than copying the on-disk dir — a packed store
    ;; has no loose .edn for the bundle's coreutils verify.sh to sha256sum,
    ;; so a bundle of a packed ticket would otherwise fail its own verify.
    (let [evdir (io/file bdir "tickets" (str id) "events")]
      (.mkdirs evdir)
      (doseq [e (store/events s id)
              :let [eid (:event/id e)]]
        (io/copy (store/event-bytes s id eid) (io/file evdir (str eid ".edn"))))
      (doseq [name (store/sidecar-names s id)]
        (io/copy (store/read-sidecar s id name) (io/file evdir name))))
    (copy! (blob-dir id)
           (io/file bdir "tickets" (str id) "blobs"))
    ;; the bundle's `actors` is what verify.sh checks against, and it
    ;; carries BOTH rungs: the curated registry plus the keys a verified
    ;; binding grants to actors who authored events here. The bindings
    ;; travel too (below), so a recipient re-earns the rung-2 lines from
    ;; the issuer's own signature rather than taking them on our word.
    (let [authors (into #{} (map :event/actor) (store/events s id))
          regs (registry-tickets s)
          reg (into [] (mapcat second) regs)
          granting (filterv #(contains? authors (:actor %))
                            (identity-trust/verified-bindings (root) reg))
          actors-file (io/file (root) "actors")
          base (if (.exists actors-file) (slurp actors-file) "")
          ;; two bindings for one key (a re-run, a rotation back) are one
          ;; signers line: ssh-keygen would not mind, but a duplicate
          ;; reads as two grants where there is one
          ;; a bound composite key travels as a composite line granted
          ;; tik-event, which is all a binding grants (ADR 0055 point 2);
          ;; one `actors` already registers stays as that line has it
          registered (set (map :fingerprint (:keys (composite-key/read-actors base))))
          lines (distinct
                 (keep #(let [pk (composite-key/parse-public-key-line (:public-key %))]
                          (cond
                            (nil? pk) (sign/allowed-signers-line (:actor %) (:public-key %))
                            (contains? registered (composite-key/fingerprint pk)) nil
                            :else (str (:actor %) " namespaces=\"" event-signature/context "\" "
                                       (composite-key/public-key-line pk))))
                       granting))]
      (spit (io/file bdir "actors")
            (str base (when (and (seq base) (seq lines)) "\n")
                 (str/join "\n" lines) (when (seq lines) "\n")))
      ;; the post-quantum registry travels whole, as `actors` does: the
      ;; .pqsig. sidecars copied above are checked against it
      (let [pq (io/file (root) "pq-signers")]
        (when (.exists pq)
          (io/copy pq (io/file bdir "pq-signers"))))
      ;; the policy that says which of those signatures each event needs,
      ;; and that classical history is anchored (ADR 0036 points 4 and 7)
      (let [policy (io/file (root) "signatures.edn")]
        (when (.exists policy)
          (io/copy policy (io/file bdir "signatures.edn"))))
      (when (seq granting)
        (let [idir (io/file bdir "identity")
              kdir (io/file idir "keys")]
          (.mkdirs kdir)
          ;; the binding events themselves, so L0 covers their bytes and
          ;; nothing about them rests on this bundler being honest
          (doseq [b granting
                  :let [ev (:event b)
                        rid (some (fn [[rid evs]]
                                    (when (some #(= ev (:event/id %)) evs)
                                      rid))
                                  regs)]
                  :when rid]
            (io/copy (store/event-bytes s rid ev)
                     (io/file idir (str ev ".edn")))
            (doseq [nm (concat (sidecar-names-for s rid ev "sig")
                               (sidecar-names-for s rid ev event-signature/kind))]
              (io/copy (store/read-sidecar s rid nm) (io/file idir nm))))
          ;; and the issuer keys, as PEM, so openssl alone can check the
          ;; tokens those bindings carry. The first key under a kid is
          ;; <kid>.pem; another key under the same kid, from a reused kid
          ;; or another issuer, is <kid>~<thumbprint>.pem beside it, and
          ;; both verifiers try every file for the token's kid. A key with
          ;; no kid is ~<thumbprint>.pem, tried for a token that names none
          (let [written (atom #{})]
            (doseq [issuer (distinct (map :issuer granting))
                    :let [jwks (identity-trust/pinned-jwks (root) issuer)]
                    jwk (filter jwks/jws-key? (:keys jwks))
                    :let [pem (jwks/jwk->pem jwk)
                          kid (str (:kid jwk))]
                    :when pem]
              (spit (io/file kdir (if (or (str/blank? kid) (contains? @written kid))
                                    (str kid "~" (jwks/thumbprint jwk) ".pem")
                                    (str kid ".pem")))
                    pem)
              (swap! written conj kid))))))
    ;; the delegations that cover this ticket's events, by a throwaway key
    ;; or by digest, travel beside the bindings, with their signatures and
    ;; the store's touch requirement, so a recipient re-judges them (ADR
    ;; 0037 point 5). A store whose policy does not parse trusts none, and
    ;; so sends none.
    (let [pol (delegation-trust/policy (root))
          evs (store/events s id)
          covering (when (map? pol)
                     (let [ds (delegation/delegations (registry-events s))
                           digests (when (some #(= :manifest (:form %)) ds)
                                     (into {} (for [e evs :when (= :fact/assert (:event/type e))]
                                                [(:event/id e) (delegation/digest (store/event-bytes s id (:event/id e)))])))]
                       (filterv (fn [d] (some #(or (delegation/covers? d %)
                                                   (delegation/names? d % (get digests (:event/id %))))
                                              evs))
                                ds)))]
      (when (seq covering)
        (let [idir (doto (io/file bdir "identity") (.mkdirs))]
          (doseq [{:keys [ticket event]} covering]
            (io/copy (store/event-bytes s ticket event) (io/file idir (str event ".edn")))
            (doseq [nm (concat (sidecar-names-for s ticket event "sig")
                               (sidecar-names-for s ticket event event-signature/kind))]
              (io/copy (store/read-sidecar s ticket nm) (io/file idir nm))))
          (spit (io/file bdir "delegation.edn")
                (pr-str {:require-touch (true? (:require-touch pol))})))))
    (when phash
      (doseq [^File f (.listFiles (io/file (root) "processes" "by-hash"))
              :when (str/starts-with? (.getName f) phash)]
        (copy! f (io/file bdir "processes" "by-hash" (.getName f)))))
    ;; the role register travels because DERIVATION READS IT: `:signed-by`
    ;; resolves a role to its members, and a store that keeps a register
    ;; overrides what the definition declares. A bundle without it would
    ;; re-derive under different membership than the store it came from,
    ;; which is precisely the drift evidence exists to rule out. A signed
    ;; register travels whole, with the definitions that say which of the
    ;; ticket's roles admit agents where the pinned one does not.
    (let [{:keys [source ticket]} (role-source)]
      (case source
        :register
        (let [rdir (io/file bdir "register" "tickets" (str ticket) "events")
              archive (io/file (root) "processes" "by-hash")]
          (.mkdirs rdir)
          (doseq [{eid :event/id} (store/events s ticket)]
            (io/copy (store/event-bytes s ticket eid) (io/file rdir (str eid ".edn"))))
          (doseq [name (store/sidecar-names s ticket)]
            (io/copy (store/read-sidecar s ticket name) (io/file rdir name)))
          (doseq [[hash definition] (bundle/kind-definitions (load-pinned-process state)
                                                             (membership/definitions (root)))
                  :let [dst (io/file bdir "processes" "by-hash" (str hash ".edn"))]]
            (io/make-parents dst)
            (spit dst (canonical/emit definition))
            (doseq [^File f (or (.listFiles archive) [])
                    :when (and (str/starts-with? (.getName f) (str hash "."))
                               (not (str/ends-with? (.getName f) ".edn")))]
              (copy! f (io/file (.getParentFile dst) (.getName f))))))
        :file (copy! (io/file (root) "roles.edn") (io/file bdir "roles.edn"))
        :none nil))
    ;; the migration anchors travel whole with their witness signatures
    ;; (ADR 0055 point 8): an anchor lists the events of every ticket, and
    ;; a reader pins it by the digest of exactly these bytes
    (doseq [^File f (sort-by #(.getName ^File %)
                             (or (.listFiles (io/file (root) anchor/directory)) []))
            :when (and (.isFile f)
                       (or (str/ends-with? (.getName f) ".edn")
                           (str/includes? (.getName f) (str "." event-signature/kind "."))))]
      (copy! f (io/file bdir anchor/directory (.getName f))))
    (spit (io/file bdir bundle/manifest-name) (bundle/manifest-edn))
    (spit (io/file bdir "verify.sh") bundle-verify-sh)
    (.setExecutable (io/file bdir "verify.sh") true)
    (spit (io/file bdir "README.md")
          (bundle-readme id (:title state) (or phash "unpinned")))
    ;; tar packs a local directory: no deadline, since a slow disk must
    ;; not turn a complete bundle into a refused one
    (let [r (proc/run ["tar" "czf" (str (.getAbsoluteFile out)) "-C" (str bdir) "."]
                      {:timeout-ms :none :runner runner})]
      (when-not (zero? (long (:exit r))) (die (str "tar failed: " (:err r)))))
    (println (str "wrote " out))
    (println (str "verify anywhere with: tar xzf, then ./verify.sh"
                  " (coreutils + OpenSSL 3.5; ssh-keygen for SSHSIG)"))))

(defn cmd-bundle
  "The evidence bundle (PLAN §10): one ticket as a portable artifact a
  third party verifies with coreutils and OpenSSL 3.5 or later (and
  ssh-keygen, for SSHSIG signatures) — no tik, no trust in us. This is H5's deliverable and the thing H8 sells."
  [{:keys [pos opts runner]}]
  (let [ticket (or (first pos) (die "usage: tik bundle <id> [--out file.tgz]"))
        s (the-store)
        {:keys [id state]} (load-ticket s ticket)
        phash (:process-hash state)
        out (io/file (or (:out opts) (str "tik-bundle-" (sid id) ".tgz")))]
    (with-registry-events s
      (fn [] (call-with-temp-dir "tik-bundle" #(write-bundle! s id state phash out runner %))))))

(defn expected-anchor
  "The migration anchor digest this reader pins (ADR 0055 point 9):
  --expect-anchor, else the pin every other reader of this store applies
  (tik.cli-core/anchor-pin); nil when neither names one. A pin that is not
  a full SHA-256 is refused, never ignored."
  [opts]
  (try
    (if-some [a (:expect-anchor opts)]
      (bundle/parse-expected-anchor a)
      (some-> (anchor-pin) bundle/parse-expected-anchor))
    (catch clojure.lang.ExceptionInfo e (die (ex-message e)))))

(defn verify-anchors
  "Audit anchors/: every migration anchor reads as a valid anchor under
  its own name and carries witness signatures that all verify. With
  `pin`, the anchor of that digest must be among them, and every other
  one is named as crediting nothing. Prints each result; `check`
  receives the passing and failing ones."
  [pin check]
  (let [report (bundle/anchor-report {:anchors-dir (io/file (root) anchor/directory)
                                      :actors (io/file (root) "actors")})]
    (when (or pin (seq report))
      (println "migration anchors")
      (doseq [{:keys [ok? note? msg]} (bundle/anchor-checks report pin :store)]
        (cond
          note? (println (str "  note  " msg))
          ok? (do (println (str "  ok    " msg)) (check true msg))
          :else (check false msg))))))

(defn expected-register-root
  "The role register's root fingerprints this reader expects, sorted:
  --expect-register-root, comma-separated, else the pin of the store's
  entry in stores.edn; nil when neither names any. A value that is no
  fingerprint is refused, never ignored."
  [opts]
  (if-some [given (:expect-register-root opts)]
    (try (bundle/parse-expected-register-root given)
         (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
    (register-pin)))

(defn verify-register
  "Audit the role register of store `s` (ADR 0039 point 7) against the
  roots `pin`. Prints each note; `check` receives every failure."
  [s pin check]
  (doseq [{:keys [level msg]}
          (register-audit/rows (root) s {:tickets (register-audit/register-tickets s)
                                         :kinds (process/role-kinds (membership/definitions (root)))
                                         :pin pin
                                         :at (now)})]
    (case level
      :note (println (str "  note  " msg))
      :fail (check false msg))))

(defn verify-definitions
  "Audit processes/by-hash/: every archived definition's bytes hash to
  its filename (the ADR 0007 property applied to governance), and every
  publication signature (namespace tik-process, ADR 0015) verifies
  against a registered principal."
  [check]
  (let [dir (io/file (root) "processes" "by-hash")]
    (when (.isDirectory dir)
      (println "definitions")
      (doseq [^File f (.listFiles dir)
              :when (str/ends-with? (.getName f) ".edn")
              :let [stem (str/replace (.getName f) #"\.edn$" "")]
              item (verify/definition-items (root) stem)]
        (if (= :check (:kind item))
          (check (:ok? item) (:text item))
          (println (verify/line item)))))))

(defn cmd-verify
  "The verify ladder. With a ticket id: that ticket. With no arguments:
  the WHOLE STORE — every ticket plus every archived definition and its
  publication signatures. One command, complete audit."
  [{:keys [pos] :as parsed}]
  (if (empty? pos)
    ;; the ladder below runs per ticket; the rung-2 trust base is a
    ;; property of the STORE, so it is computed once for the whole audit
    (with-registry-events (the-store)
      (fn []
        (cmd-verify-store parsed)))
    (verify-one parsed (first pos))))

(defn- cmd-verify-store
  "The whole-store audit: every ticket plus every archived definition."
  [{:as parsed}]
  (let [s (the-store)
        ids (store/ticket-ids s)
          failures (atom 0)
          check (fn [ok? msg]
                  (when-not ok?
                    (println (tint "31" (str "  FAIL  " msg)))
                    (swap! failures inc)))
          ;; --changed: skip tickets whose present event-id set matches
          ;; the last full audit. A disposable accelerator (ADR 0013): it
          ;; detects DRIFT — any added OR removed event, including a
          ;; pruned inner ancestor that leaves the heads unchanged — but
          ;; NOT in-place tampering of already-audited bytes (same ids,
          ;; different content). The full run remains the audit, and
          ;; always outranks. (A head-only fingerprint would miss a
          ;; deleted diamond-interior event, whose id still appears as a
          ;; parent so the tips do not move.)
          cache-file (io/file (root) ".verify-cache")
          cache (if (and (:changed (:opts parsed)) (.exists cache-file))
                  (try (canonical/parse (slurp cache-file))
                       (catch Exception _ {}))
                  {})
          skipped (atom 0)
          verified (atom {})]
      ;; before the tickets: a source of roles that is refused ends the
      ;; audit at the first of them
      (verify-register s (expected-register-root (:opts parsed)) check)
      (doseq [id ids
              ;; even LISTING a ticket's events can raise on a hostile
              ;; store; the audit reports that ticket and continues
              :let [fp (try (into (sorted-set)
                                  (map :event/id) (store/events s id))
                            (catch Exception _ ::unreadable))]]
        (if (= fp (get cache id))
          (do (swap! skipped inc)
              (swap! verified assoc id fp))
          (let [r (try (with-out-str (verify-ticket parsed id))
                       (catch Exception e
                         (str "  FAIL  " (sid id)
                              " unverifiable: " (ex-message e) "\n")))]
            (if (str/includes? r "FAIL")
              (do (print r) (swap! failures inc))
              (do (swap! verified assoc id fp)
                  (println (tint "2" (sid id))
                           (tint "32" "ok")
                           (str (count (store/events s id)) " event(s)")))))))
      (verify-definitions check)
      (verify-anchors (expected-anchor (:opts parsed)) check)
      (verify-roots s check)
      (check-identity-bindings s check)
      (when (pos? @skipped)
        (println (tint "2" (str "skipped " @skipped " ticket(s) with"
                                " unchanged heads — drift check only;"
                                " run without --changed for the audit"))))
      (if (zero? @failures)
        (do (bfs/atomic-write! (str cache-file) (edn/write-string @verified))
            (println (tint "32" (str "verify: PASS (" (count ids)
                                     " tickets)"))))
        (do (println (tint "31" (str "verify: FAIL (" @failures ")")))
            (exit! 1)))))

(def ^:private uncheckable
  "Refusals that mean WE CANNOT JUDGE rather than THIS IS FORGED."
  #{:identity/no-pinned-jwks :identity/unreadable-jwks})

(defn check-identity-bindings
  "Rung 2's own health, reported once per audit — a property of the
  STORE, not of any one ticket, which is why it sits outside the
  per-ticket ladder.

  Evidence of forgery FAILS: a signature that does not verify, a token
  about a different subject or issuer, a token that was not live when
  the binding was written. Each means somebody wrote a binding the IdP
  never supported.

  Being UNABLE to judge is a note, not a failure — the same distinction
  L1 already draws when it calls an unsigned event 'authenticity
  unclaimed, not failed'. A binding whose issuer nobody pinned grants
  nothing, because only verified bindings reach the signer set, so it
  widens no trust and endangers nothing. Failing on it would also be a
  trap with no exit: events are never deleted (ADR 0017), so a store
  that once recorded a binding for an IdP it can no longer reach could
  never verify again."
  [s check]
  (when-let [unchecked (identity-trust/unchecked-audiences (root)
                                                           (registry-events s))]
    (println (str "  note  " (count unchecked) " binding(s) carry an audience"
                  " this store does not check — declare :audience in oidc.edn"
                  " so a token minted for another service cannot bind here")))
  (when-let [open (identity-trust/unconstrained-bindings (root)
                                                         (registry-events s))]
    (println (str "  note  " (count open) " binding(s) count with no :bindings"
                  " policy in oidc.edn — any subject the issuer vouches for"
                  " may bind any actor name until the store says which may")))
  (when-let [weak (identity-trust/uncommitted-bindings (root) (registry-events s))]
    (println (str "  note  " (count weak) " binding(s) count although their token"
                  " does not name their key, because oidc.edn sets"
                  " :key-commitment :optional — a writer who copied such a token"
                  " could bind another key the same way")))
  (doseq [{:keys [reason issuer actor subject binding]}
          (identity-trust/refusals (root) (registry-events s))]
    (cond
      ;; not forged, only unbound: it grants nothing, and since events are
      ;; never deleted, failing on it would fail the store for good
      (= :identity/key-not-committed reason)
      (println (str "  note  identity binding for actor '" (:actor binding) "' grants nothing:"
                    " its token from " issuer " does not name the key it binds"
                    " — bind again with a token requested by `tik bridge`,"
                    " or set :key-commitment :optional in oidc.edn"))

      (uncheckable reason)
      (println (str "  note  identity binding for issuer " issuer
                    " is unverifiable (" (name reason) ") and grants nothing"
                    " — pin its keys with `tik bridge jwks --issuer "
                    issuer "` to make it count"))
      :else
      (check false (str "identity binding refused (" (name reason) ")"
                        (when issuer (str " for issuer " issuer))
                        (when (= :identity/actor-not-permitted reason)
                          (str ": subject " subject " may not bind actor '"
                               actor "' under the :bindings policy")))))))

(defn- verify-one
  "One ticket, plus the definition checks a single-ticket audit runs."
  [parsed ref]
  (let [f (verify-ticket parsed (resolve-id (the-store) ref))]
    (verify-definitions
     (fn [ok? msg]
       (println (str (if ok? "  ok    " "  FAIL  ") msg))
       (when-not ok? (exit! 1))))
    (verify-anchors (expected-anchor (:opts parsed))
                    (fn [ok? msg]
                      (when-not ok?
                        (println (str "  FAIL  " msg))
                        (exit! 1))))
    (when (pos? f) (exit! 1))))

(defn verify-ticket
  "The per-ticket ladder (tik.verify) and the admission check; prints them
  and returns the number of failing checks."
  [{:keys [opts]} id]
  (let [s (the-store)
        trust (delay (verify/trust (root) s (registry-events s)))
        ;; the verdict cache is never read by an audit (ADR 0013)
        cctx (credit/context s (root) {:pin (expected-anchor opts)
                                       :registry-events #(registry-events s)
                                       :register #(role-source {:cache? false})
                                       :cache? false})
        ladder (verify/ticket-ladder
                {:root (root) :store s :db (db-path) :id id
                 :trust @trust
                 :credit cctx
                 :load-process load-pinned-process
                 :roles-for #(roles-for %1 (role-source) (assoc %2 :store s :credit cctx))
                 :now now})
        items (into (vec ladder)
                    (admit/ladder-items {:root (root) :store s :trust trust
                                         :anchors (delay (credit/anchors cctx))}
                                        id))
        failures (count (verify/failures items))]
    (doseq [item items] (println (verify/line item)))
    (if (zero? failures)
      (println "verify: PASS")
      (println (str "verify: FAIL (" failures ")")))
    failures))
