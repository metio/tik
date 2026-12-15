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
            [clojure.string :as str]
            [tik.admit :as admit]
            [tik.bundle :as bundle]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [admission-ctx blob-dir call-with-temp-dir db-path die exit! load-pinned-process load-ticket
                                  cache-flush! now pq-signing-key registry-events
                                  registry-tickets resolve-id
                                  role-register root root-dir-roots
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
            [tik.pqsig :as pqsig]
            [tik.render :refer [emit-data shash sid tint]]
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
  one."
  [^File dir]
  (let [evdirs (filter #(and (.isDirectory ^File %)
                             (= "events" (.getName ^File %)))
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
  composite signature by its own actor (ADR 0055), and every `.csig.`
  sidecar beside it must verify through the composite keys `registry`
  holds (tik.event-signature/registry of this store's `actors`). The keys
  a bundle carries are never consulted, so a bundle cannot vouch for
  itself. Empty when every event is covered."
  [registry new-events]
  (vec (mapcat
        (fn [{:keys [event ^File file dir]}]
          (let [csigs (filterv #(event-signature/sidecar? (.getName ^File %))
                               (event-sidecars event dir))
                who (str (shash (:event/id event)) "… by " (:event/actor event) ": ")]
            (if (empty? csigs)
              [(str who "carries no composite signature")]
              (let [bytes (java.nio.file.Files/readAllBytes (.toPath file))]
                (for [^File sc csigs
                      :let [{:keys [verdict]}
                            (event-signature/judge registry
                                                   {:actor (:event/actor event)
                                                    :event-id (:event/id event)
                                                    :event-bytes bytes
                                                    :name (.getName sc)
                                                    :signature (java.nio.file.Files/readAllBytes (.toPath sc))})]
                      :when (not= :verified verdict)]
                  (str who (.getName sc) " " (event-signature/verdict-text verdict)))))))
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
                                                 new-events))]
      (die (str "refusing to import " src ": every event needs a composite signature by its"
                " actor that this store's actors grants tik-event - nothing imported\n  "
                (str/join "\n  " refusals))))
    ;; the definitions the tickets pin travel with them
    (import-definitions! root-dir)
    (doseq [{:keys [event dir]} new-events
            :let [tid (:event/ticket event)]]
      (store/append! s event)
      ;; sidecars ride along or the import lands unsigned: a signature is
      ;; a separate file over the same bytes (ADR 0007)
      (doseq [^File sc (event-sidecars event dir)]
        (store/put-sidecar! s tid (.getName sc)
                            (java.nio.file.Files/readAllBytes (.toPath sc))))
      (when (:verbose opts)
        (println (str "  + " (shash (:event/id event)) "… " (:event/type event)))))
    (import-blobs! s blobs)
    (cache-flush!)
    (println (str "imported " (count new-events) " event(s)"
                  (let [dup (- (count found) (count new-events))]
                    (when (pos? dup)
                      (str "; " dup " already present")))))
    (doseq [tid (distinct (map #(:event/ticket (:event %)) new-events))]
      (println (str "  " (sid tid))))
    (when (seq new-events)
      (println "run `tik verify` to check signatures and re-derive"))
    (exit! 0)))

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
    (let [result (admit/admit (assoc (admission-ctx opts) :write? true) batch)]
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
  `tik-event`, with every composite signature beside it verifying, before
  anything is appended: an import is a write. The bundle's own `actors`
  is not consulted, since it would let a bundle vouch for itself. `tik
  verify` afterwards re-checks signatures and re-derives, and a binding
  imported alongside makes a foreign signer's events verifiable here (ADR
  0023). With --verify each event and sidecar goes through the admission
  gate (`tik admit`) and only what it admits is stored; the refusals are
  named and the command exits 3."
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
  "POSIX shell + coreutils + ssh-keygen, plus openssl when the bundle
  carries identity bindings — no tik required. The bundle is evidence
  precisely because the recipient needs nothing of ours to check it,
  and that is why a rung-2 key is re-earned here from the issuer's own
  signature rather than taken from a list we wrote."
  "#!/bin/sh
# Verifies this tik evidence bundle. Requires coreutils and ssh-keygen
# (OpenSSH 8.2+), plus openssl if the bundle carries identity bindings,
# and OpenSSL 3.5 or later if it carries post-quantum signatures.
# Run from anywhere: ./verify.sh
#
# This script is a COPY of the checks the format publishes, shipped for
# convenience. The checks are what the bundle promises; the script is one
# implementation of them, and it travels inside the very archive it
# checks. Read it before running it, or run the published checklist
# yourself — https://tik.projects.metio.wtf/evidence/bundle-format/
set -u
cd \"$(dirname \"$0\")\"
fail=0

# The packaging version. Everything else about this bundle is derived
# from its files; the manifest declares only which contract they follow.
if [ -f bundle.edn ]; then
  echo \"note  $(cat bundle.edn)\"
else
  echo 'note  no bundle.edn — reading this as tik-evidence-bundle version 1'
fi
tickets=$(find tickets -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l)
if [ \"$tickets\" = 1 ]; then
  echo 'ok    exactly one ticket, as version 1 requires'
else
  echo \"FAIL  a version-1 bundle carries exactly one ticket, found $tickets\"
  fail=1
fi

# L0 integrity: every stored file's name IS the sha256 of its bytes.
for f in tickets/*/events/*.edn identity/*.edn processes/by-hash/*.edn; do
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
delegated() { # $1 sidecar, $2 event .edn, $3 actor
  dlg=
  [ -d identity ] || return 1
  dt=$(mktemp -d)
  sed -n 's/.*:identity\\/public-key \"\\([^\"]*\\)\".*/\\1/p' identity/*.edn 2>/dev/null > \"$dt/earned\"
  grep -v -F -f \"$dt/earned\" actors > \"$dt/rung1\" 2>/dev/null
  etype=$(sed -n 's/.*:event\\/type \\(:[^ }]*\\)}$/\\1/p' \"$2\")
  eat=$(epoch_ms \"$(sed -n 's/.*:event\\/at #inst \"\\([^\"]*\\)\".*/\\1/p' \"$2\")\")
  etk=$(sed -n 's/.*:event\\/ticket #uuid \"\\([^\"]*\\)\".*/\\1/p' \"$2\")
  eparents=$(sed -n 's/.*:event\\/parents #{\\([^}]*\\)}.*/\\1/p' \"$2\")
  epath=$(sed -n 's/.*:event\\/body {:fact\\/path \\(\\[[^]]*\\]\\).*/\\1/p' \"$2\")
  touch_needed=no
  if [ -f delegation.edn ]; then
    case $(tr '\\t\\r\\n' '   ' < delegation.edn | tr -s ' ' | sed 's/^ //;s/ $//') in
      '{:require-touch true}') touch_needed=yes ;;
      '{:require-touch false}') ;;
      *) rm -rf \"$dt\"; return 1 ;;
    esac
  fi
  [ \"$etype\" = \":fact/assert\" ] || { rm -rf \"$dt\"; return 1; }
  for d in identity/*.edn; do
    [ -e \"$d\" ] || continue
    grep -q ':event/body {:claim :delegation ' \"$d\" || continue
    [ \"$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$d\")\" = \"$3\" ] || continue
    signed=no
    for ds in \"${d%.edn}\".sig.*; do
      [ -e \"$ds\" ] || continue
      ssh-keygen -Y verify -f \"$dt/rung1\" -I \"$3\" -n tik-event -s \"$ds\" < \"$d\" >/dev/null 2>&1 || continue
      sk_untouched \"$ds\" && continue
      if [ \"$touch_needed\" = yes ]; then
        sed '1d;$d' \"$ds\" | tr -d '\\n\\r' | base64 -d 2>/dev/null \\
          | LC_ALL=C grep -aq -e 'sk-ssh-ed25519@openssh.com' -e 'sk-ecdsa-sha2-nistp256@openssh.com' || continue
      fi
      signed=yes; break
    done
    [ \"$signed\" = yes ] || continue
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
    printf '%s namespaces=\"tik-event\" %s\\n' \"$3\" \"$pub\" > \"$dt/throwaway\"
    if ssh-keygen -Y verify -f \"$dt/throwaway\" -I \"$3\" -n tik-event -s \"$1\" < \"$2\" >/dev/null 2>&1; then
      dlg=$(basename \"$d\" .edn); rm -rf \"$dt\"; return 0
    fi
  done
  rm -rf \"$dt\"; return 1
}
# An event names its own author in :event/actor; the signature must
# verify AS THAT ACTOR, not merely as some registered principal —
# else a registered actor forges another's authorship and the audit
# still passes. This binds -I to the claimed author, matching the
# in-process L1 check (sign/verify-bytes uses -I actor). Canonical
# bytes sort :event/actor first, so it always leads the file.
# the ids whose signatures verified, for the signature policy below
vdir=$(mktemp -d)
check_event_sig() { # $1 sidecar, $2 event .edn
  actor=$(sed -n 's/^{:event\\/actor \"\\([^\"]*\\)\".*/\\1/p' \"$2\")
  if [ -z \"$actor\" ]; then
    echo \"FAIL  $2 has no :event/actor to bind its signature to\"; fail=1; return
  fi
  # find-principals only sharpens the diagnostic (registered? vs bad sig);
  # the verification DECISION binds to the claimed actor below, never to
  # whoever happened to sign — that is the whole point.
  if ! ssh-keygen -Y find-principals -f actors -n tik-event -s \"$1\" < \"$2\" >/dev/null 2>&1; then
    if delegated \"$1\" \"$2\" \"$actor\"; then
      echo \"ok    $(basename \"$1\") verifies as $actor (delegated by $(printf %s \"$dlg\" | cut -c1-19)…)\"
      basename \"$2\" .edn >> \"$vdir/classical\"
    else
      echo \"FAIL  $1 signed by a key the registry does not grant\"; fail=1
    fi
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
for sig in tickets/*/events/*.sig.*; do
  [ -e \"$sig\" ] || continue
  check_event_sig \"$sig\" \"${sig%%.sig.*}.edn\"
done
for sig in tickets/*/events/*.witness.*; do
  [ -e \"$sig\" ] || continue
  check_sig \"$sig\" \"${sig%%.witness.*}.edn\" tik-witness
done
for sig in processes/by-hash/*.sig.*; do
  [ -e \"$sig\" ] || continue
  check_sig \"$sig\" \"${sig%%.sig.*}.edn\" tik-process
done

# L1, post-quantum half (ADR 0036): <id>.pqsig.<fpr> is the raw FIPS 204
# ML-DSA-65 signature over the bytes tik-event-v1, a NUL, then the event,
# by the pq-signers key whose DER hashes to <fpr>. Only OpenSSL 3.5 or
# later can check one, and a signature nobody here can check fails.
# A pq-signers pattern knows one wildcard, `*`, for any run of characters;
# every other character is literal. Each pattern becomes an anchored
# basic regular expression, so the shell never globs it against files.
pq_allows() { # $1 the comma-separated namespaces= patterns, $2 a namespace, $3 a scratch dir
  printf %s \"$1\" | tr ',' '\\n' | sed -e '/^$/d' -e 's/[].[\\^$]/\\\\&/g' -e 's/\\*/.*/g' > \"$3/pats\"
  printf '%s\\n' \"$2\" | grep -qx -f \"$3/pats\"
}
pq_tool=
for sig in tickets/*/events/*.pqsig.*; do
  [ -e \"$sig\" ] || continue
  if [ ! -f pq-signers ]; then
    echo \"FAIL  $sig travels without the pq-signers registry that checks it\"; fail=1; continue
  fi
  if [ -z \"$pq_tool\" ]; then
    if openssl list -signature-algorithms 2>/dev/null | grep -qi 'ml-dsa-65'; then
      pq_tool=yes
    else
      pq_tool=no
    fi
  fi
  if [ \"$pq_tool\" = no ]; then
    echo \"FAIL  $sig needs OpenSSL 3.5 or later (ML-DSA-65) to check\"; fail=1; continue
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
  if [ -z \"$pq_tool\" ]; then
    if openssl list -signature-algorithms 2>/dev/null | grep -qi 'ml-dsa-65'; then
      pq_tool=yes
    else
      pq_tool=no
    fi
  fi
  if [ \"$pq_tool\" = no ]; then
    echo \"FAIL  $sig needs OpenSSL 3.5 or later (ML-DSA-65) to check\"; fail=1; continue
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
      echo \"FAIL  openssl is needed to check the binding in $b\"; fail=1; continue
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
    touch \"$vdir/classical\" \"$vdir/pq\" \"$vdir/anchors\"
    # the ancestry of every anchor, walked through :event/parents
    : > \"$vdir/sealed\"
    cp \"$vdir/anchors\" \"$vdir/frontier\"
    while [ -s \"$vdir/frontier\" ]; do
      : > \"$vdir/next\"
      while read -r a; do
        grep -qxF \"$a\" \"$vdir/sealed\" && continue
        echo \"$a\" >> \"$vdir/sealed\"
        for f in tickets/*/events/\"$a\".edn; do
          [ -f \"$f\" ] || continue
          sed -n 's/.*:event\\/parents #{\\([^}]*\\)}.*/\\1/p' \"$f\" | tr -d '\"' | tr ' ' '\\n' \\
            | grep -v '^$' >> \"$vdir/next\"
        done
      done < \"$vdir/frontier\"
      mv \"$vdir/next\" \"$vdir/frontier\"
    done
    policy_failed=0
    for f in tickets/*/events/*.edn; do
      [ -e \"$f\" ] || continue
      id=$(basename \"$f\" .edn)
      at_ms=$(epoch_ms \"$(sed -n 's/.*:event\\/at #inst \"\\([^\"]*\\)\".*/\\1/p' \"$f\")\")
      if [ -n \"$at_ms\" ] && [ \"$at_ms\" -lt \"$from_ms\" ]; then before=yes; else before=no; fi
      if ! grep -qxF \"$id\" \"$vdir/classical\"; then
        echo \"FAIL  $id lacks a verifying ssh-ed25519 signature by its actor, which signatures.edn requires\"
        fail=1; policy_failed=1
      elif [ \"$before\" = no ] && [ \"$need_pq\" = yes ] && ! grep -qxF \"$id\" \"$vdir/pq\"; then
        echo \"FAIL  $id is claimed from $from_text on and lacks a verifying ml-dsa-65 signature by its actor\"
        fail=1; policy_failed=1
      elif [ \"$before\" = yes ] && [ \"$need_pq\" = yes ] && ! grep -qxF \"$id\" \"$vdir/sealed\"; then
        echo \"FAIL  $id is claimed before $from_text and no post-quantum witness anchors it\"
        fail=1; policy_failed=1
      fi
    done
    [ \"$policy_failed\" = 0 ] && echo \"ok    every event meets signatures.edn\"
  fi
fi
rm -rf \"$vdir\"

if [ \"$fail\" = 0 ]; then echo 'bundle: PASS'; else echo 'bundle: FAIL'; exit 1; fi
")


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
       "- `*.sig.*` — detached authorship signatures (`ssh-keygen -Y`).\n"
       "- `*.pqsig.*` — ML-DSA-65 authorship signatures beside them,\n"
       "  checked against `pq-signers` with OpenSSL 3.5 or later.\n"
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
       "- `identity/` also holds the delegations behind any verdict a\n"
       "  `tik review --batch` throwaway key signed, and `delegation.edn`\n"
       "  the store's policy for them (whether a security-key touch is\n"
       "  required), when the store sets one.\n"
       "- `roles.edn` — who was in which role when this was bundled,\n"
       "  where the store keeps a register. Absent means the definition's\n"
       "  own declared members stand.\n"
       "- `bundle.edn` — the packaging version, and nothing else.\n\n"
       "## Verify\n\n"
       "```sh\n./verify.sh\n```\n\n"
       "coreutils + ssh-keygen (openssl too, when this bundle\n"
       "carries identity bindings).\n\n"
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
            (doseq [nm (sidecar-names-for s rid ev "sig")]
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
    ;; the delegations that cover this ticket's events travel beside the
    ;; bindings, with their signatures and the store's touch requirement,
    ;; so a recipient re-judges them (ADR 0037 point 5). A store whose
    ;; policy does not parse trusts none, and so sends none.
    (let [pol (delegation-trust/policy (root))
          evs (store/events s id)
          covering (when (map? pol)
                     (filterv (fn [d] (some #(delegation/covers? d %) evs))
                              (delegation/delegations (registry-events s))))]
      (when (seq covering)
        (let [idir (doto (io/file bdir "identity") (.mkdirs))]
          (doseq [{:keys [ticket event]} covering]
            (io/copy (store/event-bytes s ticket event) (io/file idir (str event ".edn")))
            (doseq [nm (sidecar-names-for s ticket event "sig")]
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
    ;; which is precisely the drift evidence exists to rule out.
    (copy! (io/file (root) "roles.edn") (io/file bdir "roles.edn"))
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
                  " (coreutils + ssh-keygen; openssl for bindings)"))))

(defn cmd-bundle
  "The evidence bundle (PLAN §10): one ticket as a portable artifact a
  third party verifies with coreutils + ssh-keygen (and openssl, for a
  bundle carrying identity bindings) — no tik, no trust in us. This is H5's deliverable and the thing H8 sells."
  [{:keys [pos opts runner]}]
  (let [ticket (or (first pos) (die "usage: tik bundle <id> [--out file.tgz]"))
        s (the-store)
        {:keys [id state]} (load-ticket s ticket)
        phash (:process-hash state)
        out (io/file (or (:out opts) (str "tik-bundle-" (sid id) ".tgz")))]
    (with-registry-events s
      (fn [] (call-with-temp-dir "tik-bundle" #(write-bundle! s id state phash out runner %))))))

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
    (when (pos? f) (exit! 1))))

(defn verify-ticket
  "The per-ticket ladder (tik.verify); prints it and returns the number of
  failing checks."
  [{:keys []} id]
  (let [s (the-store)
        items (verify/ticket-ladder
               {:root (root) :store s :db (db-path) :id id
                :registry-events (registry-events s)
                :load-process load-pinned-process
                :role-register role-register
                :now now})
        failures (count (verify/failures items))]
    (doseq [item items] (println (verify/line item)))
    (if (zero? failures)
      (println "verify: PASS")
      (println (str "verify: FAIL (" failures ")")))
    failures))
