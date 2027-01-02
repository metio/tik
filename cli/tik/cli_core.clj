;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.cli-core
  "The porcelain SUBSTRATE: the shared glue every command leans on —
  store discovery and the EventStore handle, the clock, process exit,
  process-definition loading, signing, ticket resolution and context
  derivation, the disposable derived-state cache, and store-context
  facts. Everything here points ONE way (kernel/store <- core <- the
  command namespaces); no command handler or lens lives in it, so the
  command namespaces (tik.effects, tik.audit, …) can depend on it without
  cycling back through tik.cli."
  (:require [briko.edn :as bedn]
            [briko.fs :as bfs]
            [briko.git :as git]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.walk :as walk]
            [tik.admit :as admit]
            [tik.args :refer [read-edn-file]]
            [tik.build-info :as build-info]
            [tik.canonical :as canonical]
            [tik.context :as context]
            [tik.credit :as credit]
            [tik.store.sqlite :as sqlite]
            [tik.templates :as templates]
            [tik.dag :as dag]
            [tik.delegation-trust :as delegation-trust]
            [tik.event-signature :as event-signature]
            [tik.link :as link]
            [tik.object-signature :as object-signature]
            [tik.guard :as guard]
            [tik.next :as next-lens]
            [tik.process :as process]
            [tik.reduce :as red]
            [tik.render :refer [paint-stage shash sid]]
            [tik.register :as register]
            [tik.replica-store :as replica]
            [tik.role-source :as membership]
            [tik.pqsig :as pqsig]
            [tik.sigpolicy :as sigpolicy]
            [tik.sign :as sign]
            [tik.stage :as stage]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.store-registry :as registry]
            [tik.text :refer [safe-name]]
            [tik.verify :as verify])
  (:import (java.io File)
           (java.time Duration Instant)))

(defn discover-root
  "Git-style upward search from cwd: the nearest ancestor holding a
  hidden `.tik` store wins, else the nearest holding a classic
  `tickets/` directory (file store), a `tik.db` (SQLite store) or a
  `remote.edn` (a replica of a remote store, ADR 0050). The
  walk never climbs past $HOME — a stray store high in the tree must not
  silently capture unrelated work — though it checks $HOME itself;
  outside $HOME it walks to the filesystem root like git does."
  []
  (let [home (str (.getCanonicalFile (io/file (System/getProperty "user.home"))))]
    (loop [d (.getCanonicalFile (io/file "."))]
      (when d
        (cond
          (.isDirectory (io/file d ".tik")) (str (io/file d ".tik"))
          ;; a store root is a dir holding tickets/ (file store) or tik.db (sqlite)
          (or (.isDirectory (io/file d "tickets"))
              (.isFile (io/file d "tik.db"))
              (.isFile (io/file d "remote.edn"))) (str d)
          (= (str d) home) nil
          :else (recur (.getParentFile d)))))))

(def ^:private discovered-root (delay (discover-root)))

(def ^:dynamic *root*
  "A store root bound for one stretch of work inside a process that serves
  several stores (the notifier); nil everywhere else."
  nil)

(defn root
  "The store root: the bound store context's (tik.context, one store of a
  multi-store backend) first; then a bound *root*, so one process can
  derive several stores in turn; then TIK_ROOT (scripts, multi-store
  work); then the store `--store` or TIK_STORE names in the host's
  registry (tik.store-registry); else discovery; else the cwd — which is what makes a fresh
  directory become a store the moment `tik new` runs in it. A strict
  multi-store process outside any store context throws instead of
  discovering, so a write that forgot its store lands nowhere."
  []
  (cond
    context/*store* (:root context/*store*)
    *root* *root*
    :else (let [r (context/env "TIK_ROOT")]
            (cond
              (replica/url-root? r) (replica/url-replica-dir r)
              r r
              :else (or (:root (registry/named-entry)) @discovered-root ".")))))

(defn store-variables-of-probe
  "The store `root` resolves to, as the environment of a probe:
  {:set {name value} :unset #{name}}. A store chosen by name is passed on
  as TIK_STORE, any other one as TIK_ROOT, absolute because the probe runs
  in another directory; a URL in TIK_ROOT stays as it is. The variable that
  is not passed on is removed, so an inherited one names no second store.
  nil inside a store context, whose variables tik.context/child-env passes."
  []
  (when-not context/*store*
    (let [given (when-not *root* (context/env "TIK_ROOT"))
          entry (when-not (or *root* given) (registry/named-entry))]
      (if entry
        {:set {"TIK_STORE" (str (:name entry))} :unset #{"TIK_ROOT"}}
        {:set {"TIK_ROOT" (if (replica/url-root? given)
                            given
                            (.getCanonicalPath (io/file (str (root)))))}
         :unset #{"TIK_STORE"}}))))

(defn store-established?
  "Is a real store reachable — a marker found on the upward walk, or
  TIK_ROOT or a registered store name pointing at one — versus `root` falling back to the cwd? The
  empty-board guidance leads with `tik init` only when it is NOT, so a
  fresh directory is told how to become a store deliberately."
  []
  (boolean (or context/*store* (context/env "TIK_ROOT") (registry/named-entry) @discovered-root)))

(def ^:private last-now
  "The last instant `now` handed out, so the next one is never the same."
  (atom Instant/EPOCH))

(defn now
  "Our clock, strictly increasing.

  Reduction orders by (at, id), and a content-addressed id is effectively
  random, so two writes sharing an instant order by coin flip — including
  a retract and the assert it OBSERVED, which then loses and leaves the
  fact present. Several writes inside one process are microseconds apart,
  so on any host whose clock resolution is coarser than that (a CI runner
  on a hypervisor timer, say) the tie is not hypothetical.

  A claimed time that never repeats keeps (at, id) in causal order for
  free, without the kernel's ordering rule knowing anything about
  parents. The nudge is only ever forward — the direction `claimed-at`
  already tolerates, and by a margin some millions of times smaller.

  It steps by a MILLISECOND, and compares in canonical terms, because
  that is the precision `mint` normalizes :at to before taking the id
  (canonical/normalize-inst). A finer nudge is erased by that
  normalization and the two writes tie after all — which is the whole
  failure this exists to prevent."
  []
  (swap! last-now
         (fn [prev]
           (let [t (canonical/normalize-inst (Instant/now))]
             (if (.isAfter ^Instant t ^Instant prev)
               t
               (.plusMillis ^Instant prev 1))))))

(def ^Duration future-skew-tolerance
  "How far ahead of our own clock a foreign claimed time may sit before
  we decline to repeat it. Ordinary NTP drift is seconds; five minutes
  is generous and still far short of useful to an attacker."
  (Duration/ofMinutes 5))

(defn claimed-at
  "The :at we are willing to SIGN for a timestamp that arrived from
  outside — an imported record, an issue a forge reports. A forward-dated
  claim is clamped to our own clock; anything else passes through.

  Forward-dating is not merely a lie about when something happened.
  :at is the reduction sort key AND the instant `evolve` evaluates
  guards at, so an event claiming next century sorts last forever — no
  honest later write can supersede it — and satisfies :elapsed-since the
  moment it lands, permanently when the stage it gates is sticky.
  Only the future is bounded here. A past time loses the sort, and ADR
  0012 leaves it detectable-not-prevented, but on a create event it does
  unlock guards: :elapsed-since measures from it. The times a forge
  reports pass because the forge authenticated them and their age is
  real. A caller that signs a create at a time an unauthenticated party
  chose must floor it first, as the mail bridge does
  (tik.mail/floor-date).

  We sign this event, so we do not repeat a clock we do not believe.
  This bounds what enters through OUR bridges; it is not a claim about
  what other replicas admit (see `tik verify`, which reports
  future-dated events already in a log)."
  [foreign fallback]
  (let [n (now)]
    (cond
      (not (instance? Instant foreign)) fallback

      (.isAfter ^Instant foreign (.plus ^Instant n future-skew-tolerance))
      (do (binding [*out* *err*]
            (println (str "warning: claimed time " foreign " is ahead of this"
                          " clock — signing " n " instead")))
          n)

      :else foreign)))

(defn process-exit!
  "The one true process boundary: really terminate. Bound as the default
  *exit-fn* for the binary entry point. *out* and *err* are flushed
  first: System/exit does not flush them on the JVM or in the native
  binary, so a report written with `print` rather than `println` would
  vanish with exit 0."
  [code]
  (flush)
  (binding [*out* *err*] (flush))
  (System/exit code))

(def ^:dynamic *exit-fn*
  "How a command terminates. The binary leaves this as process-exit!;
  the in-process runner (run-argv) binds a throw, so one embedded call —
  an MCP tool, a test — can never take the host process down. Commands
  call (exit! code); only process-exit! calls System/exit."
  process-exit!)

(defn exit!
  "End the command with `code` through *exit-fn*, which the binary and the in-process runner bind differently."
  [code] (*exit-fn* code))

(defn die
  "Print `msg` to stderr and exit 1."
  [& msg]
  (binding [*out* *err*] (apply println msg))
  (exit! 1))

(defn delete-tree!
  "Remove `f` and everything below it. A symbolic link anywhere in the
  tree is removed, never followed, so a link planted in a store or an
  unpacked archive cannot point this at anything else. Throws a
  briko.fs refusal when an entry cannot be removed."
  [f]
  (bfs/delete-tree! f)
  nil)

(defn delete-tree-quietly!
  "`delete-tree!` for cleanup on a path that is already failing: an
  entry that cannot be removed is left, so the error being handled stays
  the one reported."
  [f]
  (try (delete-tree! f)
       (catch clojure.lang.ExceptionInfo e
         (when-not (bfs/refusal? e) (throw e)))))

(defn call-with-temp-dir
  "(f dir) with a fresh directory only this user can enter, named after
  `prefix`, and removed once f returns or throws. die ends the process,
  which skips finally, so briko.exit's shutdown hook removes the
  directory on that path."
  [prefix f]
  (bfs/with-private-temp-dir {:prefix prefix} (fn [dir] (f (io/file dir)))))



(defn process-file
  "The named definition's file. Built by string concatenation, not
  io/file parenting — a path-shaped name (absolute, slashed) must yield
  a file that merely does not exist, so the caller's 'no process named'
  die fires instead of an IllegalArgumentException."
  ^File [name]
  (io/file (str (root) File/separator "processes" File/separator name ".edn")))

(defn by-hash-file
  "The archive file of the definition whose content hash is `hash`."
  ^File [hash] (io/file (root) "processes" "by-hash" (str hash ".edn")))

(defn git-tracked?
  "Is `dir` inside a git work tree? Governs whether a destructive op can
  honestly promise git recovery. briko.git asks git through the
  briko.process Runner `runner`, the local one when nil. A git that
  cannot answer (none installed, a repository of another owner, a
  timeout) answers false, so recovery is promised only when git
  confirmed it."
  ([dir] (git-tracked? dir nil))
  ([dir runner]
   (try
     (git/work-tree? (str dir) (cond-> {} runner (assoc :runner runner)))
     (catch Exception _ false))))

(defn archive-process!
  "Store the definition content-addressed (processes/by-hash/<hash>.edn,
  canonical bytes — sha256sum(file) = filename, the ADR 0007 pattern),
  so a ticket's pinned hash resolves even after the named file moves on
  (ADR 0002: reproducibility over freshness)."
  [proc]
  (let [hash (process/process-hash proc)
        f (by-hash-file hash)]
    (when-not (.exists f)
      (io/make-parents f)
      (spit f (canonical/emit proc)))
    hash))

(defn available-processes
  "The names of the process definitions in the store's processes directory, test files left out, sorted."
  []
  (sort (keep #(second (re-matches #"(.+)\.edn" (.getName ^File %)))
              (filter #(not (str/ends-with? (.getName ^File %) ".tests.edn"))
                      (.listFiles (io/file (root) "processes"))))))

(defn named-process
  "The definition processes/<name>.edn holds, or the built-in one for a
  `track` the store has no file of. Writes nothing. Throws ex-info
  {:reason :process/missing} when there is none, so a caller deriving
  many tickets isolates the one whose definition is gone instead of
  exiting for all of them."
  [name]
  (let [f (process-file name)]
    (cond
      (.exists f) (read-edn-file f)
      (= "track" name) templates/track-process
      :else (throw (ex-info (str "no process named '" name "' (looked for " f ")")
                            {:reason :process/missing :process name})))))

(defn read-named-process
  "`named-process` for a command that works with the store's definitions:
  the built-in `track` is written to processes/track.edn first when the
  store has none, so the store stays self-contained and hand-editable."
  [name]
  (let [f (process-file name)]
    (when (and (= "track" name) (not (.exists f)))
      (io/make-parents f)
      (spit f (bedn/write-pretty templates/track-process {:width 72})))
    (named-process name)))

(defn- or-die-missing
  "What `read-process` answers for the process `name`; dies with the available
  names when there is no such process."
  [read-process name]
  (try (read-process name)
       (catch clojure.lang.ExceptionInfo e
         (if (= :process/missing (:reason (ex-data e)))
           (die (str (ex-message e) "\n"
                     (if-let [ps (seq (available-processes))]
                       (str "available: " (str/join ", " ps)
                            "\nor `tik author` to create one")
                       "none exist yet — `tik author` writes your first one")))
           (throw e)))))

(defn load-process
  "The definition named `name`; dies with the available names when none is given or it cannot be read."
  [name]
  (when-not name
    (die (str "usage: tik new <process> [--title T]\n"
              (if-let [ps (seq (available-processes))]
                (str "available processes: " (str/join ", " ps))
                "no processes yet — `tik author` writes your first one"))))
  (or-die-missing read-named-process name))

(defn process-name
  "The process name a ticket's state references, as a string. The event
  body is an unconstrained map (:map-of :any :any), so a hash-valid
  create event can carry a non-name :ticket/process — reject it as a
  clean derivation error (ex-info, rendered as a message) rather than
  let `name` cast-crash a single-ticket lens. `ls`/`next` already
  isolate a raising derivation per ticket; this keeps status/explain/
  whatif from surfacing it as an 'unexpected error'."
  [state]
  (let [p (:process state)]
    (if (or (keyword? p) (string? p) (symbol? p))
      (name p)
      (throw (ex-info (str "ticket's process is not a name: " (pr-str p))
                      {:reason :ticket/bad-process :process p})))))

(defn current-definition
  "The process definition named by the ticket `state`, as it stands in
  processes/ now (the definition a probe is looked up in, not the one the
  ticket pins), or nil when the file is gone."
  [state]
  (let [f (process-file (process-name state))]
    (when (.exists f) (read-edn-file f))))

(defn load-pinned-process
  "The definition a ticket derives under: its pinned hash from the
  archive when present, else the named file (with a warning when that
  file no longer matches the pin — an unmigrated ticket after the
  named definition moved on). The role register's definition is tik's own
  and no file of the store stands for it."
  [state]
  (let [hash (:process-hash state)
        archived (some-> hash by-hash-file)]
    (cond
      (= register/definition-hash hash) register/definition
      (and archived (.exists ^File archived)) (read-edn-file archived)
      :else
      (let [proc (read-named-process (process-name state))]
        (when (and hash (not= hash (process/process-hash proc)))
          (binding [*out* *err*]
            (println "warning: pinned definition" hash
                     "not in processes/by-hash/ and the named file has"
                     "moved on — deriving under the file's current"
                     "version")))
        proc))))

(defn blob-dir
  "The directory holding ticket `id`'s blobs under store root `r`, for
  `backend` (:file or :sqlite; by default the one the store's shape
  says). A file store keeps them in the ticket's own tree,
  tickets/<id>/blobs/. A SQLite store keeps them in blobs/<id>/ beside
  tik.db: a tickets/ directory there would make the store's shape
  ambiguous (see db-path) and refuse every later command."
  (^File [id] (blob-dir (root) id))
  (^File [r id] (blob-dir r (if (.isFile (io/file r "tik.db")) :sqlite :file) id))
  (^File [r backend id]
   (case backend
     :sqlite (io/file r "blobs" (str id))
     :file (io/file r "tickets" (str id) "blobs"))))

(defn db-path
  "The SQLite db when THIS store is sqlite-backed — DERIVED from the
  store's own shape (ADR 0020), never an ambient override: a `tik.db`
  beside the store root means SQLite, its absence means the file/git
  store. Each store thus describes its own backend, so working in one
  store never reroutes another. nil for a file store."
  []
  (let [r (root)
        db (io/file r "tik.db")]
    (when (.isFile db)
      (when (.isDirectory (io/file r "tickets"))
        (die (str "ambiguous store at " r ": both tik.db and tickets/ are"
                  " present — a backend migration left both; remove the stale"
                  " one (the file store's tickets/ or the SQLite tik.db)")))
      (str db))))

(defn replica?
  "Whether the store root is a replica of a remote store: it holds a
  remote.edn (ADR 0050 part 1)."
  []
  (.isFile (io/file (root) "remote.edn")))

(defn the-store
  "The store backing THIS root: a SQLite single-file store when the root
  holds a tik.db (ADR 0020), a replica's file store with its outbox when
  it holds a remote.edn (tik.replica-store), else the file/git store.
  Blobs and the actors registry stay filesystem-side under the root
  either way."
  []
  (if-let [db (db-path)]
    (sqlite/existing-store db)
    (let [r (root)
          fs (fstore/file-store r)]
      (if (.isFile (io/file r "remote.edn"))
        (replica/replica-store r fs)
        fs))))

(defn signing-key
  "The key file a write signs with: --key, else TIK_KEY, else the :key of
  the remote store the registry names for this invocation (a :url entry;
  a store on disk takes its key from --key or TIK_KEY only). Inside a store
  context of a multi-store backend it is that store's key and nothing
  else: a --key naming another file is refused, so no argument can make
  one store's event carry another store's signature."
  [opts]
  (let [bound (when context/*store* (context/env "TIK_KEY"))
        given (:key opts)]
    (when (and context/*store* (some? given) (not= (str given) (str bound)))
      (die (str "store " (:name context/*store*) " signs only with its own key;"
                " --key is refused here")))
    (let [k (if context/*store* bound (or given (context/env "TIK_KEY")))]
      (cond
        (not (str/blank? k)) k
        context/*store* nil
        :else (registry/remote-key (registry/named-entry))))))

(defn signature-name
  "The name of the sidecar `key` signs `target-id` with: <target-id>.<kind>.<fpr>."
  [key target-id kind]
  (str target-id "." kind "." (sign/fingerprint (sign/pubkey key))))

(defn put-signature!
  "Sign `bytes` and store the detached sidecar through the backend seam —
  a file beside the event, or a table row, the store's choice (ADR 0007).
  `kind` is \"sig\" (authorship) or \"witness\" (observation); the sidecar
  name is <target-id>.<kind>.<fpr>. Returns the name."
  [s key ticket-id target-id kind sig-namespace ^bytes bytes]
  (let [name (signature-name key target-id kind)]
    (store/put-sidecar! s ticket-id name
                        (sign/sign-bytes key bytes sig-namespace))
    name))

(defn sidecar-names-for
  "Sidecar names of one `kind` (\"sig\"/\"witness\") for `target-id`."
  [s ticket-id target-id kind]
  (verify/sidecar-names-for s ticket-id target-id kind))

(defn signed-event-ids
  "The set of event ids in a ticket that carry ≥1 authorship signature, a
  composite `.csig.` or an SSHSIG `.sig.` sidecar, computed once from the
  sidecar names, so an unsigned check is O(events)."
  [s ticket-id]
  (let [names (store/sidecar-names s ticket-id)]
    (into (event-signature/event-ids names)
          (keep #(when-let [i (str/index-of % ".sig.")] (subs % 0 i)))
          names)))

(declare credit-context)

(defn vouched-event-ids
  "The set of event ids among the events `evs` of a ticket that somebody
  vouched for: those that carry an authorship signature
  (`signed-event-ids`) and those a trusted manifest delegation of their
  own actor names by digest (ADR 0068), which carry none of their own."
  [s ticket-id evs]
  (let [signed (signed-event-ids s ticket-id)
        index (delay (credit/manifests (credit-context s)))]
    (into signed
          (comp (remove #(contains? signed (:event/id %)))
                (filter #(= :fact/assert (:event/type %)))
                (filter #(delegation-trust/credit-bytes
                          @index % (store/event-bytes s ticket-id (:event/id %))))
                (map :event/id))
          evs)))

(defn pq-signing-key
  "The ML-DSA-65 key file TIK_PQ_KEY names (ADR 0036 point 5). `opts` is
  taken for symmetry with `signing-key`; there is no flag for it."
  [_opts]
  (let [k (context/env "TIK_PQ_KEY")]
    (when-not (str/blank? k) k)))

(defn pq-sidecar
  "The post-quantum sidecar for `event-bytes` signed with the key file
  `key-path` (ADR 0036): {:name :signature}. Dies, before anything is
  stored, when the key does not load or pq-signers grants no key under
  `actor` that verifies the signature — a sidecar no verifier would credit
  is a write the author did not intend."
  [key-path actor event-id ^bytes event-bytes]
  (let [private-key (try (pqsig/read-private-key (slurp key-path))
                         (catch Exception e
                           (die (str "TIK_PQ_KEY " key-path ": " (ex-message e)))))
        signature (pqsig/sign-event private-key event-bytes)
        registry-file (io/file (root) "pq-signers")
        registry (when (.exists registry-file)
                   (try (pqsig/parse-registry (slurp registry-file))
                        (catch clojure.lang.ExceptionInfo e (die (ex-message e)))))
        entry (pqsig/signer-entry registry actor signature event-bytes)]
    (when-not entry
      (die (str "TIK_PQ_KEY is not a key pq-signers grants " actor
                (when-not (.exists registry-file) " (the store has no pq-signers file)")
                " — add its public key: " actor " namespaces=\"tik-*\" ml-dsa-65 <base64 DER>")))
    {:name (str event-id ".pqsig." (:fpr entry)) :signature signature}))

(defn signature-policy
  "The store's signatures.edn, parsed (ADR 0036 point 4), or nil."
  []
  (verify/store-policy (root)))

(defn- check-signature-policy!
  "Dies, before anything is stored, when the store's signature policy
  requires a signature this write would not carry: an event the policy
  rejects is a write the author did not intend, and a log never deletes."
  [event opts]
  (when-let [policy (signature-policy)]
    (when-let [why (sigpolicy/malformed policy)]
      (die (str why " - fix signatures.edn before writing")))
    (let [need (sigpolicy/required policy (:event/at event))]
      (when (and (need :ssh-ed25519) (not (signing-key opts)))
        (die "signatures.edn requires an ssh-ed25519 signature: pass --key or set TIK_KEY"))
      (when (and (need :ml-dsa-65) (not (pq-signing-key opts)))
        (die (str "signatures.edn requires an ml-dsa-65 signature from " (:from policy)
                  " on: set TIK_PQ_KEY"))))))

(declare check-pin-policy! admission-trust)

(defn admit-write!
  "Judge the event `event` (its stored bytes `bytes`) with the signature
  sidecars `sidecars` ({:name :signature}) that a write to the store `s`
  is about to add, by the admission gate's steps 1 to 3: the steps every
  replica of the store runs on what it pulls. Throws an ex-info with
  :reason :admission/refused naming the step when the gate refuses, so
  nothing is stored that a replica would refuse; a bridge's handler for
  one item reports it and goes on with the next. The one refusal that
  does not stop a write is of its own composite signature by a key the
  store's `actors` does not register: whether a writer's key is
  registered is the store's trust configuration, which `tik verify`
  reports, and a writer registers it with `tik actor add`."
  [s event ^bytes bytes sidecars]
  (let [t (:event/ticket event)
        r (admit/admit {:root (root) :store s
                        :trust (admission-trust s)
                        :store-only true :policy-signatures false
                        :own-write? true}
                       {:events [{:ticket t :id (:event/id event) :bytes bytes}]
                        :sidecars (mapv (fn [{n :name b :signature}] {:ticket t :name n :bytes b})
                                        sidecars)})]
    (when-let [{:keys [step reason detail id name]}
               (first (remove #(and (:name %) (= :unregistered (:key %))) (admit/refused r)))]
      (throw (ex-info (str "the admission gate refused " (or id name) " of ticket " t
                           " at step " step " (" reason "): " detail
                           "; nothing was written")
                      {:reason :admission/refused :refusal reason :ticket (str t)
                       :step step})))))

(defn event-signature
  "The composite signature of `event`, whose stored bytes are `bytes`,
  made with the key --key or TIK_KEY names (ADR 0055 point 3):
  {:name :signature …}. Dies, before anything is stored, when no key is
  named, when the file holds no composite key (an OpenSSH key included)
  or others may read it, and when signing fails."
  [event ^bytes bytes opts]
  (let [k (or (signing-key opts)
              (die (str "no signing key: every event is signed with a composite key;"
                        " make one with `tik key generate <file>` and name it with"
                        " TIK_KEY or --key - nothing was written")))]
    (try (event-signature/signed k (:event/id event) bytes)
         (catch clojure.lang.ExceptionInfo e
           (die (str (ex-message e) " - nothing was written"))))))

(defn append!*
  "Sign the event's stored bytes with the composite key (--key or
  TIK_KEY), judge the event with its signatures by the admission gate's
  steps 1 to 3 (`admit-write!`), then store the event and its
  signatures: authorship travels with the write (ADR 0010, ADR 0055),
  and a store never holds an event a replica of it refuses. Everything
  that can refuse runs first, so a refused write stores nothing: a
  missing or unusable key, a failed signature, the ML-DSA-65 sidecar of
  TIK_PQ_KEY that the store would not credit, a write signatures.edn
  would reject, one pinning a definition definitions.edn does not admit
  (ADR 0054), and one the gate refuses. A store refuses a sidecar whose
  event it does not hold, so the event is stored first and its
  signatures right after it. An event the store already holds is left as
  it is: a composite signature is randomized, so signing it again would
  only make a second signature under the name the first one holds.

  `signatures` ([{:name :signature}]) are the ones the caller already made
  over the stored bytes, the composite one by the event's actor first, for
  an event several keys sign; they replace the one made here."
  ([s event opts] (append!* s event opts nil))
  ([s event opts signatures]
  (check-signature-policy! event opts)
  (check-pin-policy! event opts)
  (when-not (store/has-event? s (:event/ticket event) (:event/id event))
    (let [t (:event/ticket event)
          bytes (.getBytes (canonical/emit (dissoc event :event/id)) "UTF-8")
          signatures (or (seq signatures) [(event-signature event bytes opts)])
          pq (when-let [k (pq-signing-key opts)]
               (pq-sidecar k (:event/actor event) (:event/id event) bytes))
          sidecars (filterv some? (concat (map #(select-keys % [:name :signature]) signatures) [pq]))]
      (admit-write! s event bytes sidecars)
      ;; a replica's outbox names the signatures before the event, so a
      ;; push from another process holds the event back until they are stored
      (doseq [{n :name} sidecars]
        (replica/expect-sidecar! s t n))
      (store/append! s event)
      (doseq [{n :name b :signature} sidecars]
        (store/put-sidecar! s t n b))
      (membership/forget! t)))
  event))

(defn check-covered!
  "Dies when `event`, a write that will carry no signature of its own
  because a manifest delegation names its digest (ADR 0068), is one the
  store does not take that way: signatures.edn requires a per-event
  signature at the event's instant, or does not read, or definitions.edn
  does not admit the definition the event pins."
  [event]
  (when-let [policy (signature-policy)]
    (when-let [why (sigpolicy/malformed policy)]
      (die (str why " - fix signatures.edn before writing")))
    (when-let [need (seq (sigpolicy/required policy (:event/at event)))]
      (die (str "signatures.edn requires a " (str/join " and " (map name (sort need)))
                " signature on every event, and an event a delegation names by digest"
                " carries none: review without --batch - nothing was written"))))
  (check-pin-policy! event {}))

(defn append-covered!*
  "Store `event` without a signature of its own, for a caller that already
  stored a manifest delegation of the event's actor naming its digest
  (ADR 0068). `check-covered!` and the admission gate's steps 1 to 3 run
  first, so a refused write stores nothing. It reads no key. An event the
  store already holds is left as it is."
  [s event]
  (check-covered! event)
  (when-not (store/has-event? s (:event/ticket event) (:event/id event))
    (admit-write! s event (.getBytes (canonical/emit (dissoc event :event/id)) "UTF-8") [])
    (store/append! s event))
  event)

(defn matching-ticket-ids
  "Stringified ticket ids whose text starts with `prefix`. A missing or
  blank prefix matches nothing: every id starts with the empty string,
  and an omitted argument must not select the store's only ticket."
  [s prefix]
  (if (str/blank? (str prefix))
    []
    (mapv str (store/ticket-ids-with-prefix s (str prefix)))))

(defn resolve-id
  "The ticket id `ticket-str` names in store `s`, a full id or a unique prefix; dies on none or several."
  [s ticket-str]
  (when (str/blank? (str ticket-str))
    (die "which ticket? give its id or a unique prefix — `tik ls` lists open tickets"))
  (let [hits (matching-ticket-ids s ticket-str)]
    (case (count hits)
      1 (java.util.UUID/fromString (first hits))
      0 (die (str "no ticket starting with '" ticket-str
                  "' — `tik ls` lists open tickets, `tik ls --all` everything"))
      (die (str "'" ticket-str "' matches " (count hits)
                " tickets — add more characters:\n  "
                (str/join "\n  " (sort hits)))))))


(def ^:dynamic *anchor-pin*
  "The migration anchor digest a caller pins for a root no stores.edn
  entry names, such as direct mode's private check store, or nil for no
  pin; ::from-registry reads the entry of the bound root."
  ::from-registry)

(defn anchor-pin
  "The migration anchor digest this reader pins (ADR 0055 point 9):
  `*anchor-pin*` when a caller bound it, else :anchor in the entry of the
  host's stores.edn that names this store, or nil. A registry that does
  not read is refused rather than read as no pin."
  []
  (if (not= ::from-registry *anchor-pin*)
    *anchor-pin*
    (try (some-> (registry/entry-for-root (registry/read-registry) (root)) :anchor)
         (catch clojure.lang.ExceptionInfo e (die (ex-message e))))))

(def ^:dynamic *register-pin*
  "The role register's roots a caller pins for a root no stores.edn entry
  names, such as direct mode's private check store, or nil for no pin;
  ::from-registry reads the entry of the bound root."
  ::from-registry)

(defn register-pin
  "The root fingerprints of the role register this reader pins (ADR 0039):
  `*register-pin*` when a caller bound it, else :register-root in the
  entry of the host's stores.edn that names this store, or nil."
  []
  (if (not= ::from-registry *register-pin*)
    *register-pin*
    (try (some-> (registry/entry-for-root (registry/read-registry) (root)) :register-root)
         (catch clojure.lang.ExceptionInfo e (die (ex-message e))))))

(defn- source-opts
  "What tik.role-source/resolve takes for the bound store."
  []
  {:root (root) :pin (register-pin) :now now})

(defn role-source
  "Where role membership comes from in this store (tik.role-source/resolve),
  now or at the instant `:at` of `opts`, which may also carry :cache?.
  Dies on a source that is refused."
  ([] (role-source nil))
  ([opts]
   (try (membership/resolve (the-store) (merge (source-opts) opts))
        (catch clojure.lang.ExceptionInfo e
          (if (membership/refusal? e) (die (ex-message e)) (throw e))))))

(defn role-token
  "The identity of the store's role source, for the key of a cache."
  []
  (membership/token (the-store) (source-opts)))

(defn- ticket-roles
  "`roles-for` as {:roles :registry?}, where :registry? says that the
  answer rests on the identity registry."
  [proc source {s :store :keys [id events credit]}]
  (let [registry? (volatile! false)
        vouched (fn [humans]
                  ;; a fact no guard asks about would only tie the answer
                  ;; to the identity registry, and with it out of the cache
                  (let [asked (membership/human-paths proc)
                        facts (filterv #(contains? asked (get-in % [:event/body :fact/path])) events)
                        a (credit/authenticated (or credit (credit-context s)) s id facts humans)]
                    (when (:registry? a) (vreset! registry? true))
                    (:events a)))
        roles (membership/roles-for source (:process/roles proc {}) (if s vouched (constantly #{})))]
    {:roles roles :registry? @registry?}))

(defn roles-for
  "The roles a derivation of the definition `proc` runs with under the role
  source `source`, this store's now by default. `ticket` is the ticket
  being derived, {:store :id :events} with its credited events and, under
  :credit, the credit context to judge with when it is not the store's:
  under a role register only what a pinned key of a human vouches for
  counts in a role the definition reserves for humans, so a derivation
  that names no ticket counts nothing there."
  ([proc] (roles-for proc (role-source)))
  ([proc source] (roles-for proc source nil))
  ([proc source ticket] (:roles (ticket-roles proc source ticket))))

(declare registry-events)

(defn credit-context
  "What derivation in store `s` credits, as tik.credit/context."
  [s]
  (credit/context s (root) {:pin (anchor-pin) :registry-events #(registry-events s)
                            :register #(membership/resolve s (source-opts))}))

(defn credit-ticket
  "The events `evs` of ticket `id` split by what the store credits
  (tik.credit/judge)."
  [s id evs]
  (credit/judge (credit-context s) s id evs))

(defn credited-events
  "The events of ticket `id` that the store credits (tik.credit), read
  now: what a derivation of the ticket reads."
  [s id]
  (:credited (credit-ticket s id (store/events s id))))

(defn print-uncredited
  "Name each event of `uncredited` (ticket-ctx) and why it contributes
  nothing to the derivation; prints nothing when there are none."
  [uncredited]
  (when (seq uncredited)
    (println (str "uncredited: " (count uncredited)
                  " event(s) stay in the log and contribute nothing:"))
    (doseq [u uncredited]
      (println (str "  " (credit/describe #(str (shash %) "…") u))))))

(defn ticket-ctx
  "One ticket's derivation inputs, plus the completeness of the log they
  came from. A replica's event set is partial between syncs by
  definition, and a derivation over a partial log is not merely
  incomplete — it is confidently WRONG in a specific way: ancestry it
  cannot see reads as concurrency, so writes that supersede each other
  in a linear history surface as :conflicted, and explain tells the
  operator to resolve a conflict that does not exist. Every lens sharing
  this opener therefore learns whether ancestors are missing, and says
  so, rather than presenting a mid-sync view with the confidence of a
  complete one.

  Derivation reads only the events the store credits (ADR 0055 point 6,
  tik.credit): :events holds them, :log every event of the ticket, and
  :uncredited each event that contributes nothing, with its reason.
  Heads and missing ancestors are read off the whole log, since a write
  names every head as its parent whatever it is credited with. A ticket
  whose create event is uncredited pins no process and derives nothing,
  which is an ex-info naming the reason. :credit-registry? is true when
  an event's credit rests on the identity registry's delegations.

  `shared` lets a long-running caller share work across tickets:
  :load-process replaces load-pinned-process (a memo over immutable
  archived definitions), and :role-source, when the key is present, is
  the role source already resolved for this request instead of resolving
  it per ticket. :at names the instant the caller evaluates at when it is
  not now, which decides the role register's answer. :credit? false derives over every event of the
  log, for the one lens that shows what a store derived before
  derivation credited only signed events (tik migrate composite)."
  ([s id] (ticket-ctx s id {}))
  ([s id shared]
  (let [log (store/events s id)
        {:keys [credited uncredited registry?]} (if (false? (:credit? shared))
                                                  {:credited log}
                                                  (credit-ticket s id log))
        _ (when-let [u (and (seq log)
                            (not-any? #(= :ticket/create (:event/type %)) credited)
                            (first (filter #(= :ticket/create (:type %)) uncredited)))]
            ;; the refusal of the role source is the reason, so it is what
            ;; the command reports
            (when (= :register/refused (:reason u)) (role-source))
            (throw (ex-info (str "ticket " id " derives nothing: its create event "
                                 (credit/describe #(str (shash %) "…") u))
                            {:reason :credit/create-uncredited :ticket id :uncredited uncredited})))
        evs credited
        state (red/ticket-state evs)
        proc ((:load-process shared load-pinned-process) state)
        ;; who is in a role is store state, not a rule of the pinned
        ;; definition (tik.role-source)
        {roles :roles vouched-by-registry? :registry?}
        (ticket-roles proc
                      (if (contains? shared :role-source)
                        (:role-source shared)
                        (role-source (select-keys shared [:at])))
                      {:store s :id id :events evs})
        absent (dag/missing-parents log)]
    (when (seq absent)
      (binding [*out* *err*]
        (println (str "warning: ticket " id " derives over an INCOMPLETE log — "
                      (count absent) " referenced ancestor(s) absent."
                      " Facts may read :conflicted that a complete log"
                      " resolves; sync before trusting this view."))))
    (cond-> {:events evs :state state :process proc
             :roles roles
             :heads (dag/heads log)
             :log log}
      (seq uncredited) (assoc :uncredited uncredited)
      (or registry? vouched-by-registry?) (assoc :credit-registry? true)
      (seq absent) (assoc :missing-parents (vec (sort absent)))))))

(def ^:dynamic *registry-events*
  "A delay holding one run's identity-registry tickets, as
  `tik.verify/registry-tickets` returns them. The verify ladder runs per
  ticket, so a whole-store audit binds this once and the rung-2 lookup
  costs one scan instead of one per ticket. Left unbound, every call
  recomputes — which is what a single-ticket command wants, since it must
  not read a trust base some earlier command cached."
  nil)

(def ^:dynamic *registry-reader*
  "A function of a store that answers what `tik.verify/registry-tickets`
  answers for it at that moment, or nil for that scan itself. A server
  binds the reader that remembers which tickets are plain
  (tik.registry-memory), so a request that needs the registry reads no
  event of those."
  nil)

(defn registry-ticket-ids
  "Ticket ids pinned to the identity-registry process, read now."
  [s]
  (mapv first (verify/registry-tickets s)))

(defn registry-tickets
  "This run's identity-registry tickets as [id events] pairs, computed
  once when a caller has bound `*registry-events*`, and otherwise read
  through `*registry-reader*`."
  [s]
  (cond
    *registry-events* @*registry-events*
    *registry-reader* (*registry-reader* s)
    :else (verify/registry-tickets s)))

(defn registry-events
  "This run's registry events, computed once when a caller has bound
  `*registry-events*`."
  [s]
  (into [] (mapcat second) (registry-tickets s)))

(defn with-registry-events
  "Run `f` with the store's registry tickets read at most once."
  [s f]
  (binding [*registry-events* (delay (verify/registry-tickets s))] (f)))

(defn admission-trust
  "A delay of what the admission gate judges signatures against in store
  `s` (tik.verify/trust). The identity registry is read at most once, and
  only when a verdict needs more than `actors`."
  [s]
  (delay (verify/trust (root) s (delay (registry-events s)))))

(defn admission-ctx
  "What the admission gate (tik.admit) reads about this store, for the
  actor `--as` names: shared by `tik import --verify`, `tik submit`, a
  remote's outbox and tik-server's sync API. The signatures and the
  credit of stored events are judged against one reading of the identity
  registry, made when the first of them needs it, so nothing an earlier
  write read decides this one."
  [opts]
  (let [s (the-store)
        trust (admission-trust s)]
    {:root (root) :store s
     :trust trust
     :anchors (delay (credit/anchors (credit-context s)))
     :actor (:as opts)
     :load-process load-pinned-process
     :roles-for #(roles-for %1 (role-source) (assoc %2 :store s))
     :register-used #(:ticket (role-source))
     :credit (fn [st tid evs]
               (:credited (credit/judge (credit/with-registry (credit-context st)
                                                              #(verify/registry-view @trust))
                                        st tid evs)))
     :now now}))

(defn display-title
  "The title a lens shows: a [:title] fact supersedes the created
  title — creation is immutable, names are corrections like any other
  fact. The create event keeps the original forever."
  [state]
  (or (red/fact-value state [:title]) (:title state)))

(defn load-ticket
  "Resolve a user-supplied ticket reference and derive its context in
  one step — the opener nearly every single-ticket command shares.
  Returns ticket-ctx, which takes `shared`, plus :id."
  ([s ref] (load-ticket s ref {}))
  ([s ref shared]
   (let [id (resolve-id s ref)]
     (assoc (ticket-ctx s id shared) :id id))))

(def ^:dynamic *skipped*
  "An atom a listing binds to collect the tickets it leaves out, as
  [{:id :message}], so a server can name them to a client that cannot
  see its stderr. Unbound, a skipped ticket is only printed."
  nil)

(defn skipping!
  "Name on stderr a ticket a whole-store lens leaves out, and why, and
  record it in `*skipped*` when a listing collects them."
  [id message]
  (when *skipped* (swap! *skipped* conj {:id id :message (str message)}))
  (binding [*out* *err*]
    (println (str "skipping " (sid id) ": " message))))

(defn all-ticket-ctx
  "Every ticket's context (ticket-ctx plus :id), lazily — the opener of
  every whole-store lens (roles, plan, board, report, work, selectors).
  ISOLATES a ticket whose log cannot derive: it is skipped and named on
  stderr, never taking a whole-store view down. This is the one-poisoned-
  ticket-never-hides-the-healthy invariant, shared by every consumer
  instead of re-implemented (or forgotten) per command. Cache-gated
  loops (cmd-next) that avoid the full fold on purpose do NOT use this.
  With `ids`, only those tickets, in that order."
  ([s] (all-ticket-ctx s (store/ticket-ids s)))
  ([s ids]
   (let [source (delay (role-source))]
     (keep (fn [id]
             (try (assoc (ticket-ctx s id {:role-source @source}) :id id :store s)
                  (catch clojure.lang.ExceptionInfo e
                    (skipping! id (ex-message e))
                    nil)))
           ids))))

(def cache-state
  "The derived-row cache of every store this process has read, by store
  root: {root {:entries {} :dirty? bool}}. Keyed by root because one
  process may serve several stores (the notifier, a multi-store backend),
  and one store's rows, titles included, must never be served from or
  flushed into another store's cache file."
  (atom {}))

(defn- cache-key
  "The derivation cache's key for the current store: its root."
  [] (str (root)))

(defn cache-file
  "The store's derivation cache file."
  ^File [] (io/file (root) ".derived-cache.json"))

;; JSON, not EDN, purely for parse speed: reading a 10k-entry EDN
;; cache cost 0.8s — more than the folds it saved. Keywords ride as
;; \":kw\" strings and round-trip on load; the cache stays disposable,
;; so a decode surprise is a miss, never an error.
(defn cache-encode
  "`x` with its keywords written as \":kw\" strings, for the JSON derivation cache."
  [x]
  (cond
    (keyword? x) (str x)
    (map? x) (into {} (map (fn [[k v]] [(cache-encode k)
                                        (cache-encode v)]) x))
    (or (sequential? x) (set? x)) (mapv cache-encode x)
    :else x))

(defn cache-decode
  "The inverse of cache-encode: \":kw\" strings read back as keywords."
  [x]
  (cond
    (and (string? x) (str/starts-with? x ":")) (keyword (subs x 1))
    (map? x) (into {} (map (fn [[k v]] [(cache-decode k)
                                        (cache-decode v)]) x))
    (sequential? x) (mapv cache-decode x)
    :else x))

(def ^:private max-cache-bytes
  "The largest cache file read; a larger one is a miss. The metio store's
  cache held 860 entries in 920765 bytes on 2026-11-28 (about 1.1 KB an
  entry), so 64 MiB holds about 60000 tickets."
  (* 64 1024 1024))

;; The cache stays on cheshire rather than briko.json, whose cost on it
;; is outside a 2x budget. On a copy of the metio store's 930746-byte
;; cache (870 entries, briko b021a21, medians of 100 to 200 runs),
;; briko.json took 5.7 to 7.0 ms to parse and 11 to 18 ms to write on
;; the JVM (cheshire 3.2 to 3.3 and 4.4 to 6.2 ms, so 1.7 to 2.2x and 2.2
;; to 2.9x), and 23 to 31 ms and 21 to 28 ms under babashka (cheshire 6.1
;; to 8.3 and 9.8 to 14 ms, so 3.8x and 2.0 to 2.4x). The file is ours and
;; disposable: whatever it holds is read as a derivation shortcut, so a
;; stricter parser would refuse nothing a writer of the store directory
;; could not get past anyway, while the size bound keeps a huge file from
;; exhausting memory.
(defn- read-cache-file
  "The entries of this store's cache file; a missing, oversized or corrupt
  file is a miss, never an error."
  []
  (or (try
        (when (and (.isFile (cache-file)) (<= (.length (cache-file)) max-cache-bytes))
          (let [parse (requiring-resolve 'cheshire.core/parse-string)]
            (into {}
                  (map (fn [[id v]] [id (cache-decode v)]))
                  (parse (slurp (cache-file))))))
        (catch Exception _ nil))
      {}))

(def ^:private cache-entry-reader
  "tik.cache-row/read-entries where Jackson's streaming parser is on hand
  (the JVM and the native binary); nil under babashka, which carries
  cheshire without Jackson's classes."
  (delay (try (requiring-resolve 'tik.cache-row/read-entries)
              (catch Exception _ nil))))

(def ^:dynamic *cache-rows*
  "The derivation cache entries one command read together for the tickets
  it is about to show, as {:ids #{id} :entries {id entry}} with ids as
  strings; nil outside call-with-cache-rows. It is bound for the extent of
  that one command, so a long-running process (the MCP server, tik-server serve)
  never answers a later command from an earlier command's reading."
  nil)

(defn- read-cache-rows
  "The decoded cache entries of tickets `ids` (strings), read in one pass
  over the cache file, by id; an id without an entry is absent. nil when
  they cannot be read without parsing the whole file."
  [ids]
  (when-let [read-entries @cache-entry-reader]
    (try
      (when (and (.isFile (cache-file)) (<= (.length (cache-file)) max-cache-bytes))
        (update-vals (read-entries (cache-file) ids) cache-decode))
      (catch Exception _ nil))))

(defn- cache-row
  "The derivation cache entry of ticket `id` in the current store, read
  alone while the cache is not loaded: parsing every entry of a store's
  cache costs more than deriving the handful of tickets a single-ticket
  lens shows. An id among those call-with-cache-rows read is answered
  from that reading. nil when the entry is absent or cannot be read
  alone; the caller then reads the whole cache, as every lookup did
  before."
  [id]
  (let [id (str id)]
    (if-let [loaded (get @cache-state (cache-key))]
      (get (:entries loaded) id)
      (if (contains? (:ids *cache-rows*) id)
        (get (:entries *cache-rows*) id)
        (get (read-cache-rows [id]) id)))))

(defn call-with-cache-rows
  "Calls `f` with the derivation cache entries of tickets `ids` read in one
  pass over the cache file, for a command that looks up tickets alone:
  each lookup otherwise costs a scan of the whole file, and a command may
  look up the same ticket more than once (status asks a dependency both
  whether it is settled and how to show it). Inside a reading that
  already holds every one of `ids`, `f` reads from it. A loaded cache, no
  ids, or a file that cannot be read in one pass leave `f` to read as it
  would alone."
  [ids f]
  (let [ids (into #{} (map str) ids)]
    (if (and *cache-rows* (every? (:ids *cache-rows*) ids))
      (f)
      (if-let [entries (when (and (seq ids)
                                  (not (get @cache-state (cache-key))))
                         (read-cache-rows ids))]
        (binding [*cache-rows* {:ids ids :entries entries}]
          (f))
        (f)))))

(defn cache-entries
  "The derivation cache entries of the current store, read from its cache file on first use."
  []
  (let [k (cache-key)]
    (:entries
     (or (get @cache-state k)
         (let [loaded {:dirty? false :entries (read-cache-file)}]
           (get (swap! cache-state #(if (contains? % k) % (assoc % k loaded))) k))))))

(defn cache-flush!
  "Write the current store's derivation cache to its file when it changed
  since it was read, and every verdict cache that gained verdicts
  (tik.credit)."
  []
  (credit/flush!)
  (let [k (cache-key)]
    (when (get-in @cache-state [k :dirty?])
      (let [emit (requiring-resolve 'cheshire.core/generate-string)]
        (spit (cache-file) (emit (into {}
                                       (map (fn [[id v]] [id (cache-encode v)]))
                                       (get-in @cache-state [k :entries])))))
      (swap! cache-state assoc-in [k :dirty?] false))))

(defn- pack-token
  "The identity of the pack files among `files`, the listing of the
  events directory `dir`, read without opening any of them: every name
  starting with events., sorted, with its size and modification time.
  A current pack is named after the sha256 of its bytes
  (events.<hex>.pack), so a re-pack is a new name. The index keeps its
  name across re-packs and the legacy events.pack carries no hash, so
  each also contributes its size and modification time, and a legacy
  pack adds the :pack its index names."
  [^File dir files]
  (let [packs (sort-by first
                       (for [^File f files
                             :let [n (.getName f)]
                             :when (str/starts-with? n "events.")]
                         [n f]))]
    (str (str/join "\n" (for [[n ^File f] packs]
                          (str n " " (.length f) "@" (.lastModified f))))
         (when (some #(= "events.pack" (first %)) packs)
           (str "\n" (:pack (fstore/read-pack-index dir)))))))

(def cache-row-keys
  "The keys of a `compute-row` :row. event-ids-fingerprint digests them,
  so a cached row of a build whose rows hold other keys is a miss."
  [:acts-next :current :depth :describe :haystack :last-event-ms :links
   :process-id :reached :repo :settled? :title :waits-on-roles])

(defn event-ids-fingerprint
  "sha256 over the ticket's sorted file names, signature sidecars
  included, its pack files, the token of the store's role source
  (tik.role-source) and the token of
  what the store credits (tik.credit: `actors`, the anchors and the
  reader's pin) — the input identity of one ticket's
  derivation as far as one listing and one small file can tell. The
  pack files count by name, size and time (`pack-token`), so a warm
  read opens no pack index. The role source decides who counts in a
  :signed-by guard for every ticket at once, so a row derived under
  another is stale. The kernel digest of this build names the
  derivation itself, so a row another build of tik derived, such as the
  one a running server started from before an update replaced it on
  disk, is a miss (ADR 0048); the row's keys (`cache-row-keys`) say the
  same of its shape, which that digest does not cover. The definition is the other input; a
  pinned hash names it immutably, and compute-row refuses to cache a
  row whose pin fell back to the mutable named file, and one whose credit
  rests on the identity registry's delegations, which no listing here
  stamps. nil when the store
  is not file-backed (cache bypassed)."
  [id]
  (let [d (io/file (root) "tickets" (str id) "events")]
    (when (and (nil? (db-path)) (.isDirectory d))
      (let [files (.listFiles d)]
        (canonical/sha256-hex
         (str (:kernel (build-info/build-identity)) "\n"
              (pr-str cache-row-keys) "\n"
              (pack-token d files) "\n"
              (role-token) "\n"
              (:token (credit-context (the-store))) "\n"
              (str/join "\n" (sort (map #(.getName ^File %) files)))))))))

(defn guard-ops
  "The guard operators the stages of process `proc` use."
  [proc]
  (let [ops (volatile! #{})]
    (doseq [{:keys [guards]} (:process/stages proc)]
      (walk/postwalk
       #(do (when (and (vector? %) (keyword? (first %)))
              (vswap! ops conj (first %)))
            %)
       guards))
    @ops))

(def ^:dynamic *holder*
  "The directory a command run over a store it does not hold (direct
  mode, tik.direct) takes as the store holder, or nil."
  nil)

(defn store-holder
  "The directory the store sits IN: a bound *holder*, else the parent of
  a hidden .tik root, else the root itself. Context collection walks cwd
  up to here."
  ^File []
  (if *holder*
    (.getCanonicalFile (io/file (str *holder*)))
    (let [r (.getCanonicalFile (io/file (root)))]
      (if (= ".tik" (.getName r)) (.getParentFile r) r))))

(defn repo-key
  "The [:repo] value for a repository directory or name: a keyword when the
  name reads as one, the string otherwise."
  [n]
  (if (re-matches #"[a-zA-Z][a-zA-Z0-9_.-]*" n) (keyword n) n))

(declare context-facts*)

(defn repo-name?
  "Whether `name` is a plain directory name: the only shape a repository
  named for a new ticket may take, with or without a checkout of it."
  [name]
  (boolean (and (string? name) (re-matches #"[A-Za-z0-9][A-Za-z0-9_.-]*" name) (not= ".." name))))

(defn repo-dir
  "The directory of the git repository `name` directly below the store
  holder, or nil when `name` is not a plain directory name or no such
  repository exists - a named repository stands in for the working
  directory, so it must never reach outside the holder."
  ^File [name]
  (when (repo-name? name)
    (let [holder (store-holder)
          d (.getCanonicalFile (io/file holder name))]
      (when (and (= holder (.getParentFile d)) (.isDirectory (io/file d ".git")))
        d))))

(defn definition-publishers
  "The registered actors whose tik-process signature over the archived
  definition `hash` verifies (tik.verify/definition-signatures); empty
  when it is unarchived or unsigned."
  [hash]
  (admit/definition-publishers (root) hash))

(defn put-definition-signature!
  "Write `signature`, made by the key with `fingerprint`, beside the
  archived definition `hash` as <hash>.csig.<fingerprint>, unless that
  file exists: a key that already published the definition keeps the
  signature it made. Returns the sidecar File."
  ^File [hash fingerprint ^bytes signature]
  (let [dir (.getParentFile (by-hash-file hash))
        target (io/file dir (object-signature/sidecar-name hash event-signature/kind fingerprint))]
    (when-not (.exists target)
      (.mkdirs dir)
      (let [tmp (io/file dir (str "." (.getName target) ".tmp"))]
        (io/copy signature tmp)
        (java.nio.file.Files/move (.toPath tmp) (.toPath target)
                                  (into-array java.nio.file.CopyOption
                                              [java.nio.file.StandardCopyOption/ATOMIC_MOVE]))))
    target))

(defn publish-definition!
  "Sign the archived definition `hash` with the composite key in the key
  file `key` under `tik-process` (ADR 0055) and write the signature beside
  it as <hash>.csig.<fingerprint>. A key that already published the
  definition leaves its signature as it is. Returns the sidecar File.
  Dies, before anything is written, when the key does not sign."
  ^File [key hash]
  (let [f (by-hash-file hash)
        {:keys [signature fingerprint]}
        (try (object-signature/sign key object-signature/process-context
                                    (java.nio.file.Files/readAllBytes (.toPath f)))
             (catch clojure.lang.ExceptionInfo e
               (die (str "cannot publish " hash ": " (ex-message e)
                         " - nothing was written"))))]
    (put-definition-signature! hash fingerprint signature)))

(defn pin-policy
  "The store's definitions.edn, parsed (ADR 0054), or nil."
  []
  (admit/pin-policy (root)))

(defn registers-actors?
  "Whether the store's actors file registers anybody: a line that is
  neither blank nor a comment. Publication is a signature by a registered
  actor, so a store without one can publish nothing."
  []
  (admit/registers-actors? (root)))

(defn pin-refusal
  "Why `actor-name` may not pin the definition `hash` in this store, as
  {:reason kw :message text}, or nil when it may. `opts` carrying
  :published-only raises the store's requirement to
  :published-by-another for this write. `opts` carrying :archived, the
  set of definition hashes a server holds, refuses any other hash: a
  write bound for that server would pin a definition it cannot derive
  under, whatever its policy asks."
  [hash actor-name {:keys [archived published-only]}]
  (if (and (set? archived) (not (contains? archived hash)))
    {:reason :pin/not-served :message (str hash " is not archived on the server")}
    (admit/pin-refusal (root) hash actor-name
                       (when published-only :published-by-another))))

(defn archived-definition
  "The archived definition `hash`, or nil unless its file holds exactly
  the definition that hashes to it."
  [hash]
  (let [f (by-hash-file hash)]
    (when (.isFile f)
      (let [p (try (canonical/parse (slurp f)) (catch Exception _ nil))]
        (when (and (map? p) (= hash (process/process-hash p))) p)))))

(defn create-refusal
  "Why this store admits no ticket/create by `actor` that pins the
  definition `hash`, as {:reason kw :message text}, or nil when it does.
  A create and a read that predicts one both ask here, so they give the
  same answer. Callers also name the process label of the ticket, :label,
  and a read the :definition itself; only the hash and the actor decide.
  `opts` as for `pin-refusal`."
  [{:keys [hash actor]} opts]
  (pin-refusal hash actor opts))

(defn- die-refused!
  "Dies with the pin refusal of the definition named `proc-name` when
  known; does nothing for a nil refusal."
  [proc-name {:keys [reason message] :as refusal}]
  (when refusal
    (let [label (when (or (keyword? proc-name) (string? proc-name)) (name proc-name))]
      (die (str "refused: " (when label (str label " @ ")) message
                (when-not (= :pin/malformed-policy reason)
                  (str " - the maintainer publishes it with `tik process sign "
                       (or label "<name>") "`")))))))

(defn require-pinnable!
  "Dies, before anything is stored, unless `actor-name` may pin the
  definition `hash` (named `proc-name` when known) in this store."
  [proc-name hash actor-name opts]
  (die-refused! proc-name (pin-refusal hash actor-name opts)))

(defn- check-pin-policy!
  "Dies when `event` creates a ticket or re-pins one to a definition the
  store does not admit: a ticket is judged by the rules it pins, and a
  log never deletes the event that pinned them."
  [event opts]
  (case (:event/type event)
    :ticket/create (let [label (get-in event [:event/body :ticket/process])]
                     (die-refused! label (create-refusal
                                          {:label label
                                           :hash (get-in event [:event/body :ticket/process-hash])
                                           :actor (:event/actor event)}
                                          opts)))
    :process/migrate (require-pinnable! nil (get-in event [:event/body :process/hash])
                                        (:event/actor event) opts)
    nil))

(defn context-facts
  "Facts a ticket created HERE inherits, as [path value] pairs:
  - repo=<name> from the nearest enclosing git repo strictly below
    the store holder — the cross-repo dimension nobody has to
    remember to type;
  - .tik-facts.edn markers from the holder down to cwd, deeper files
    winning per key; keys are keywords (single-segment paths) or
    vectors (explicit paths); explicit keys beat the automatic repo.
  Pure context collection at WRITE time: everything lands as ordinary
  signed events, the kernel never reads a marker file. `start` is the
  directory the ticket is created from, the working directory unless a
  caller names one (see repo-dir)."
  ([] (context-facts (io/file ".")))
  ([start]
   (context-facts* (.getCanonicalFile (io/file start)))))

(defn- context-facts*
  "The context facts of the canonical directory `cwd`: the repository and the markers between it and the store holder."
  [^File cwd]
  (let [holder (store-holder)
        below? (str/starts-with? (str cwd) (str holder "/"))
        chain (when below?
                (->> (iterate #(.getParentFile ^File %) cwd)
                     (take-while #(and % (not= (str %) (str holder))))
                     reverse))                       ; holder-side first
        repo (some #(when (.exists (io/file % ".git")) (repo-key (.getName ^File %)))
                   (reverse chain))                  ; nearest git wins
        ;; a marker AT the holder applies store-wide; deeper wins
        markers (apply merge
                       (for [^File d (when below? (cons holder chain))
                             :let [f (io/file d ".tik-facts.edn")]
                             :when (.isFile f)]
                         (read-edn-file f)))
        explicit (into {}
                       (for [[k v] markers]
                         [(if (vector? k) k [k]) v]))]
    (into (if (and repo (not (contains? explicit [:repo])))
            [[[:repo] repo]]
            [])
          explicit)))

(defn resolve-id-soft
  "resolve-id without the die: the uuid on a unique match, nil
  otherwise. Lenses rendering links must degrade, not crash."
  [s prefix]
  (let [hits (matching-ticket-ids s prefix)]
    (when (= 1 (count hits))
      (java.util.UUID/fromString (first hits)))))

(defn load-process-arg
  "A process from a `.edn` path argument, else by name from this store's
  processes/ — the shape the debug and show lenses accept. Writes
  nothing, the built-in `track` included."
  [proc-name]
  (if (str/ends-with? (str proc-name) ".edn")
    (or (read-edn-file (io/file proc-name))
        (die (str "no such file: " proc-name)))
    (or-die-missing named-process proc-name)))

(defn store-root-doc
  "The canonical root document: sorted ticket -> sorted heads. Derived,
  deterministic, tiny — and it commits to EVERY event in the store,
  because each head commits to its entire ancestry (ADR 0004). Never
  stored as authority: regenerated on demand, byte-identical each time."
  [s]
  (into (sorted-map)
        (for [id (sort-by str (store/ticket-ids s))]
          [id (into (sorted-set) (dag/heads (store/events s id)))])))

(defn root-dir-roots
  "The directory of the store's root countersignatures."
  ^File [] (io/file (root) "roots"))

(defn link-facts
  "[{:rel :target}] for every present [:link <rel>] fact — the
  reference is DECLARED (an id is stable), the target's stage is
  DERIVED at render time, which is why links cannot rot the way
  prose status reports do."
  [state]
  (for [[path _] (:facts state)
        :when (and (= 2 (count path)) (= :link (first path)))
        :let [{:keys [status value]} (red/fact-status state path)]
        :when (= :present status)]
    ;; the value travels as it was asserted: since ADR 0024 it may be a
    ;; map naming a foreign ticket and the head observed, and stringifying
    ;; it here would leave nothing able to read it. A keyword loses its
    ;; colon (an older set, a hand-edit) — targets are ids, never keywords
    {:rel (second path)
     :target (if (keyword? value) (name value) value)}))

(defn error-row
  "A poisoned ticket (unreadable event, unevaluable guard) must not
  hide its healthy neighbors: aggregate lenses render it as a visible
  error row and keep going. verify and single-ticket commands still
  fail loudly — isolation is for LISTS, never for audits."
  [id e]
  {:title (str "cannot derive: " (ex-message e))
   :error (ex-message e)
   :current [:error]
   :reached []
   :settled? false
   :depth -1
   :last-event-ms 0
   :links []
   :acts-next {:kind :unknown :error (ex-message e)}
   :haystack (str/lower-case (str id " " (ex-message e)))})

(defn acts-next-or-unknown
  "next-lens/acts-next for a row, or {:kind :unknown :error message} when
  the answer cannot be derived. A row keeps its stage when only this
  answer fails: a ticket whose explain throws still lists, selects and
  shows where it stands."
  ([process events t roles reached state]
   (acts-next-or-unknown process events t roles reached state nil))
  ([process events t roles reached state blocks]
   (try (next-lens/acts-next process events t roles reached state blocks)
        (catch Exception e
          {:kind :unknown :error (or (ex-message e) (str e))}))))

(defn waits-on-roles
  "The role names a listing shows for a ticket: the distinct :role of the
  next-lens/waits-on entries `waits-on`, sorted, or [] for a settled
  ticket, which waits on nobody."
  [waits-on settled?]
  (if settled? [] (vec (sort-by str (distinct (keep :role waits-on))))))

(defn selector-fields
  "The fields of ticket `id`'s row that tik.select predicates read (its
  ns names the shape), from the ticket's `ticket-ctx` and its reached
  set. The one definition of them: the row a one-shot `--where` derives
  and the warm record a server answers from both take them from here, so
  a selector picks the same tickets on either."
  [s id {:keys [events state process roles]} reached]
  (let [facts (guard/fact-map state)
        some-fact? (fn [status]
                     (boolean (some #(= status (:status (red/fact-status state %)))
                                    (keys (:facts state)))))
        vouched (vouched-event-ids s id events)]
    {:facts facts
     :process (:process state)
     :actors (into #{} (map :event/actor) events)
     :waits-on (next-lens/waits-on process reached roles)
     :derived-from (into #{} (keep #(get-in % [:event/body :artifact/derived-from])) events)
     :haystack (str/lower-case (str (display-title state) " " (pr-str facts)))
     :disputed? (some-fact? :disputed)
     :conflicted? (some-fact? :conflicted)
     :unsigned? (boolean (some #(not (contains? vouched (:event/id %))) events))}))

(defn time-durations
  "Every duration a time guard of `process` names, parsed; nil when one
  does not parse, which makes a record uncacheable rather than guessed."
  [process]
  (let [found (volatile! [])]
    (walk/postwalk
     (fn [x]
       (when (and (vector? x) (#{:attested-within :elapsed-since} (first x)) (= 3 (count x)))
         (vswap! found conj (nth x 2)))
       x)
     (:process/stages process))
    (try (mapv #(Duration/parse (str %)) @found)
         (catch Exception _ nil))))

(defn horizon
  "The first instant at or after `t` at which a derivation of `events`
  under `process` might differ from its value at `t`, or nil when none
  exists.

  Time enters a derivation in three places only: the fold clamps an event
  claimed after now to now (stage/evolve), :elapsed-since compares now
  with the creation instant plus its duration, and :attested-within
  compares now with an attestation's instant plus its duration. Each
  verdict is therefore constant between the instants {at} and
  {at + d}, for every event's claimed `at` and every duration `d` a time
  guard names. This takes every such instant, over every event rather
  than only the ones a guard reads, so the set is a superset of the real
  change points and the horizon can only come early. An instant equal
  to `t` counts, because :attested-within changes just after it; the
  record is then valid for no later instant at all.

  A process whose time-guard durations do not parse, or an event whose
  instant is not an Instant, returns `t`: the record is then valid for
  no later instant, rather than for a window guessed around a value the
  guards would read differently."
  ^Instant [process events ^Instant t]
  (if-let [ds (when (every? #(instance? Instant (:event/at %)) events)
                (time-durations process))]
    (let [ats (map :event/at events)
          points (concat ats (for [^Instant a ats, ^Duration d ds] (.plus a d)))]
      (reduce (fn [^Instant best ^Instant p]
                (if (and (not (.isBefore p t)) (or (nil? best) (.isBefore p best))) p best))
              nil points))
    t))

(defn compute-row
  "The full derivation for one ticket, shaped for the board lenses,
  plus its cache validity: nil valid-until means the row holds until
  the event set changes (reached is monotone without time guards);
  a row under :elapsed-since expires at its `horizon`, the first
  instant a time guard could change its verdict;
  :attested-within makes the ticket uncacheable."
  [s t id]
  (let [{:keys [events state process roles credit-registry?]} (ticket-ctx s id)
        reached (stage/effective-reached process events t roles)
        current (stage/current-stages process reached)
        settled? (next-lens/settled-reached? process reached)
        ops (guard-ops process)
        fm (guard/fact-map state)
        acts-next (acts-next-or-unknown process events t roles reached state)]
    {:valid-until (cond
                    ;; an answer that could not be derived names its
                    ;; cause, which must not outlive the read; and a
                    ;; freshness window, a row derived under the named
                    ;; file, or credit through a delegation, each of
                    ;; which can change without the fingerprint seeing it
                    (or (= :unknown (:kind acts-next))
                        (contains? ops :attested-within)
                        credit-registry?
                        (not (some-> (:process-hash state) by-hash-file .exists)))
                    :never-cache
                    ;; the earliest unsatisfied :due alone misses a
                    ;; satisfied guard that time takes back, such as
                    ;; [:not [:elapsed-since …]], so the row ends at the
                    ;; first instant any time guard could change
                    (contains? ops :elapsed-since)
                    (some-> (horizon process events t) inst-ms)
                    :else nil)
     :row {:title (display-title state)
           :depth (if (seq current)
                    (apply min (map #(count (stage/ancestor-closure
                                             process %))
                                    current))
                    -1)
           :repo (red/fact-value state [:repo])
           :describe (some fm [[:description] [:summary] [:statement]])
           :current (vec (sort-by str current))
           :reached (vec (sort-by str reached))
           :settled? settled?
           :waits-on-roles (waits-on-roles (next-lens/waits-on process reached roles) settled?)
           :acts-next acts-next
           :last-event-ms (reduce (fn [acc e]
                                    (max acc (inst-ms (:event/at e))))
                                  0 events)
           :links (vec (link-facts state))
           :process-id (or (:process/id process) (:process state))
           :haystack (str/lower-case
                      (str (display-title state) " "
                           (str/join " " (map (comp str :value)
                                              (vals (:facts state))))))}}))

(def ^:dynamic *chosen-instant?*
  "True while a command evaluates at an instant its caller chose (--at)
  rather than now. A cached row answers from the instant it was derived
  on, which the cache does not record, so a row derived at another
  instant may differ wherever a time guard is involved. Such a command
  therefore neither reads nor writes rows; it derives every ticket it
  shows."
  false)

(defn- ticket-row*
  "ticket-row, which with `alone?` reads the ticket's cache entry alone
  while the cache is not loaded, and the whole cache only on a miss."
  [s t id alone?]
  (try
    (if-let [fp (when-not *chosen-instant?* (event-ids-fingerprint id))]
      (let [entry (or (when alone? (cache-row id))
                      (get (cache-entries) (str id)))]
        (if (and entry
                 (= fp (:fp entry))
                 (let [vu (:valid-until entry)]
                   (and (not= :never-cache vu)
                        (or (nil? vu) (< (inst-ms t) vu)))))
          (:row entry)
          (let [{:keys [valid-until row]} (compute-row s t id)]
            ;; the row joins the whole cache, which a lookup that read
            ;; one entry alone has not loaded yet
            (cache-entries)
            (let [k (cache-key)]
              (swap! cache-state #(-> %
                                      (assoc-in [k :entries (str id)]
                                                {:fp fp :valid-until valid-until
                                                 :row row})
                                      (assoc-in [k :dirty?] true))))
            row)))
      (:row (compute-row s t id)))
    (catch Exception e
      (error-row id e))))

(defn ticket-row
  "The board row for one ticket, cached when the store is file-backed:
  a hit costs one directory listing, a miss folds and remembers.
  Failures isolate into an error row (cached under the same
  fingerprint, so a fixed ticket recovers on its next event)."
  [s t id]
  (ticket-row* s t id false))

(defn ticket-row-alone
  "ticket-row for a lens that shows a few tickets rather than the store:
  while the cache is not loaded it reads only this ticket's entry, and
  the whole cache only when that entry misses."
  [s t id]
  (ticket-row* s t id true))

;; ---------------------------------------------------------------- commands

;; a link value names its referent, and since ADR 0024 that may be a
;; map carrying the head observed and the store to find it in — the
;; bare uuid is still the short form for a link in this store
(defn- link-target
  "The ticket a link value names, as text or uuid, for resolution."
  [target]
  (or (:ticket (link/ref-of target)) target))

(defn link-row
  "One link as data for sorted display: the derived stage leads, the
  rel shows only when the title does not already say it, and :sort
  orders by the TARGET process\u2019s own stage depth (ancestor count) —
  parallel branches tie and fall back to names. Unresolved links sink
  to the end instead of crashing a lens. `resolve-target` names the ticket a
  target names, resolve-id-soft over `s` unless a caller that resolves
  the same targets again passes a memo of it. `row-of` answers the board
  row of a target's ticket id (:current sorted, :title, :depth,
  :settled?): ticket-row-alone unless the caller holds the rows already,
  as a server does in its warm records."
  ([s t link] (link-row s t link #(resolve-id-soft s %)))
  ([s t link resolve-target] (link-row s t link resolve-target #(ticket-row-alone s t %)))
  ([_s _t {:keys [rel target]} resolve-target row-of]
  (let [ref (link/ref-of target)
        target (link-target target)]
    (if-let [target-id (resolve-target target)]
    (let [{:keys [current title depth settled?]} (row-of target-id)
          stages (str/join ", " (map name current))]
      {:sort [0 depth stages title]
       :stage (str "(" stages ")")
       :stage-kws (set current)
       :settled? settled?
       :parked? (contains? (set current) :parked)
       :rest (str (sid target-id) " " title
                  ;; nested-repo rels dot their slashes; either spelling
                  ;; in the title makes the suffix redundant
                  (when-not (or (str/includes? title (safe-name rel))
                                (str/includes? title (str/replace (safe-name rel)
                                                                  "." "/")))
                    (str "  [" (safe-name rel) "]")))})
      ;; a link into a store this one has not imported is WAITING on
      ;; something elsewhere, which is a different answer from a link
      ;; that points nowhere at all
      {:sort [1 0 "" (str target)]
       :stage (if (and ref (:store ref)) "(elsewhere)" "(unresolved)")
       :stage-kws #{}
       :rest (str (or (link/describe ref) target)
                  "  [" (safe-name rel) "]")}))))

(defn link-target-ids
  "The ticket ids `links` name, as `resolve-target` resolves their targets."
  [links resolve-target]
  (keep (comp resolve-target link-target :target) links))

(defn link-rows
  "link-row of each of `links`, in order. Every target is resolved before
  any row is derived, so the targets' derivation cache entries are read in
  one pass over the cache file rather than one pass each.
  `resolve-target` is as for link-row; without it, each distinct target
  is resolved once."
  ([s t links] (link-rows s t links (memoize #(resolve-id-soft s %))))
  ([s t links resolve-target]
   (call-with-cache-rows (link-target-ids links resolve-target)
                         #(mapv (fn [l] (link-row s t l resolve-target)) links))))

(defn link-row-lines
  "Link rows of link-row, already sorted, rendered for humans; `only`
  narrows to rows whose current stages include it. The stage column
  pads to the widest stage on THIS list and paints like ls does."
  [rows only]
  (let [rows (cond->> rows
               only (filter #(contains? (:stage-kws %) only)))
        width (transduce (map (comp count :stage)) max 0 rows)]
    (for [{:keys [stage rest settled? parked?]} rows]
      (str (paint-stage (format (str "%-" (max 1 width) "s") stage)
                        settled? parked?)
           "  " rest))))

(defn link-lines
  "Every link of `state`, rendered and ordered for humans: least
  progressed first, per the targets\u2019 own process ordering; `only`
  narrows to rows whose current stages include it. The stage column
  pads to the widest stage on THIS list and paints like ls does."
  ([s t state] (link-lines s t state nil))
  ([s t state only]
   (let [links (if (map? state) (link-facts state) state)]
     (link-row-lines (sort-by :sort (link-rows s t links)) only))))

(defn resolve-file
  "A file argument as given, else relative to the store root — so
  `tik test processes/bug.tests.edn` works both inside the store and
  wherever TIK_ROOT points from."
  ^File [path]
  (let [as-given (io/file path)]
    (if (or (.exists as-given) (.isAbsolute as-given))
      as-given
      (io/file (root) path))))

(defn bad-time!
  "Raise a clean, example-carrying rejection for an unparsable time
  argument — never leak a raw DateTimeParseException as 'a bug in tik'."
  [kind w]
  (throw (ex-info (str "not an ISO-8601 "
                       (if (= :duration kind)
                         "duration (e.g. +PT48H = 48 hours, +PT30M = 30 min)"
                         "instant (e.g. 2026-01-01T00:00:00Z)")
                       ": " w)
                  {:reason :time/unparsable :arg w})))

(defn parse-instant
  "An absolute ISO-8601 instant from a CLI option (--at/--from/--to),
  failing well on a typo instead of a raw DateTimeParseException."
  [w]
  (try (Instant/parse w)
       (catch java.time.DateTimeException _ (bad-time! :instant w))))

(defn parse-when
  "A :now step's argument: `+<ISO-8601 duration>` advances from `now`
  (e.g. +PT48H), a bare string is an absolute ISO-8601 instant. A typo —
  a wall-clock `+2d`, a plain date, an out-of-range duration — must be a
  clean message, never a raw DateTimeParseException surfaced as 'a bug in
  tik'. Overflow of `.plus` throws Arithmetic/DateTimeException too."
  [^Instant now w]
  (if (str/starts-with? w "+")
    (try (.plus now (Duration/parse (subs w 1)))
         (catch java.time.DateTimeException _ (bad-time! :duration w))
         (catch ArithmeticException _ (bad-time! :duration w)))
    (parse-instant w)))

(defn eval-instant
  "--at <inst>: evaluate at any moment — status on March 1 is just
  f(events, March 1); time travel was free the whole time (ADR 0012)."
  [opts]
  (if-let [at (:at opts)]
    (parse-instant at)
    (now)))


;; ------------------------------------------------ derived-state cache
;; ADR 0013 made disposable caches legal; ticket 11ae2438 settled this
;; design; the 10k-ticket benchmark (3.6s ls) fired its trigger. The
;; KEY is the input identity itself: event filenames ARE content
;; addresses, so the sorted directory listing hashes to a complete
;; fingerprint of everything derivation consumes — invalidation cannot
;; be got wrong because a changed input IS a changed key. Time-guarded
;; tickets carry a validity horizon (see `horizon`);
;; processes reading the log clock (:attested-within) never cache.
;; Deleting the cache file can only cost a recompute, never truth.

(defn stage-delta
  "The stages gained and lost moving from reached-set `before` to `after`,
  each sorted for stable display — the shared arithmetic behind diff,
  whatif, and reprocess (each words and colors its own rendering)."
  [before after]
  {:gained (sort-by str (remove before after))
   :lost (sort-by str (remove after before))})

(defn open-ticket-rows
  "{:id :title :text} for every unsettled ticket — the duplicate
  radar's comparison set."
  [s t]
  (vec
   (for [id (store/ticket-ids s)
         :let [{:keys [settled? title haystack]} (ticket-row s t id)]
         :when (not settled?)]
     {:id id :title title :text haystack})))
