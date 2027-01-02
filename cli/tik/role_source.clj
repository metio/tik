;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.role-source
  "Where role membership comes from (ADR 0039): the one place the CLI, the
  server, a replica, the submit gate and the library read it.

  `resolve` decides the state of a store and names it in :source:

    :none      nothing overrides the members a definition declares
    :file      the unsigned roles.edn does, role by role
    :register  the signed role register does; roles.edn is not read

  A store uses a register when the reader pins its roots, or when the
  `role-register` file in the store root names its ticket. A register that
  exists while neither names it changes nothing. One that is named and
  missing, has no genesis that counts, or has other roots than the pin is
  refused with an ex-info whose :reason `refusal?` knows: falling back to
  roles.edn there would hand authority to whoever broke the register."
  (:refer-clojure :exclude [resolve])
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.lint :as lint]
            [tik.process :as process]
            [tik.register :as register]
            [tik.register-trust :as register-trust]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.nio.file Files)
           (java.time Instant)))

(def pointer-name
  "The file in a store root that holds the id of the register in use."
  "role-register")

(def file-name
  "The unsigned role file of a store without a register."
  "roles.edn")

(def source-files
  "The files of a store root `resolve` reads."
  [pointer-name file-name])

(def ^:private refusals
  #{:register/malformed-pointer :register/missing :register/unrooted
    :register/pin-mismatch :roles/malformed})

(defn refusal?
  "Whether the exception `e` is `resolve` refusing a store's role source."
  [e]
  (contains? refusals (:reason (ex-data e))))

(defn- refuse! [reason message data]
  (throw (ex-info message (assoc data :reason reason))))

(defn pointer-file
  "The `role-register` file of the store at `root`."
  ^File [root]
  (io/file (str root) pointer-name))

(defn pointed-id
  "The ticket id the `role-register` file of the store at `root` names, or
  nil without that file. A file that does not hold exactly one uuid is
  refused."
  [root]
  (let [f (pointer-file root)]
    (when (.exists f)
      (or (when (and (.isFile f) (<= (.length f) 128))
            (let [text (str/trim (slurp f))
                  id (parse-uuid text)]
              (when (= text (str id)) id)))
          (refuse! :register/malformed-pointer
                   (str "malformed " f ": expected the id of the role register's ticket")
                   {:file (str f)})))))

(defn read-file
  "The role bindings of the roles.edn of the store at `root`, or nil when
  it has none. A file that does not read as role bindings is refused: it
  decides who may sign, so falling back to the declared members would
  widen authority exactly where a typo is most expensive."
  [root]
  (let [f (io/file (str root) file-name)
        malformed! (fn [why]
                     (refuse! :roles/malformed
                              (str "malformed role register " f "\n"
                                   (when why (str "  " why "\n"))
                                   "  expected {:role {:members [\"actor\" ...]} ...}")
                              {:file (str f)}))]
    (when (.exists f)
      (let [bindings (try (canonical/parse (slurp f))
                          (catch Exception e (malformed! (ex-message e))))]
        (when-not (process/valid-role-bindings? bindings) (malformed! nil))
        bindings))))

(defn definitions
  "Every definition the store at `root` holds in processes/ and
  processes/by-hash/ that may declare `:admits`. A definition whose text
  never says so declares no kind, so it is not parsed; one that does not
  read is left to `tik lint`. `check` is called with each file before it
  is read and throws to refuse it."
  ([root] (definitions root (constantly nil)))
  ([root check]
   (let [dir (io/file (str root) "processes")
        edn-files (fn [^File d]
                    (filter (fn [^File f]
                              (and (.isFile f)
                                   (str/ends-with? (.getName f) ".edn")
                                   (not (str/ends-with? (.getName f) ".tests.edn"))))
                            (.listFiles d)))]
    (into []
          (keep (fn [f]
                  (let [text (do (check f) (slurp f))]
                    (when (str/includes? text "admits")
                      (try (canonical/parse text) (catch Exception _ nil))))))
          (sort-by str (concat (edn-files dir) (edn-files (io/file dir "by-hash"))))))))

;; ---------------------------------------------------------- the register

(def ^:private answer-ttl-ms
  "How long one answer under a register is given again. A server
  derives every ticket of a pass against one answer, and an edit that
  arrives from elsewhere is seen within this time."
  2000)

(defonce ^{:doc "The last answers of `resolve` for stores with a register:
  {[root ticket cache? pin at] {:at ms :answer {…}}}."}
  answers
  (atom {}))

(defn forget!
  "Drop what is kept of the register ticket `id`, after this process wrote
  to it. For a ticket that is no register in use it does nothing."
  [id]
  (swap! answers (fn [m] (into {} (remove (fn [[[_ ticket] _]] (= id ticket))) m))))

(defn- kept
  "The answer under `k` that is at most `answer-ttl-ms` old, else what `f`
  answers now. Older answers are dropped, so a caller that names many
  instants keeps none of them for long."
  [k f]
  (let [now (System/currentTimeMillis)
        fresh? (fn [{:keys [at]}] (<= 0 (- now (long at)) (long answer-ttl-ms)))
        held (get @answers k)]
    (if (and held (fresh? held))
      (:answer held)
      (let [answer (f)]
        (swap! answers #(assoc (into {} (filter (comp fresh? val)) %) k {:at now :answer answer}))
        answer))))

(defn- file-token
  "The identity of the roles.edn of the store at `root`, or of its absence."
  [root]
  (let [f (io/file (str root) file-name)]
    (if (.isFile f)
      (str "file " (canonical/sha256-hex-bytes (Files/readAllBytes (.toPath f))))
      (if (.exists f) "unreadable" "none"))))

(defn- read-register
  "The register ticket `id` of store `s` as it is now: its events, the
  signatures on them that verify, and its identity as text."
  [s id cache-root]
  (let [events (vec (store/events s id))
        sigs (register-trust/signatures s id events cache-root)]
    {:events events
     :sigs sigs
     :identity (str/join "\n" (concat (sort (map :event/id events))
                                      (sort (store/sidecar-names s id))))}))

(defn fold-ticket
  "The register ticket `id` of store `s` folded at `at` (nil for every
  event it holds), whether or not the store uses it: tik.register/fold's
  answer with :ticket, :events and, under :verified, the composite
  signatures that verify."
  [s id at]
  (let [{:keys [events sigs]} (read-register s id nil)]
    (assoc (register/fold (merge sigs {:ticket id :events events :at at}))
           :ticket id :events events :verified (:verified sigs))))

(defn- named-ticket
  "The ticket the reader's `pin` and the store's pointer name, or nil when
  there is neither. They must agree: a register's id follows from its
  roots."
  [root pin]
  (let [pointed (pointed-id root)
        pinned (when (seq pin) (register/register-id pin))]
    (when (and pointed pinned (not= pointed pinned))
      (refuse! :register/pin-mismatch
               (str "the store's role register is ticket " pointed
                    ", and the roots you pinned belong to ticket " pinned)
               {:ticket pointed :pinned (vec pin)}))
    (or pointed pinned)))

(defn- resolve-register
  "The :register state of a store whose register is ticket `id`."
  [s {:keys [root at pin processes cache?]} id]
  (let [{:keys [events sigs identity]} (read-register s id (when cache? (str root)))
        _ (when (empty? events)
            (refuse! :register/missing
                     (str "this store names the role register " id " and does not hold it")
                     {:ticket id}))
        whole (register/fold (merge sigs {:ticket id :events events}))
        _ (when-not (:genesis whole)
            (refuse! :register/unrooted
                     (str "the role register " id " has no genesis that every root it names signed")
                     {:ticket id :problems (:problems whole)}))
        fold (register/fold (merge sigs {:ticket id :events events :at at}))
        kinds (process/role-kinds (processes))
        ignored? (.exists (io/file (str root) file-name))]
    {:source :register
     :ticket id
     :events events
     :register fold
     :kinds kinds
     :humans (:humans fold)
     :credits (delay (register-trust/credits events whole (:verified sigs)))
     :token (canonical/sha256-hex
             (str "register\n" id "\n" (pr-str (vec (sort pin))) "\n" identity "\n"
                  (canonical/emit {:roles (into {} (:roles fold)) :humans (:humans fold)
                                   :kinds kinds})))
     :notes (cond-> []
              ignored? (conj {:note :roles/file-ignored})
              (empty? pin) (conj {:note :register/unpinned}))
     :problems (:problems fold)}))

(defn resolve
  "Where the roles of store `s` come from at an instant. `opts`:

    :root       the store root
    :at         the instant the caller evaluates at, when it is not now:
                the register answers as the edits claimed by then left it
    :now        a thunk of the caller's clock, for a caller without :at
    :pin        the root fingerprints the reader pins, or nil
    :processes  a thunk of the store's definitions, whose `:admits` say
                which roles are reserved for humans; `definitions` of the
                root when absent
    :cache?     false keeps the store's verdict cache unread and unwritten

  Returns {:source :none|:file|:register :token text :notes [{:note kw}]
  :problems […]}, and for a file :file, its bindings; for a register
  :ticket, :events, :register (tik.register/fold), :kinds, :humans and
  :credits, a delay of what the register ticket's own events count for.
  :token changes whenever the roles a derivation would run with may. An
  answer under a register may be `answer-ttl-ms` old."
  [s {:keys [root at now pin processes cache?] :or {cache? true}}]
  (if-let [id (named-ticket root pin)]
    (kept [(.getCanonicalPath (io/file (str root))) id cache? (vec pin) at]
          #(resolve-register s {:root root :at (or at (if now (now) (Instant/now))) :pin pin :cache? cache?
                                :processes (or processes (fn [] (definitions root)))}
                             id))
    (if-let [bindings (read-file root)]
      {:source :file
       :file bindings
       :token (file-token root)
       :notes [{:note :roles/unsigned-file}]
       :problems []}
      {:source :none :token (file-token root) :notes [] :problems []})))

(defn token
  "The :token `resolve` answers, without reading roles.edn as bindings. A
  refused source has a token too, so a cache keyed by it misses and the
  derivation behind it reports the refusal."
  [s {:keys [root pin] :as opts}]
  (try (if (named-ticket root pin)
         (:token (resolve s opts))
         (file-token root))
       (catch clojure.lang.ExceptionInfo e
         (if (refusal? e) (str "refused " (ex-message e)) (throw e)))))

(defn roles-for
  "The roles a derivation runs with under the source `res` (`resolve`; nil
  reads as :none), for a definition declaring `pinned-roles`.

  Under a register, each role the definition itself declares `:admits
  :humans` carries :authenticated, the ids of the ticket's events that
  `vouched` answers for the register's humans ({actor [fingerprint]}): the
  facts a key pinned for their actor stands behind. Without `vouched` the
  set is empty, so such a role counts no fact."
  ([res pinned-roles] (roles-for res pinned-roles (constantly #{})))
  ([res pinned-roles vouched]
   (let [pinned (or pinned-roles {})]
     (case (:source res :none)
       :register (let [roles (register/effective-roles pinned (:register res) (:kinds res))
                       reserved (for [[role declared] pinned
                                      :when (and (map? declared) (= :humans (:admits declared)))]
                                  role)
                       ids (delay (vouched (:humans res)))]
                   (reduce #(assoc-in %1 [%2 :authenticated] @ids) roles reserved))
       :file (process/resolve-roles pinned (:file res))
       :none (process/resolve-roles pinned nil)))))

(defn human-paths
  "The fact paths a role the definition `proc` declares `:admits :humans`
  must sign somewhere in its guards: the only facts whose authentication a
  derivation under it asks for."
  [proc]
  (into #{}
        (keep (fn [[op role path]]
                (when (and (= :signed-by op)
                           (= :humans (get-in proc [:process/roles role :admits])))
                  path)))
        (mapcat lint/guard-nodes (mapcat :guards (:process/stages proc)))))

(defn assume-authenticated
  "`roles` with every event of `events` that is not among `known` counted
  as vouched for: for a derivation over events nobody has signed yet, such
  as a review's dry run, whose member signs them afterwards."
  [roles events known]
  (let [assumed (delay (into #{} (comp (map :event/id) (remove (into #{} (map :event/id) known))) events))]
    (update-vals roles #(cond-> % (:authenticated %) (update :authenticated into @assumed)))))

(defn without-authenticated
  "`roles` without the event ids a derivation ran with: who is in each
  role, for a row that says so."
  [roles]
  (update-vals roles #(dissoc % :authenticated)))

(defn bindings
  "The roles the source `res` decides for every ticket of the store,
  whatever its definition declares: {role {:members [actor]}}, or nil when
  the definitions decide."
  [res]
  (when (not= :none (:source res :none)) (roles-for res {})))

(defn describe
  "What the source `res` is, as one line for a reader."
  [res]
  (case (:source res :none)
    :register (str "the role register " (:ticket res) ", signed by its authorities"
                   (when (some #{{:note :register/unpinned}} (:notes res))
                     " (not pinned: compare its roots and run `tik register pin`)")
                   (when (some #{{:note :roles/file-ignored}} (:notes res))
                     "; roles.edn is ignored"))
    :file "roles.edn, which nobody signs (`tik register init` replaces it)"
    :none "the definitions the tickets pin"))
