;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.review
  "tik review: sign, in one batch, what waits on nobody but the reviewer —
  process definitions the reviewer has not published, and tickets whose
  next stage misses nothing the reviewer cannot supply.

  A ticket qualifies when every reason its frontier stage gives is either
  the reviewer's signature on a fact already on record, or a fact the
  reviewer passes as `k=v`. Approving re-asserts the recorded values
  exactly, so each signature names the commit or hash it covers, and
  asserts the passed ones. A dry run over the same events must show the
  stage landing and nothing regressing before anything is offered.

  With `--batch` (ADR 0037) the reviewer's key signs one delegation on the
  identity registry instead of every fact: the delegation scopes the exact
  ticket heads listed and the fact paths the plans set, and stays valid
  for five minutes. A throwaway key made in a private directory signs the
  facts and is deleted afterwards, so a security key is touched once for
  the whole list.

  Porcelain over explain and the whatif fold: it reads derivations and
  writes ordinary signed facts, and stores nothing of its own."
  (:require [briko.exit :as exit]
            [briko.fs :as bfs]
            [briko.sshsig :as sshsig]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [actor parse-key typed-value]]
            [tik.cli-core :refer [append!* archive-process! available-processes
                                  definition-publishers die load-process now publish-definition!
                                  registry-events resolve-id root
                                  signing-key stage-delta the-store ticket-ctx
                                  ticket-row]]
            [tik.canonical :as canonical]
            [tik.composite-key :as composite-key]
            [tik.dag :as dag]
            [tik.delegation :as delegation]
            [tik.delegation-trust :as delegation-trust]
            [tik.design :as design]
            [tik.event :as event]
            [tik.explain :as explain]
            [tik.inspect :as inspect]
            [tik.lint :as lint]
            [tik.process :as process]
            [tik.reduce :as red]
            [tik.render :refer [emit-data shash]]
            [tik.sign :as sign]
            [tik.stage :as stage]
            [tik.store.protocol :as store])
  (:import (java.nio.file Files Path)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)))

;; ------------------------------------------------------------------ plan

(def ^:private settable
  "Reasons a fact the reviewer passes discharges. A disputed or conflicted
  path needs a judgment about the other claim, so it never qualifies."
  #{:fact/missing :fact/mismatch :fact/invalid :role/unsatisfied})

(declare reasons-steps)

(defn- step-for
  "The facts that discharge reason `r` for `who`, as a vector of
  [path value], or nil when the reviewer cannot discharge it. A passed
  value discharges a reason only when it is the value the guard expects.
  Alternatives, the reason an unmet `:or` gives, are discharged by their
  first option the reviewer completes alone; the dry run in `plan`
  confirms the choice."
  [r state roles who given]
  (let [{:keys [reason role path options]} r
        member? (contains? (set (get-in roles [role :members])) who)]
    (cond
      (= :alternatives reason)
      (some #(reasons-steps % state roles who given) options)

      (and path (contains? given path) (contains? settable reason)
           (or (not (contains? r :expected)) (= (:expected r) (get given path)))
           (or (not= :role/unsatisfied reason) member?))
      [[path (get given path)]]

      (and (= :role/unsatisfied reason) member?)
      (let [{:keys [status value]} (red/fact-status state path)]
        (when (= :present status) [[path value]])))))

(defn- reasons-steps
  "Every fact the reasons `rs` need from `who`, in first-mention order, or
  nil when some reason is not the reviewer's to discharge."
  [rs state roles who given]
  (let [steps (map #(step-for % state roles who given) rs)]
    (when (every? some? steps)
      (vec (distinct (apply concat steps))))))

(defn- block-steps
  "Every fact one frontier block needs from `who`, in first-mention order,
  or nil when some reason is not the reviewer's to discharge."
  [{:keys [missing]} state roles who given]
  (when (seq missing)
    (reasons-steps missing state roles who given)))

(defn plan
  "What `who` would sign on one ticket: {:stage :steps [[path value] …]}
  for the first frontier stage the reviewer alone completes, or nil.
  `given` maps paths to the values the reviewer passes. A plan is offered
  only when replaying its steps as `who` derives the stage and loses no
  stage already reached."
  [process events t roles who given]
  (let [state (red/ticket-state events)
        before (stage/effective-reached process events t roles)]
    (first
     (for [block (explain/explain process events t roles before)
           :let [steps (block-steps block state roles who given)]
           :when steps
           :let [after (stage/effective-reached
                        process
                        (:events (reduce design/apply-step
                                         {:events (vec (red/ordered events))
                                          :now t :actor who}
                                         (for [[path value] steps]
                                           [:set path value])))
                        t roles)
                 {:keys [lost]} (stage-delta before after)]
           :when (and (contains? after (:stage block)) (empty? lost))]
       {:stage (:stage block) :steps steps}))))

;; ----------------------------------------------------------- definitions

(defn- published-by?
  "Does a publication signature over the archived definition `hash`
  verify as `who`'s, against the store's actors registry?"
  [hash who]
  (contains? (definition-publishers hash) who))

(defn unsigned-definitions
  "The store's current definitions that lint clean and carry no
  publication signature of `who`, as {:process :hash}. A definition with
  lint errors stays unsigned and is reported on stderr. `wanted?` is
  called with {:process :hash}."
  [who wanted?]
  (vec
   (for [nm (available-processes)
         :let [proc (load-process nm)
               hash (process/process-hash proc)]
         :when (wanted? {:process nm :hash hash})
         :let [errors (filter #(= :error (:level %)) (lint/lint proc))]
         :when (or (empty? errors)
                   (binding [*out* *err*]
                     (println (str "tik review: " nm " does not lint, so it stays"
                                   " unsigned: " (:msg (first errors))))
                     false))
         :when (not (published-by? hash who))]
     {:process nm :hash hash})))

(defn sign-definition!
  "Archive the definition `nm` by hash and publish it with the composite
  key `key` under tik-process. Returns the hash."
  [key nm]
  (let [hash (archive-process! (load-process nm))]
    (publish-definition! key hash)
    hash))

;; --------------------------------------------------------------- tickets

(defn- process-name
  "The name of the process definition `proc`."
  [proc] (some-> (:process/id proc) name))

(defn waiting-tickets
  "Every open ticket with a plan for `who`, as {:id :title :process
  :stage :steps :heads}. A ticket whose log lacks ancestors, or whose
  upstream dependencies are unsettled, is left out: either would make the
  plan's dry run disagree with the replica that holds the whole story.
  `wanted?` is called with {:process :id :heads}."
  [s t who given-raw wanted?]
  (vec
   (for [id (sort-by str (store/ticket-ids s))
         :let [row (ticket-row s t id)]
         :when (and (nil? (:error row)) (not (:settled? row)))
         :let [{:keys [events process roles state missing-parents]} (ticket-ctx s id)
               pname (process-name process)]
         :when (and (empty? missing-parents)
                    (wanted? {:process pname :id (str id) :heads (set (dag/heads events))})
                    (empty? (inspect/unmet-deps s t id state)))
         :let [given (into {} (for [[k v] given-raw
                                    :let [path (parse-key k)]
                                    :when (contains? (:process/facts process) path)]
                                [path (typed-value process path v)]))
               p (plan process events t roles who given)]
         :when p]
     (assoc p :id id :title (:title state) :process pname
            :heads (set (dag/heads events))))))

(defn approve!
  "Record a plan's steps as signed facts of `who`, one chained event each."
  [s {:keys [id steps]} opts]
  (doseq [[path value] steps]
    (append!* s (event/assert-fact
                 {:ticket id :actor (actor opts) :at (now)
                  :parents (dag/heads (store/events s id))
                  :path path :value value})
              opts)))

;; ----------------------------------------------------------------- batch

(defn- registry-id
  "The identity-registry ticket a batch delegation goes on: `--registry`,
  else the store's only one."
  [s opts]
  (if-let [ref (:registry opts)]
    (resolve-id s ref)
    (let [ids (distinct (keep :event/ticket (registry-events s)))]
      (case (count ids)
        0 (die (str "a batch review delegates on an identity-registry ticket, and the"
                    " store has none — mint one with\n"
                    "  tik new identity-registry --title 'identity registry'"))
        1 (first ids)
        (die "the store has several identity-registry tickets — pass --registry <id>")))))

(defn moved
  "The ids of `shown` tickets whose heads in `current` (id -> heads)
  differ from the heads they were listed with: something happened on them
  that the reviewer did not see."
  [shown current]
  (into [] (keep (fn [{:keys [id heads]}]
                   (when (not= (set heads) (set (get current id))) id)))
        shown))

(defn- with-throwaway-key
  "Calls f with {:key-file :public-key}: a composite key generated for one
  batch in a fresh directory only this user can enter, which is removed
  with the key when f returns or throws, and also when the JVM exits while
  f runs (briko.exit), so a die inside leaves no key behind. A key that
  cannot be made dies, naming why, before f runs."
  [f]
  (let [dir (try (Files/createTempDirectory "tik-batch-key"
                                            (into-array FileAttribute
                                                        [(PosixFilePermissions/asFileAttribute
                                                          (PosixFilePermissions/fromString "rwx------"))]))
                 (catch Exception e
                   (die (str "could not make the throwaway key: " (or (ex-message e) (str e))))))]
    (exit/call-with-cleanup
     (fn [] (bfs/delete-tree! dir))
     {:name "tik review: remove the throwaway key"}
     (fn []
       (let [kf (str (.resolve ^Path dir "key"))
             made (try (composite-key/generate! kf)
                       (catch clojure.lang.ExceptionInfo e
                         (die (str "could not make the throwaway key: " (ex-message e)))))]
         (f {:key-file kf :public-key (:public-key made)}))))))

(defn touch-key
  "The security key that adds the touch signature a store with
  `{:delegation {:require-touch true}}` asks of a delegation: --touch-key,
  else TIK_TOUCH_KEY, else nil. A review is the maintainer's own
  command and never runs inside a multi-store backend's store context,
  so the variable is read from the environment."
  [opts]
  (let [k (or (:touch-key opts) (System/getenv "TIK_TOUCH_KEY"))]
    (when-not (str/blank? (str k)) (str k))))

(defn touch-signature
  "The touch signature of the delegation `d` (ADR 0055 point 10): an
  SSHSIG by the security key in `key` over the delegation's stored bytes
  in the tik-event namespace, {:name :signature}. It adds user presence
  beside the delegator's composite signature and never trusts a
  delegation alone. Dies, before anything is stored, when the key is not
  a security key or `actors` does not register it for the delegator,
  since a touch no reader credits leaves the batch untrusted."
  [key d]
  (let [bytes (.getBytes (canonical/emit (dissoc d :event/id)) "UTF-8")
        sig (try (sign/sign-bytes key bytes sign/namespace-event)
                 (catch Exception e
                   (die (str "the touch signature failed: " (or (ex-message e) (str e))
                             " - nothing was written"))))
        actors (io/file (root) "actors")]
    (when-not (some-> (sshsig/signer-key-type sig) (str/starts-with? "sk-"))
      (die (str key " is not a security key, so it adds no touch - nothing was written")))
    (when-not (and (.isFile actors)
                   (true? (sign/verify-text (slurp actors) bytes sig (:event/actor d)
                                            sign/namespace-event)))
      (die (str key " is not registered for " (:event/actor d) " in actors, so its touch"
                " counts for nobody - nothing was written")))
    {:name (str (:event/id d) ".sig." (sign/signature-fingerprint sig)) :signature sig}))

(defn approve-batch!
  "Sign one delegation with the reviewer's key, then every step of
  `tickets` with a throwaway key it names. A store that requires a touch
  gets the security key's touch signature beside the delegation
  (`touch-signature`), made before anything is stored. Each fact's parents are the
  heads the reviewer was shown, because the delegation's scope names
  exactly those; chaining the facts would put all but the first outside
  it. The throwaway key is a composite key (ADR 0055) that lives only
  while the batch is signed (`with-throwaway-key`). Returns the
  delegation event."
  [s tickets opts]
  (let [who (actor opts)
        reg (registry-id s opts)
        heads (into {} (for [{:keys [id heads]} tickets] [id heads]))
        stale (moved tickets (into {} (for [{:keys [id]} tickets]
                                        [id (set (dag/heads (store/events s id)))])))
        _ (when (seq stale)
            (die (str "signed nothing: " (str/join ", " (map #(subs (str %) 0 8) stale))
                      " changed after the list was drawn; review again")))]
    (with-throwaway-key
      (fn [{tkey :key-file pk :public-key}]
        (let [at (now)
              not-after (.plus ^java.time.Instant at ^java.time.Duration delegation/max-window)
              d (event/add-attestation
                 {:ticket reg :actor who :at at
                  :parents (dag/heads (store/events s reg))
                  :claim {:claim delegation/claim-type
                          :delegation/public-key (composite-key/public-key-line pk)
                          :delegation/not-after not-after
                          :delegation/scope (set (for [[id hs] heads h hs] [id h]))
                          :delegation/facts (set (for [{:keys [steps]} tickets
                                                       [path _] steps]
                                                   path))}})]
          (let [touch (when (:require-touch (delegation-trust/policy (root)))
                        (touch-signature (or (touch-key opts)
                                             (die (str "this store requires a touch on every delegation"
                                                       " (oidc.edn :require-touch): pass --touch-key"
                                                       " or set TIK_TOUCH_KEY to a security key"
                                                       " - nothing was written")))
                                         d))]
            (append!* s d opts)
            (when touch
              (store/put-sidecar! s reg (:name touch) (:signature touch))))
          (doseq [{:keys [id steps]} tickets
                  [path value] steps
                  :let [t (now)]]
            (when (.isAfter ^java.time.Instant t not-after)
              (die (str "the delegation expired before " (subs (str id) 0 8)
                        " was signed; review the rest again")))
            (append!* s (event/assert-fact {:ticket id :actor who :at t
                                            :parents (get heads id)
                                            :path path :value value})
                      (assoc opts :key tkey)))
          d)))))

;; --------------------------------------------------------------- command

(defn heads-pin
  "A ticket's heads as the text a pin names: the event ids, sorted, joined
  by `+`."
  [heads]
  (str/join "+" (sort (map str heads))))

(defn pin
  "The pin naming `item` exactly as it is now: `NAME@HASH` for a
  definition {:process :hash}, `ID@HEADS` for a ticket {:id :heads}."
  [{:keys [process hash id heads]}]
  (if id
    (str id "@" (heads-pin heads))
    (str process "@" hash)))

(defn- pinned?
  "Does the item {:process :hash} or {:id :heads} match the pin `left@right`?
  A definition matches its name and the hash it has now, a ticket its full
  id and the heads it has now, so a pin never names what changed or
  arrived after it was written."
  [[left right] {:keys [process hash id heads]}]
  (if id
    (and (= left id) (= right (heads-pin heads)))
    (and (= left process) (= right (str hash)))))

(defn wanted-fn
  "Positional filters as a predicate over an item, {:process :hash} for a
  definition or {:process :id :heads} for a ticket. A process name selects
  its definition and its tickets, a prefix of a ticket id that ticket, and
  a pin `NAME@HASH` or `ID@HEADS` exactly that definition or ticket while
  it is unchanged. No filters means everything."
  [filters]
  (if (empty? filters)
    (constantly true)
    (let [pins (keep #(when (str/includes? % "@") (str/split % #"@" 2)) filters)
          plain (remove #(str/includes? % "@") filters)]
      (fn [{:keys [process id] :as item}]
        (boolean (or (some #(pinned? % item) pins)
                     (some #(or (= % process) (and id (str/starts-with? id %)))
                           plain)))))))

(defn- show-path
  "The fact path `path` written with dots."
  [path] (str/join "." (map name path)))

(defn- print-list
  "Print the numbered list of `definitions` and `tickets` waiting for review."
  [definitions tickets]
  (let [n (atom 0)]
    (doseq [{:keys [process hash]} definitions]
      (println (format "%3d  definition %-24s %s…" (swap! n inc) process (shash hash))))
    (doseq [{:keys [id title process stage steps]} tickets]
      (println (format "%3d  %-10s %-24s %s" (swap! n inc) (subs (str id) 0 8)
                       (str process " → " (name stage)) title))
      (doseq [[path value] steps]
        (println (str "       " (show-path path) " = " (pr-str value)))))))

(defn- confirmed?
  "Ask whether to sign all `n` as `who`, and whether the answer was yes."
  [n who]
  (print (str "Sign all " n " as " who "? [y/N] "))
  (flush)
  (contains? #{"y" "Y" "yes"} (some-> (read-line) str/trim)))

(defn cmd-review
  "review [k=v …] [PROCESS|TICKET …] [--list] [--yes]: list what waits on
  this actor alone, then sign it in one batch."
  [{:keys [pos opts]}]
  (let [s (the-store)
        t (now)
        who (actor opts)
        {given true filters false} (group-by #(str/includes? % "=") pos)
        given (for [kv given] (str/split kv #"=" 2))
        wanted? (wanted-fn filters)
        definitions (unsigned-definitions who wanted?)
        tickets (waiting-tickets s t who given wanted?)
        total (+ (count definitions) (count tickets))]
    (cond
      (emit-data opts {:definitions definitions :tickets tickets}) nil

      (zero? total) (println "nothing waits for" who)

      :else
      (do
        (print-list definitions tickets)
        (when-not (:list opts)
          (when (and (seq definitions) (nil? (signing-key opts)))
            (die "publishing a definition needs a key: pass --key or set TIK_KEY"))
          (when (and (:batch opts) (seq tickets) (nil? (signing-key opts)))
            (die "a batch review signs its delegation: pass --key or set TIK_KEY"))
          (when (and (:batch opts) (seq tickets))
            (registry-id s opts))
          (if-not (or (:yes opts) (confirmed? total who))
            (println "signed nothing")
            (do
              (doseq [{nm :process} definitions]
                (sign-definition! (signing-key opts) nm)
                (println "published" nm))
              (if (and (:batch opts) (seq tickets))
                (let [d (approve-batch! s tickets opts)]
                  (println (str "delegated " (count tickets) " ticket(s) to a throwaway key"
                                " under delegation " (shash (:event/id d)) "…")))
                (doseq [p tickets] (approve! s p opts)))
              (doseq [{:keys [id stage] :as p} tickets]
                (let [{:keys [events process roles]} (ticket-ctx s id)
                      reached (stage/effective-reached process events (now) roles)]
                  (println (str (if (contains? reached stage) "approved " "signed, but not yet ")
                                (:process p) " " (subs (str id) 0 8) " → "
                                (name stage))))))))))))
