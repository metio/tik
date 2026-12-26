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
            [tik.args :refer [actor]]
            [tik.cli-core :refer [append!* archive-process! die load-process now publish-definition!
                                  registry-events resolve-id root
                                  signing-key the-store ticket-ctx
                                  ticket-row]]
            [tik.canonical :as canonical]
            [tik.composite-key :as composite-key]
            [tik.dag :as dag]
            [tik.delegation :as delegation]
            [tik.delegation-trust :as delegation-trust]
            [tik.derivation-cache :as dc]
            [tik.event :as event]
            [tik.inspect :as inspect]
            [tik.process :as process]
            [tik.render :refer [emit-data shash]]
            [tik.sign :as sign]
            [tik.stage :as stage]
            [tik.store.protocol :as store]
            [tik.waiting :as waiting])
  (:import (java.nio.file Files Path)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)))

;; ----------------------------------------------------------- definitions

(defn print-unlinted!
  "Name on stderr each definition of `unlinted` ({:process :msg}) that
  waits for a signature but does not lint."
  [unlinted]
  (binding [*out* *err*]
    (doseq [{:keys [process msg]} unlinted]
      (println (str "tik review: " process " does not lint, so it stays unsigned: " msg)))))

(defn unsigned-definitions
  "The store's current definitions that lint clean and carry no
  publication signature of `who`, as {:process :hash :pin}. A definition
  with lint errors stays unsigned and is reported on stderr. `wanted?` is
  called with {:process :hash}."
  [who wanted?]
  (let [{:keys [definitions unlinted]} (waiting/definitions who wanted? (dc/definition-standing wanted?))]
    (print-unlinted! unlinted)
    definitions))

(defn sign-definition!
  "Archive the definition `nm` by hash and publish it with the composite
  key `key` under tik-process. Returns the hash."
  [key nm]
  (let [hash (archive-process! (load-process nm))]
    (publish-definition! key hash)
    hash))

;; --------------------------------------------------------------- tickets

(defn ^:dynamic *blocked-by*
  "What a ticket's upstream dependencies still hold it back for, as
  tik.inspect/unmet-deps answers it: (f s t id state) is empty when the
  ticket is ready. A caller whose store holds only some tickets, so that
  an upstream may be missing from it, binds this to what the holder of
  the whole store judged."
  [s t id state]
  (inspect/unmet-deps s t id state))

(defn waiting-tickets
  "Every open ticket with a plan for `who`, as tik.waiting/entry answers
  it. A ticket whose log lacks ancestors, or whose upstream dependencies
  are unsettled, is left out: either would make the plan's dry run
  disagree with the replica that holds the whole story. `wanted?` is
  called with {:process :id :heads}, and again with :plan once the plan
  is known."
  [s t who given-raw wanted?]
  (vec
   (for [id (sort-by str (store/ticket-ids s))
         :let [row (ticket-row s t id)]
         :when (and (nil? (:error row)) (not (:settled? row)))
         :let [ctx (ticket-ctx s id)
               shown (waiting/entry ctx t id who given-raw wanted?)]
         :when (and shown (empty? (*blocked-by* s t id (:state ctx))))]
     shown)))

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

(defn given-pairs
  "The [key value] of every `k=v` among the positionals `pos`."
  [pos]
  (for [kv pos :when (str/includes? kv "=")] (str/split kv #"=" 2)))

(defn filters
  "The positionals of `pos` that select definitions and tickets."
  [pos]
  (vec (remove #(str/includes? % "=") pos)))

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

(defn- sign-rows!
  "Sign the listed `definitions` and `tickets` in the store `s`, and print
  what each became."
  [s {:keys [definitions tickets]} opts]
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
                    (name stage))))))

(defn- differences
  "Where the ticket row `checked`, derived from verified events, differs
  from the row `shown`, one phrase each; empty when both have the same
  canonical form. `checked` is nil when the ticket waits for nothing."
  [shown checked]
  (let [text #(canonical/emit (dissoc % :pin))
        heads-text #(str/join "+" (map shash (sort %)))
        differ (fn [label a b] (when (not= a b) (str label ": listed " a ", checked " b)))
        value (fn [steps path] (if-let [[_ v] (find steps path)] (pr-str v) "nothing"))]
    (cond
      (nil? checked) ["nothing on it waits for you"]
      (= (text shown) (text checked)) []
      :else
      (let [[a b] (map #(into {} (:steps %)) [shown checked])]
        (or (seq (keep identity
                       (concat (for [k [:title :process :stage :definition]]
                                 (differ (name k) (pr-str (k shown)) (pr-str (k checked))))
                               [(differ "heads" (heads-text (:heads shown)) (heads-text (:heads checked)))]
                               (for [path (distinct (map first (concat (:steps shown) (:steps checked))))]
                                 (differ (show-path path) (value a path) (value b path))))))
            ["its facts are listed in another order"])))))

(defn- pinned-content-problem
  "Why the definition the ticket `id` derives under is not the one its
  events pin, or nil: the archived file must hold the content its name
  promises, or the plan was drawn under other rules."
  [s id]
  (let [{:keys [process state]} (ticket-ctx s id)
        pinned (:process-hash state)]
    (when (and pinned (not= pinned (process/process-hash process)))
      (str "the content served as its definition " (shash pinned) " does not hash to that"))))

(defn sign-shown!
  "Sign the rows `shown` ({:definitions :tickets :given}) that a server
  listed, over the checked store `s` that holds their tickets, and
  nothing else. Every definition and every ticket is planned again here
  from verified events, with the passed values `:given`; unless each
  comes out exactly as it was shown, the command dies before the key is
  used. What is signed are the rows derived here, never the served ones."
  [s t {:keys [definitions tickets given]} opts]
  (let [who (actor opts)
        items (set (map #(select-keys % [:process :hash]) definitions))
        ids (set (map (comp str :id) tickets))
        checked {:definitions (:definitions (waiting/definitions who items (dc/definition-standing items)))
                 :tickets (waiting-tickets s t who given (comp boolean ids :id))}
        by-id (into {} (map (juxt :id identity)) (:tickets checked))
        problems (concat
                  (for [{:keys [process hash]} (remove (set (:definitions checked)) definitions)]
                    (str "definition " process " is not what the list showed (" (shash hash)
                         "… does not wait for you)"))
                  (for [{:keys [id] :as row} tickets
                        :let [why (or (seq (differences row (by-id id)))
                                      (some-> (pinned-content-problem s id) list))]
                        :when why]
                    (str (subs (str id) 0 8) " is not what the list showed (" (str/join "; " why) ")")))]
    (when (seq problems)
      (die (str "signed nothing: " (str/join ", " problems) "; review again")))
    (sign-rows! s checked opts)))

(defn review!
  "The flow of `tik review` with the positionals and options `parsed`:
  draw the list, print it, ask, sign. `listing`, a function of the actor,
  the passed [key text] pairs and the filters, answers {:definitions
  :unlinted :tickets} as tik.waiting/listing does; `sign!` signs the rows
  it is given, {:definitions :tickets :given}."
  [{:keys [pos opts]} listing sign!]
  (let [who (actor opts)
        given (given-pairs pos)
        {:keys [definitions unlinted tickets]} (listing who given (filters pos))
        total (+ (count definitions) (count tickets))]
    (print-unlinted! unlinted)
    (binding [*out* *err*]
      (doseq [p (waiting/unmatched-pins (filters pos) tickets)]
        (println (str "tik review: " (subs p 0 (min 8 (count p))) " no longer waits with the plan its"
                      " pin names, so the pin selects nothing; review it again"))))
    (cond
      (emit-data opts {:definitions definitions :tickets tickets}) nil

      (zero? total) (println "nothing waits for" who)

      :else
      (do
        (print-list definitions tickets)
        (when-not (:list opts)
          (when (and (seq definitions) (nil? (signing-key opts)))
            (die "publishing a definition needs a key: pass --key or set TIK_KEY"))
          (when (and (:batch opts) (seq tickets))
            (when (nil? (signing-key opts))
              (die "a batch review signs its delegation: pass --key or set TIK_KEY"))
            (registry-id (the-store) opts))
          (if (or (:yes opts) (confirmed? total who))
            (sign! {:definitions definitions :tickets tickets :given given})
            (println "signed nothing")))))))

(defn cmd-review
  "review [k=v …] [PROCESS|TICKET …] [--list] [--yes]: list what waits on
  this actor alone, then sign it in one batch."
  [{:keys [opts] :as parsed}]
  (let [s (the-store)]
    (review! parsed
             (fn [who given filters]
               (let [wanted? (waiting/wanted-fn filters)]
                 (assoc (waiting/definitions who wanted? (dc/definition-standing wanted?))
                        :tickets (waiting-tickets s (now) who given wanted?))))
             (fn [shown] (sign-rows! s shown opts)))))
