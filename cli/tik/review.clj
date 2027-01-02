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

  With `--batch` (ADR 0068) the reviewer's key signs one delegation on the
  identity registry instead of every fact: the delegation names the
  SHA-512 digest of each fact event the plans record, so the one signature
  covers their exact bytes, and a security key is touched once for the
  whole list. The fact events carry no signature of their own.

  Porcelain over explain and the whatif fold: it reads derivations and
  writes ordinary signed facts, and stores nothing of its own."
  (:require [briko.sshsig :as sshsig]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [actor]]
            [tik.cli-core :refer [append!* append-covered!* archive-process! check-covered! die load-process named-process now publish-definition!
                                  registry-events resolve-id root
                                  signing-key the-store ticket-ctx
                                  ticket-row]]
            [tik.canonical :as canonical]
            [tik.credit :as credit]
            [tik.dag :as dag]
            [tik.delegation :as delegation]
            [tik.delegation-trust :as delegation-trust]
            [tik.derivation-cache :as dc]
            [tik.event :as event]
            [tik.definition :as definition]
            [tik.inspect :as inspect]
            [tik.pick :as pick]
            [tik.process :as process]
            [tik.render :refer [emit-data shash]]
            [tik.review-view :as view]
            [tik.sign :as sign]
            [tik.stage :as stage]
            [tik.store.protocol :as store]
            [tik.waiting :as waiting]))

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

(defn touch-key
  "The security key that adds the touch signature a store with
  `{:delegation {:require-touch true}}` asks of a delegation: --touch-key,
  else TIK_TOUCH_KEY, else nil. A review is the maintainer's own
  command and never runs inside a multi-store backend's store context,
  so the variable is read from the environment."
  [opts]
  (let [k (or (:touch-key opts) (System/getenv "TIK_TOUCH_KEY"))]
    (when-not (str/blank? (str k)) (str k))))

(defn- event-bytes
  "The bytes the event `e` is stored as."
  ^bytes [e]
  (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8"))

(defn touch-signature
  "The touch signature of the delegation `d` (ADR 0055 point 10): an
  SSHSIG by the security key in `key` over the delegation's stored bytes
  in the tik-event namespace, {:name :signature}. It adds user presence
  beside the delegator's composite signature and never trusts a
  delegation alone. Dies, before anything is stored, when the key is not
  a security key or `actors` does not register it for the delegator,
  since a touch no reader credits leaves the batch untrusted."
  [key d]
  (let [bytes (event-bytes d)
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

(defn- batch-events
  "The fact events that record the steps of `tickets` as `who`, in order.
  A ticket's first event has the heads the reviewer was shown as its
  parents, and each further one the event before it."
  [who tickets]
  (into []
        (mapcat (fn [{:keys [id heads steps]}]
                  (rest (reductions (fn [prev [path value]]
                                      (event/assert-fact
                                       {:ticket id :actor who :at (now)
                                        :parents (if prev #{(:event/id prev)} heads)
                                        :path path :value value}))
                                    nil
                                    steps))))
        tickets))

(defn approve-batch!
  "Record every step of `tickets` under one signature of the reviewer's
  key: a delegation on the identity registry that names the SHA-512 digest
  of each fact event (ADR 0068). The events are built first and carry no
  signature of their own; the delegation is stored before them, so the
  store never holds one that nothing covers. A store that requires a touch
  gets the security key's touch signature beside the delegation
  (`touch-signature`), made before anything is stored.

  Everything that can refuse a fact event for the store's policies runs
  before the delegation is signed. A stop after the delegation is stored
  leaves digests that name no stored event, which credit nothing; the
  facts that were not written wait in the next review. Returns the
  delegation event."
  [s tickets opts]
  (let [who (actor opts)
        reg (registry-id s opts)
        stale (moved tickets (into {} (for [{:keys [id]} tickets]
                                        [id (set (dag/heads (store/events s id)))])))
        _ (when (seq stale)
            (die (str "signed nothing: " (str/join ", " (map #(subs (str %) 0 8) stale))
                      " changed after the list was drawn; review again")))
        n (reduce + 0 (map (comp count :steps) tickets))
        _ (when (< (long delegation/max-digests) (long n))
            (die (str "signed nothing: the list sets " n " facts and one delegation names at most "
                      delegation/max-digests "; name the processes or tickets to review now, as in"
                      " tik review --batch <PROCESS|TICKET> …")))
        events (batch-events who tickets)
        _ (run! check-covered! events)
        d (event/add-attestation
           {:ticket reg :actor who :at (now)
            :parents (dag/heads (store/events s reg))
            :claim {:claim delegation/claim-type
                    :delegation/events (into #{} (map (comp delegation/digest event-bytes)) events)}})
        touch (when (:require-touch (delegation-trust/policy (root)))
                (touch-signature (or (touch-key opts)
                                     (die (str "this store requires a touch on every delegation"
                                               " (oidc.edn :require-touch): pass --touch-key"
                                               " or set TIK_TOUCH_KEY to a security key"
                                               " - nothing was written")))
                                 d))]
    (append!* s d opts)
    (when touch
      (store/put-sidecar! s reg (:name touch) (:signature touch)))
    ;; a derivation read before this one signature knows no delegation
    (credit/refresh-delegations!)
    (run! #(append-covered!* s %) events)
    d))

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
                       (str process " → " (name stage)) (view/visible title)))
      (doseq [[path value] steps]
        (println (str "       " (show-path path) " = " (pr-str value)))))))

(defn- confirmed?
  "Ask whether to sign all `n` as `who`, and whether the answer was yes."
  [n who]
  (print (str "Sign all " n " as " who "? [y/N] "))
  (flush)
  (contains? #{"y" "Y" "yes"} (some-> (read-line) str/trim)))

(defn sign-rows!
  "Sign the listed `definitions` and `tickets` of `rows` in the store `s`,
  and answer `rows`. `tell` is called with a line once a definition is
  published and once a batch's delegation is stored: a caller whose store
  is the one that counts prints it, and one that still has to send what
  was signed does not."
  [s {:keys [definitions tickets] :as rows} opts tell]
  (doseq [{nm :process} definitions]
    (sign-definition! (signing-key opts) nm)
    (tell (str "published " nm)))
  (if (and (:batch opts) (seq tickets))
    (let [d (approve-batch! s tickets opts)]
      (tell (str "approved " (count (get-in d [:event/body :delegation/events]))
                    " fact(s) on " (count tickets) " ticket(s) under delegation "
                    (shash (:event/id d)) "… (one signature over their SHA-512 digests)")))
    (doseq [p tickets] (approve! s p opts)))
  rows)

(defn- print-results!
  "Print what each signed ticket of `tickets` became in the store `s`."
  [s tickets]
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
  used. What is signed are the rows derived here, never the served ones,
  and they are the answer. `tell` is the one of `sign-rows!`."
  [s t {:keys [definitions tickets given]} opts tell]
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
    (sign-rows! s checked opts tell)))

(defn- published-before
  "The published definition that the definition `hash` with the id `id`
  replaces, for `definition-view`: {:process :hash :publishers :count}, or
  nil. Of the archived definitions of that id somebody published, it is
  one of the highest version, by the lowest hash."
  [id hash]
  (let [known (for [^java.io.File f (.listFiles (io/file (root) "processes" "by-hash"))
                    :let [[_ h] (re-matches #"(sha256-[0-9a-f]{64})\.edn" (.getName f))]
                    :when (and h (not= h hash))
                    :let [proc (try (canonical/parse (slurp f)) (catch clojure.lang.ExceptionInfo _ nil))]
                    :when (and (map? proc) (= id (:process/id proc)) (int? (:process/version proc)))]
                {:process proc :hash h})
        published (fn [[_ same]]
                    (seq (for [{h :hash :as d} (sort-by :hash same)
                               :let [{:keys [archived publishers]} (definition/publication h)]
                               :when (and archived (seq publishers))]
                           (assoc d :publishers publishers))))
        same (some published (sort-by (comp - key) (group-by (comp :process/version :process) known)))]
    (some-> (first same) (assoc :count (count same)))))

(defn- inspect-definition
  "The view of the listed definition `row` for `who`, or why it is not
  what the list says."
  [who {nm :process :keys [hash]}]
  (let [proc (named-process nm)]
    (if (= hash (process/process-hash proc))
      {:view (view/definition-view {:name nm :hash hash :process proc}
                                   (published-before (:process/id proc) hash) who)}
      {:changed (str "the definition " nm " has other content now")})))

(defn- inspect-ticket
  "The view of the listed ticket `row` for `who`, derived from the events
  of `s` at `t`, or why it is not what the list says. `given` holds the
  passed [key text] pairs."
  [s t who given {:keys [id] :as row}]
  (let [ctx (ticket-ctx s id)]
    (if-let [why (or (seq (differences row (waiting/entry ctx t id who given (constantly true))))
                     (some-> (pinned-content-problem s id) list))]
      {:changed (str/join "; " why)}
      {:view (view/ticket-view ctx t row who)})))

(defn inspect-rows
  "What tik.pick/run! shows of the listed `rows` ({:process :hash :pin} and
  tickets), by :pin: {:view v}, derived from the store `s`, or {:changed
  why}. A row that no longer derives has changed."
  [s who given rows]
  (into {}
        (for [{:keys [id pin] :as row} rows]
          [pin (try (if id (inspect-ticket s (now) who given row) (inspect-definition who row))
                    (catch clojure.lang.ExceptionInfo e
                      (if (:reason (ex-data e)) {:changed (ex-message e)} (throw e))))])))

(defn refuse-pick-with!
  "End the command when `opts` ask for --pick beside an option that leaves
  nobody to choose."
  [opts]
  (when (:pick opts)
    (when-let [other (first (filter opts [:yes :list :edn :format]))]
      (die (str "tik review --pick asks which items to sign, so it does not go with --" (name other))))))

(defn- announced
  "How many of the items the pins among `filters` name are missing from the
  listed `rows`, as a line for the header of --pick, or nil when none is.
  A pin without a plan names the row whose pin adds one."
  [filters rows]
  (let [pins (filter #(str/includes? % "@") filters)
        listed (map :pin rows)
        gone (remove (fn [p] (some #(or (= p %) (str/starts-with? % (str p "+plan-"))) listed)) pins)]
    (when (seq gone)
      (str (count gone) " of " (count pins) " announced items changed or no longer wait"))))

(defn- choose
  "What of the listed `rows` ({:definitions :tickets}) to sign as `who`:
  those the reviewer picks, or all of them after --yes or the reviewer's
  yes, or nil."
  [rows who {:keys [pick yes]} notice inspect]
  (cond
    pick (pick/run! rows who notice inspect)
    (or yes (confirmed? (+ (count (:definitions rows)) (count (:tickets rows))) who)) rows))

(defn review!
  "The flow of `tik review` with the positionals and options `parsed`:
  draw the list, print it, ask, sign. `listing`, a function of the actor,
  the passed [key text] pairs and the filters, answers {:definitions
  :unlinted :tickets} as tik.waiting/listing does; `sign!` signs the rows
  it is given, {:definitions :tickets :given}. With --pick the reviewer
  chooses the rows in tik.pick, which shows each as `inspect`, a function
  of the actor, the passed pairs and rows, answers it (`inspect-rows`).
  Answers what `sign!` does, or nil when nothing was to be signed."
  [{:keys [pos opts]} listing sign! inspect]
  (let [who (actor opts)
        given (given-pairs pos)
        {:keys [definitions unlinted tickets]} (listing who given (filters pos))
        total (+ (count definitions) (count tickets))]
    (print-unlinted! unlinted)
    (when-not (and (:pick opts) (pos? total))
      (binding [*out* *err*]
        (doseq [p (waiting/unmatched-pins (filters pos) tickets)]
          (println (str "tik review: " (subs p 0 (min 8 (count p))) " no longer waits with the plan its"
                        " pin names, so the pin selects nothing; review it again")))))
    (cond
      (emit-data opts {:definitions definitions :tickets tickets}) nil

      (zero? total) (println "nothing waits for" who)

      :else
      (do
        (when-not (:pick opts) (print-list definitions tickets))
        (when-not (:list opts)
          (when (and (seq definitions) (nil? (signing-key opts)))
            (die "publishing a definition needs a key: pass --key or set TIK_KEY"))
          (when (and (:batch opts) (seq tickets))
            (when (nil? (signing-key opts))
              (die "a batch review signs its delegation: pass --key or set TIK_KEY"))
            (registry-id (the-store) opts))
          (if-let [chosen (choose {:definitions definitions :tickets tickets} who opts
                                  (announced (filters pos) (concat definitions tickets)) (partial inspect who given))]
            (sign! (assoc chosen :given given))
            (println "signed nothing")))))))

(defn local-listing
  "The `listing` of `review!` over the store `s` itself."
  [s]
  (fn [who given filters]
    (let [wanted? (waiting/wanted-fn filters)]
      (assoc (waiting/definitions who wanted? (dc/definition-standing wanted?))
             :tickets (waiting-tickets s (now) who given wanted?)))))

(defn cmd-review
  "review [k=v …] [PROCESS|TICKET …] [--list] [--yes] [--pick]: list what
  waits on this actor alone, then sign it in one batch. With --pick the
  marked rows are planned again after the reviewer's yes, and a change to
  one of them stops the signing (`sign-shown!`)."
  [{:keys [opts] :as parsed}]
  (refuse-pick-with! opts)
  (let [s (the-store)]
    (review! parsed
             (local-listing s)
             (fn [shown]
               (print-results! s (:tickets (if (:pick opts)
                                             (sign-shown! s (now) shown opts println)
                                             (sign-rows! s shown opts println)))))
             (fn [who given rows] (inspect-rows s who given rows)))))
