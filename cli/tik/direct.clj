;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.direct
  "Direct server mode (ADR 0062): a store entry of the host's registry
  with `:mode :direct` names a tik server that holds the store, and this
  host keeps none of it. Every verb is one or a few authenticated
  requests below `<url>/v1/`:

  - a read (`ls`, `board`, `next`, `status`, `explain`, `log`, `show`,
    `agent actions`) asks for the server's derivation and renders it;
  - a write (`set`, `retract`, `dispute`, `attest`, `comment`, `attach`,
    `new`, `agent set|attest`) asks the server to `prepare` the event of
    its intent, refuses to sign bytes that are not that intent
    (tik.prepare), signs them with the actor's own key and `submit`s
    them through the server's admission gate;
  - `show <process>` reads the definitions with their signatures and the
    trust inputs, and asks `prepare` whether the actor may pin the
    definition; it drops the event that answers, unsigned;
  - `process sign` signs a definition here and `PUT`s it with its
    signature;
  - `verify <id>` and `witness <id>` fetch the ticket, the identity
    registry and the trust inputs, check them as a replica's pull does
    and derive locally, and `witness` countersigns only heads it checked;
  - `probe`, `review` and `sign` fetch the tickets they act on the same
    way, run the local verb over them in that private store and submit
    the events and sidecars it wrote, which the server's admission gate
    judges as it judges a prepared event (`review --batch` is refused);
    `review` prints the list the server draws, in one request, and
    fetches only the tickets it is about to sign, which it plans again
    and signs only when each plan is the one it printed. `review --pick`
    also fetches each ticket it shows, into a private store of its own.
    Right before a review submits, the server names the heads of the
    tickets again, and nothing is sent when one of them moved. After it
    the client reads the signed tickets once more and derives what each
    became, and only then prints a result (tik.review-result);
  - `rollout` and `recur` run the same way over the tickets of their
    process, mint here and submit the new tickets; a population comes from
    the populations.edn the server serves, and its :command, like a
    definition's :scope, runs only as a script the server serves.

  The client keeps no events, sidecars, definitions, outbox or cache. A
  verb that cannot reach the server, cannot authenticate, or is answered
  with a malformed message exits 69 (EX_UNAVAILABLE) naming the server;
  a refusal by the server exits 3 with its reason. Nothing is queued and
  nothing falls back to a replica or a checkout on disk."
  (:require [briko.exit :as exit]
            [briko.fs :as bfs]
            [briko.http :as http]
            [tik.admin :as admin]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.admit :as admit]
            [tik.args :refer [parse-key]]
            [tik.audit :as audit]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.compose :as compose]
            [tik.context :as context]
            [tik.credit :as credit]
            [tik.dag :as dag]
            [tik.definition :as definition]
            [tik.dispatching :as dispatching]
            [tik.draw :as draw]
            [tik.event-signature :as event-signature]
            [tik.explain :as explain]
            [tik.object-signature :as object-signature]
            [tik.prepare :as prepare]
            [tik.process :as process]
            [tik.ranking :as ranking]
            [tik.reduce :as red]
            [tik.register :as register]
            [tik.remote :as remote]
            [tik.role-source :as membership]
            [tik.sync-wire :as wire]
            [tik.review :as review]
            [tik.review-result :as result]
            [tik.render :refer [emit-data output-format paint-explain paint-stage sid shash tint]]
            [tik.store-registry :as registry]
            [tik.stage :as stage]
            [tik.storeops :as storeops]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.text :refer [safe-name]]
            [tik.waiting :as waiting]
            [tik.witness-mark :as witness-mark])
  (:import (java.net URLEncoder)
           (java.time Instant)))

(set! *warn-on-reflection* true)

(def unavailable
  "The exit code of a verb whose server could not be reached, could not
  authenticate it or answered nonsense: EX_UNAVAILABLE of sysexits.h,
  apart from 3, a refusal the server gave."
  69)

(def refused
  "The exit code of a write or read the server refused."
  3)

(def read-verbs #{"ls" "board" "next" "status" "explain" "log" "show"})
(def write-verbs #{"set" "retract" "dispute" "attest" "comment" "attach" "new"})

(def served-verbs
  "Every verb direct mode serves through the server."
  (into (into read-verbs write-verbs) #{"agent" "verify" "witness" "process" "probe" "review" "sign" "reprocess"
                                                "dispatch" "rollout" "recur"}))

(def store-free-verbs
  "The verbs that read no store themselves and run as they do anywhere.
  `dispatch` is one only for the subcommands that ask no store
  (`store-free?`); they start this CLI for the logs they need."
  #{"help" "version" "lint" "test" "sim" "keys" "key" "author" "skill" "mcp-auth" "dispatch"})

(defn store-free?
  "Does `cmd` with the positionals `pos` read no store itself?"
  [cmd pos]
  (and (contains? store-free-verbs cmd)
       (not (and (= "dispatch" cmd) (remote/asks-store? pos)))))

;; ------------------------------------------------------------ the entry

(defn entry
  "The registry entry this invocation selects when it is in direct mode,
  else nil. TIK_ROOT, a bound store context or a bound root decide the
  store before the registry does, so none of them is ever direct."
  []
  (when-not (or core/*root* (:root context/*store*))
    (let [e (registry/named-entry)]
      (when (= :direct (:mode e)) e))))

(defn- fail!
  "Print `msg` to stderr and end the command with `code`."
  [code & msg]
  (binding [*out* *err*] (println (apply str "tik: " msg)))
  (core/exit! code))

(defn acting-entry
  "The entry this invocation acts through: `e`, or, when --actor or
  TIK_ACTOR (the flag first) names another actor, the direct entry of the
  registry that serves the same :url as that actor. An actor no such
  entry holds a key for is refused: the server answers only for the
  actor the connection proves."
  [e opts]
  (let [[via wanted] (cond (:actor opts) ["--actor" (str (:actor opts))]
                           (not (str/blank? (context/env "TIK_ACTOR"))) ["TIK_ACTOR" (context/env "TIK_ACTOR")])]
    (if (or (nil? wanted) (= wanted (str (:actor e))))
      e
      (or (registry/direct-entry-for-actor (registry/read-registry) e wanted)
          (fail! 1 "store " (:name e) " acts as " (:actor e) " in direct mode; " via " " wanted
                 " names an actor no direct entry of " (:url e)
                 " holds a key for, and the server answers only for the actor its connection proves")))))

(defn- client
  "How this command reaches the server of entry `e`, as the actor
  `acting-entry` chooses. That entry's key proves the connection; --key
  or TIK_KEY may name another key of the same actor for what it signs,
  such as the dedicated witness key. When `actor-free?`, --actor names
  whom the read is about rather than who asks, so it chooses no entry."
  [e0 opts transport & [actor-free?]]
  (let [e (acting-entry e0 (cond-> opts actor-free? (dissoc :actor)))
        actor (:actor e)
        conn (or (registry/remote-key e) (context/env "TIK_KEY") (:key opts))
        ;; TIK_KEY belongs to the actor the environment names; an entry
        ;; chosen for another actor signs with its own key.
        key (or (:key opts) (when (identical? e e0) (context/env "TIK_KEY")) conn)]
    (when (str/blank? key)
      (fail! 1 "store " (:name e) " signs every request with its actor's key: :key in the registry, --key or TIK_KEY"))
    (let [url (str/replace (:url e) #"/+$" "")]
      {:url url :origin url :store (:name e) :actor actor :key conn :signing-key key :transport transport
       :anchor (:anchor e)
       :register-root (:register-root e)})))

(defn- unavailable!
  [c why]
  (fail! unavailable (:url c) " is unavailable: " why
         " - direct mode has no offline mode, and nothing was queued"))

(defn- request
  "One request of the server's v1 API: [status message]. A server that
  cannot be reached or answers with no sync message ends the command
  with exit 69."
  [c method path & [body opts]]
  (try (remote/call c method (str "v1/" path) body opts)
       (catch clojure.lang.ExceptionInfo e
         (if (#{:remote/unreachable :remote/malformed} (:reason (ex-data e)))
           (unavailable! c (ex-message e))
           (throw e)))))

(defn- judged
  "What the answer [status message] to `path` comes to: {:msg m} for a 200,
  else {:code :why}, the exit code of a command it ends and the reason. A
  401 is 69 (it cannot authenticate), any other refusal 3. :lost? marks a
  200 that says nothing, after which the request may have taken effect."
  [c path [status msg]]
  (cond
    (and (= 200 status) (map? msg)) {:msg msg}
    (= 200 status) {:code unavailable :lost? true :why (str "it answered " path " with a malformed message")}
    (= 401 status) {:code unavailable
                    :why (str "it refused the connection's assertion ("
                              (or (when (map? msg) (get msg "error")) "no reason given") ")")}
    :else {:code refused
           :why (str (:url c) " refused " path " (" status "): "
                     (or (when (map? msg) (str (get msg "error") (some->> (get msg "detail") (str ": "))))
                         "no reason given"))}))

(defn- stop!
  "End the command as the {:code :why} of a request that failed says."
  [c {:keys [code why]}]
  (if (= unavailable code) (unavailable! c why) (fail! code why)))

(defn- answer!
  "The message of a 200 answer to `path`; any other ends the command, as
  `judged` says."
  [c path answer]
  (let [{:keys [msg] :as j} (judged c path answer)]
    (or msg (stop! c j))))

(defn- attempt
  "`judged` of one request of the server's v1 API, for a caller that goes
  on without an answer: one that did not arrive or does not read is
  {:code 69 :why :lost? true :unread? true}."
  [c method path body]
  (let [r (try (remote/call c method (str "v1/" path) body)
               (catch clojure.lang.ExceptionInfo e
                 (if (#{:remote/unreachable :remote/malformed} (:reason (ex-data e)))
                   {:code unavailable :lost? true :unread? true :why (ex-message e)}
                   (throw e))))]
    (if (map? r) r (judged c path r))))

(defn- get! [c path] (answer! c path (request c :get path)))
(defn- post! [c path msg] (answer! c path (request c :post path msg)))

(defn- query [params]
  (let [ps (for [[k v] params :when (some? v)]
             (str k "=" (URLEncoder/encode (str v) "UTF-8")))]
    (if (seq ps) (str "?" (str/join "&" ps)) "")))

(defn- read-edn [text]
  (edn/read-string {:readers canonical/edn-readers :default (fn [_ v] v)} text))

(defn- derivation
  "The parsed EDN and the receipts in `msg`, the answer to the derived
  read `path`."
  [c path msg]
  (let [text (get msg "edn")]
    (when-not (string? text) (unavailable! c (str "it answered " path " with no derivation")))
    ;; what the server left out of the listing, as a one-shot command
    ;; names it on its own stderr
    (binding [*out* *err*]
      (doseq [{:strs [ticket reason]} (get msg "skipped")
              :when (string? ticket)]
        (println (str "skipping " (sid ticket) ": " reason))))
    {:data (try (read-edn text) (catch Exception _ (unavailable! c (str "it answered " path " with unreadable EDN"))))
     :receipts (get msg "receipts")}))

(defn- derived
  "The parsed EDN and the receipts of the derived read `path`."
  [c path & [params]]
  (derivation c path (get! c (str path (query params)))))

(defn- ticket-ref
  "`ref` as the server's ticket routes take it: a full id, or a prefix
  the server resolves."
  [ref]
  (let [ref (str ref)]
    (cond
      (parse-uuid ref) (str (parse-uuid ref))
      (re-matches #"[0-9a-f-]{1,36}" ref) ref
      :else (fail! 1 "'" ref "' is no ticket id or prefix"))))

(defn- ticket-read
  "The derived read `lens` of the one ticket `ref` names, in one request:
  the server resolves a prefix on every ticket route, so the answer to
  the read is also the answer to which ticket was meant. A prefix that
  names no single ticket is refused in the words of a status read of it,
  whichever lens asked; any other refusal names what was asked, its query
  included."
  [c lens ref & [params]]
  (let [ref (ticket-ref ref)
        path (str lens "/" ref)
        asked (str path (query params))
        [_ msg :as answer] (request c :get asked)
        shown (if (and (map? msg) (= "read/no-ticket" (get msg "error")) (not (parse-uuid ref)))
                (str "status/" ref)
                asked)]
    (derivation c path (answer! c shown answer))))

(defn- ticket-id
  "The full id of the one ticket `ref` names on the server."
  [c ref]
  (or (parse-uuid (ticket-ref ref))
      (some-> (get-in (ticket-read c "status" ref) [:receipts 0 "ticket"]) parse-uuid)
      (fail! refused "no unique ticket matching '" ref "'")))

;; ------------------------------------------------------------ reads

(defn- print-ls [opts rows]
  (when-not (emit-data opts rows)
    (doseq [{:keys [id current title settled?]} rows
            :let [current (set current)]]
      (println (tint "2" (sid id))
               (paint-stage (format "%-24s" (str/join "," (map name (sort-by str current))))
                            settled? (contains? current :parked))
               title))
    (when (empty? rows) (println "no matching tickets"))))

(defn- print-explain [opts blocks]
  (when-not (emit-data opts blocks)
    (let [stages (remove :uncredited blocks)]
      (if (seq stages)
        (print (paint-explain (explain/render stages)))
        (println "nothing on the frontier - tik status names the reached stages"))
      (core/print-uncredited (some :uncredited blocks)))))

(defn- print-status [opts {:keys [ticket title rules current reached facts blocks uncredited] :as data}]
  (when-not (emit-data opts data)
    (println "ticket: " ticket)
    (println "title:  " title)
    (println "rules:  " (:process rules) (str "v" (:version rules))
             (str "(pinned @ " (some-> (:hash rules) shash) "…)"))
    (println "stage:  " (str/join ", " (map name current))
             (str "(reached: " (str/join ", " (map name reached)) ")"))
    (core/print-uncredited uncredited)
    (println "facts:")
    (doseq [[path {:keys [status value by note]}] (sort-by (comp pr-str key) facts)]
      (println " " path "=" (pr-str value)
               (case status
                 :present (str "(by " by ")")
                 :disputed (str "[DISPUTED by " by ": " note "]")
                 :retracted (str "[retracted by " by "]")
                 :conflicted "[CONFLICTED]"
                 "")))
    (println)
    (print (paint-explain (explain/render blocks)))))

(defn- print-log [opts entries]
  (when-not (emit-data opts entries)
    (doseq [{:keys [at type actor body derived]} entries]
      (println (str at) (name type) actor (pr-str body))
      (doseq [stage-id derived]
        (println (str at) "derived —" (str "stage " stage-id " became reachable"))))))

(defn- print-next [opts {:keys [items waiting] :as inbox}]
  (when-not (emit-data opts inbox)
    (if (empty? items)
      (println "Nothing actionable right now.")
      (doseq [{:keys [action who unlocks]} items]
        (println (format "%-42s unlocks %d"
                         (str (tint "1" (str (name (first action)) " " (pr-str (second action))))
                              (when (not= :anyone who)
                                (tint "2" (str "  (" (str/join ", " (sort who)) ")"))))
                         (count unlocks)))
        (doseq [{:keys [ticket stage hint]} unlocks]
          (println (str "    " (sid ticket) " -> " stage (when hint (str "  (see: " hint ")")))))))
    (when (seq waiting)
      (println (str "waiting: " (count waiting) " stage(s) gated on time or upstream stages")))))

(defn- print-ranking
  "The ranked list of the request `asked` (tik.ranking/asked), drawn by
  the server in one request (POST rank)."
  [c opts {:keys [role order readings]}]
  (let [[status _ :as r] (request c :post "rank" {"role" (pr-str role)
                                                  "order" (canonical/emit order)
                                                  "readings" (canonical/emit readings)})]
    (when (= 404 status)
      (fail! refused (:url c) " is too old to rank: it has no route for tik next --rank"))
    (let [text (get (answer! c "rank" r) "edn")
          data (try (canonical/parse text) (catch clojure.lang.ExceptionInfo _ nil))]
      (if (and (map? data) (every? #(vector? (get data %)) [:ranked :held :unowned :off :unread]))
        (ranking/print-answer opts data)
        (unavailable! c "it answered rank with a malformed list")))))

(defn- definitions-of
  "The definition files of the GET definitions answer `msg`:
  {[\"named\"|\"archived\" name] bytes}."
  [msg]
  (into {} (for [k ["named" "archived"]
                   {:strs [name bytes]} (get msg k)
                   :when (and (string? name) (bytes? bytes))]
               [[k name] bytes])))

(defn- definitions [c] (definitions-of (get! c "definitions")))

(defn- probe-files
  "The probe scripts and their helpers of the GET definitions answer
  `msg`: {name {:bytes bytes :executable boolean}}, each checked against
  the digest the server states for it, so a probe runs with the files the
  server holds beside the definitions. An answer with a name outside
  wire/probe-path?, or whose names do not form one tree of files, is
  refused whole."
  [c msg]
  (let [entries (get msg "probes")
        names (map #(get % "name") entries)
        _ (doseq [n names :when (not (wire/probe-path? n))]
            (fail! refused (:url c) " serves a probe file under the name " (pr-str n)
                   ", which is not a plain path below probes/"))
        directories (set (for [n names
                               parent (rest (take-while some? (iterate #(second (re-matches #"(.+)/[^/]+" %)) n)))]
                           parent))]
    (doseq [[n times] (frequencies names)]
      (when (< 1 (long times))
        (fail! refused (:url c) " serves the probe file " n " more than once"))
      (when (directories n)
        (fail! refused (:url c) " serves the probe file " n " as a directory of other probe files too")))
    (into {} (for [{:strs [name bytes digest executable]} entries]
               (if (and (bytes? bytes) (= digest (canonical/address-of-bytes bytes)))
                 [name {:bytes bytes :executable (true? executable)}]
                 (fail! refused (:url c) " serves the probe file " name
                        " with content that does not hash to the digest it states"))))))

(defn- populations-bytes
  "The populations.edn of the GET definitions answer `msg`, checked
  against the digest the server states for it, or nil when it serves
  none."
  ^bytes [c msg]
  (when-let [{:strs [bytes digest]} (get msg "populations")]
    (if (and (bytes? bytes) (= digest (canonical/address-of-bytes bytes)))
      bytes
      (fail! refused (:url c) " serves populations.edn"
             " with content that does not hash to the digest it states"))))

(defn- definition-file
  "The definition file `n` names on this host, or nil."
  ^java.io.File [n]
  (let [f (io/file (str n))]
    (when (and (str/ends-with? (str n) ".edn") (.isFile f)) f)))

(defn- named-definition
  "The definition the server serves as processes/<n>.edn, or a definition
  file `n` names on this host. `served` is the server's `definitions`,
  fetched when needed if the caller has none."
  ([c n] (named-definition c n (when-not (definition-file n) (definitions c))))
  ([c n served]
   (if-let [f (definition-file n)]
     (canonical/parse (slurp f))
     (if-let [bs (get served ["named" (str n ".edn")])]
       (canonical/parse (String. ^bytes bs "UTF-8"))
       (fail! refused (:url c) " serves no definition named " n)))))

(defn- trust-inputs
  "The trust inputs the server serves, [{name bytes digest}]; each must
  hash to the digest the server states for it."
  [c]
  (let [inputs (get (get! c "trust") "inputs")]
    (doseq [{:strs [name bytes digest]} inputs
            :when (not (and (string? name) (bytes? bytes)
                            (= digest (canonical/address-of-bytes bytes))))]
      (unavailable! c (str "its trust input " name " does not hash to the digest it states")))
    inputs))

(defn- private-dir
  "A new directory only its owner can enter, outside $XDG_STATE_HOME."
  ^java.io.File []
  (.toFile (java.nio.file.Files/createTempDirectory
            "tik-direct"
            (into-array java.nio.file.attribute.FileAttribute
                        [(java.nio.file.attribute.PosixFilePermissions/asFileAttribute
                          (java.nio.file.attribute.PosixFilePermissions/fromString "rwx------"))]))))

(defn- served-publication
  "`definition/publication` of `hash` in the server's store, judged here
  over the archived copy and signatures in `served` and the server's
  `actors`. A nil hash asks for nothing."
  [c served hash]
  (if (nil? hash)
    (definition/publication nil)
    (let [actors (some #(when (= "actors" (get % "name")) (get % "bytes")) (trust-inputs c))
          d (private-dir)
          by-hash (io/file d "processes" "by-hash")]
      (try
        (.mkdirs by-hash)
        (when actors (io/copy ^bytes actors (io/file d "actors")))
        (doseq [[[k n] bs] served
                :when (and (= "archived" k)
                           (or (= n (str hash ".edn")) (= hash (wire/archived-sidecar-target n))))]
          (io/copy ^bytes bs (io/file by-hash n)))
        (binding [core/*root* (str d)] (definition/publication hash))
        (finally (bfs/delete-tree! d))))))

(defn- mint-intent
  "The intent of a new ticket titled `title` that pins the definition
  `proc`, whose address is `hash`, under its own id, or under `proc-name`
  when its id is no name."
  [proc-name proc hash title]
  (let [id (:process/id proc)]
    {:verb :new :ticket (random-uuid) :title title
     :process (keyword (name (if (or (keyword? id) (string? id) (symbol? id)) id proc-name)))
     :process-hash hash}))

(defn- readable-intent
  "`intent`, with the label :definition in place of a process label that
  does not read back from its written form, such as one with a space. The
  server could not read such an intent, and the pin is judged by the
  definition's hash, whatever the label."
  [intent]
  (if (= intent (try (canonical/parse (canonical/emit intent)) (catch Exception _ nil)))
    intent
    (assoc intent :process :definition)))

(defn- pin-verdict
  "Why the server lets this connection's actor not mint `intent`, as
  {:reason :message}, or nil when it does. prepare judges the pin and
  stores nothing; the event it composes is dropped unsigned. An answer
  that is no judgement of the definition ends the command."
  [c intent]
  (let [[status msg :as answer] (request c :post "prepare" {"intent" (canonical/emit intent)})
        error (when (map? msg) (get msg "error"))]
    (if (and (string? error)
             (or (= 403 status)
                 (and (= 404 status) (= "prepare/no-definition" error))))
      {:reason (keyword error) :message (str (or (get msg "detail") error))}
      (do (when-not (bytes? (get (answer! c "prepare" answer) "event"))
            (unavailable! c "it answered prepare with no event"))
          nil))))

(defn- show [c {:keys [pos opts]}]
  (let [arg (or (first pos) (fail! 1 "usage: tik show <process|file.edn> [<id>]"))
        format (output-format opts)
        _ (when (and (second pos) (not= :human format))
            (fail! 1 definition/no-ticket-record))
        served (definitions c)
        proc (named-definition c arg served)
        reached (when-let [ref (second pos)]
                  (set (:reached (:data (ticket-read c "status" ref)))))
        status (when reached
                 (into {} (for [st (:process/stages proc) :let [id (:stage/id st)]]
                            [id (cond (reached id) :reached
                                      (every? reached (:after st [])) :frontier
                                      :else :blocked)])))
        {:keys [hash] :as address} (definition/address proc)
        standing (definition/record
                  {:proc proc :source (if (definition-file arg) {:file arg} {:name arg})
                   :actor (:actor c) :address address
                   :publication (served-publication c served hash)
                   :pin (when hash (pin-verdict c (readable-intent (mint-intent arg proc hash ""))))})]
    (when-not (emit-data opts standing)
      (println (tint "1" (str (safe-name (:process/id proc))
                              (when-let [v (:process/version proc)] (str "  (v" v ")")))))
      (definition/print-standing! standing)
      (println)
      (doseq [l (draw/process proc status)] (println l)))))

(defn- read-verb [c cmd {:keys [pos opts] :as parsed}]
  (case cmd
    ("ls" "board") (print-ls opts (:data (derived c "tickets" {"where" (:where opts)
                                                               "all" (when (:all opts) "true")})))
    "next" (if-let [asked (ranking/asked opts)]
             (print-ranking c opts asked)
             (print-next opts (:data (derived c "next" {"all" (when (:all opts) "true")}))))
    "status" (print-status opts (:data (ticket-read c "status" (first pos))))
    "explain" (print-explain opts (:data (ticket-read c "explain" (first pos)
                                                      {"actor" (some-> (:actor opts) str)})))
    "log" (print-log opts (:data (ticket-read c "log" (first pos))))
    "show" (show c parsed)))

;; ------------------------------------------------------------ writes

(def ^:private submit-tries
  "How often a submit whose answer was lost is sent again with the same
  bytes; submit is idempotent by id, so a repeat is harmless."
  3)

(defn- submitted
  "Submit `batch` with retries: {:rows [verdict row]}, or the {:code :why}
  of an `attempt` that got none. An answer whose verdicts are no lists of
  rows says nothing either, and the batch may be stored."
  [c batch]
  (loop [n 1]
    (let [{:keys [msg unread?] :as r} (attempt c :post "submit" batch)
          lists (map #(get msg %) ["events" "sidecars"])]
      (cond
        (and msg (every? #(and (sequential? %) (every? map? %)) lists)) {:rows (into [] cat lists)}
        msg {:code unavailable :lost? true :why "it answered submit with a malformed message"}
        (and unread? (< n submit-tries)) (recur (inc n))
        :else r))))

(defn- landed-unknown
  "The reason `why` a submit of `what` got no answer, and what follows."
  [why what]
  (str why "; whether " what " landed is unknown, and tik status shows it"))

(defn- submit!
  "Submit `batch` with retries; the verdict rows. When no answer arrives
  the command exits 69 saying the outcome is unknown."
  [c batch what]
  (let [{:keys [rows lost?] :as r} (submitted c batch)]
    (or rows (stop! c (cond-> r lost? (update :why landed-unknown what))))))

(defn- refusals-in
  "The refusals among the verdict rows `rows`, one submit's answer, or nil.
  A sidecar refused because the server holds other
  bytes under its name is no refusal when the answer reports its event
  present: a composite signature is randomized, so another client that
  minted the same event signed it with other bytes, and the gate verified
  those, under the key the name carries, when it stored them."
  [rows]
  (let [present (into #{} (comp (filter #(= "present" (get % "verdict"))) (keep #(get % "id"))) rows)
        signed? #(and (= ":sidecar/exists" (get % "reason"))
                      (contains? present (store/sidecar-target (get % "name"))))]
    (seq (remove signed? (filter #(= "refused" (get % "verdict")) rows)))))

(defn- refusal-reason
  "Why the verdict row `r` is a refusal."
  [r]
  (str (get r "reason") (some->> (get r "detail") (str ": "))))

(defn- write-refused
  "The {:code :why} of a submit whose answer carries the refusals `bad`."
  [c bad]
  {:code refused
   :why (str (:url c) " refused the write: "
             (str/join "; " (for [r bad] (str (or (get r "id") (get r "name")) " " (refusal-reason r)))))})

(defn- refused-rows!
  "End the command with exit 3 when `rows`, one submit's answer, holds a
  refusal (`refusals-in`)."
  [c rows]
  (when-let [bad (refusals-in rows)] (stop! c (write-refused c bad))))

(defn- write!
  "Prepare `intent` on the server, check and sign the prepared bytes
  here, and submit them; the event's id. Given `heads`, sign only an event
  whose parents are exactly those: it then follows what was read."
  [c intent & [heads]]
  (let [msg (post! c "prepare" {"intent" (canonical/emit intent)})
        bs (get msg "event")
        _ (when-not (bytes? bs) (unavailable! c "it answered prepare with no event"))
        _ (when (and heads (not= (set (map str heads)) (set (map str (:event/parents (canonical/parse (String. ^bytes bs "UTF-8")))))))
            (fail! 1 "ticket " (:ticket intent) " changed since it was read; nothing was signed, run the command again"))
        {:keys [id sidecar]} (try (prepare/sign intent (:actor c) bs (:signing-key c) (Instant/now))
                                  (catch clojure.lang.ExceptionInfo e
                                    (if (= :prepared/refused (:reason (ex-data e)))
                                      (fail! refused (ex-message e) " - nothing was signed or sent")
                                      (fail! 1 (ex-message e) " - nothing was sent"))))
        t (str (:ticket intent))]
    (refused-rows! c (submit! c {"events" [{"ticket" t "id" id "bytes" bs}]
                                 "sidecars" [{"ticket" t "name" (:name sidecar) "bytes" (:bytes sidecar)}]}
                              (str "event " id)))
    id))

(defn- put-blob! [c t ^bytes bs]
  (let [h (canonical/address-of-bytes bs)]
    (answer! c (str "blob/" t "/" h) (request c :put (str "blob/" t "/" h) bs))
    h))

(defn- kvs-of [kvs]
  (reduce (fn [acc kv]
            (cond (str/includes? kv "=") (conj acc kv)
                  (empty? acc) (fail! 1 "'" kv "' is not key=value - write it as " kv "=<value>")
                  :else (conj (pop acc) (str (peek acc) " " kv))))
          [] kvs))

(defn- set-intents [t kvs]
  (for [kv (kvs-of kvs) :let [[k v] (str/split kv #"=" 2)]]
    {:verb :set :ticket t :path (parse-key k) :raw v}))

(defn- new! [c {:keys [pos opts]}]
  (let [proc-name (or (first pos) (fail! 1 "usage: tik new <process> --title T"))
        proc (named-definition c proc-name)
        hash (process/process-hash proc)
        _ (when-not (get (definitions c) ["archived" (str hash ".edn")])
            (fail! refused (:url c) " holds no published definition " hash " of " proc-name
                   "; tik process sign " proc-name " publishes it"))
        {t :ticket :as intent} (mint-intent proc-name proc hash (str (or (:title opts) "")))]
    (write! c intent)
    (when-let [r (:repo opts)]
      (when-not (core/repo-name? (str r)) (fail! 1 "--repo names one plain repository name in direct mode"))
      (write! c {:verb :set :ticket t :path [:repo] :raw (pr-str (core/repo-key (str r)))}))
    (when-not (emit-data opts {:id (str t) :process proc-name})
      (println (str t)))))

(defn- write-verb [c cmd {:keys [pos opts] :as parsed}]
  (if (= "new" cmd)
    (new! c parsed)
    (let [[ref & args] pos
          _ (when-not ref (fail! 1 "usage: tik " cmd " <id> …"))
          t (ticket-id c ref)]
      (case cmd
        "set" (do (when (empty? args) (fail! 1 "usage: tik set <id> key=value [key=value ...]"))
                  (doseq [i (set-intents t args)] (write! c i))
                  (println "ok"))
        "retract" (do (write! c {:verb :retract :ticket t :path (parse-key (first args)) :reason (:reason opts)})
                      (println "ok"))
        "dispute" (do (write! c {:verb :dispute :ticket t :path (parse-key (first args))
                                 :reason (or (:reason opts) (if (:withdraw opts) "withdrawn" "disputed"))
                                 :withdraw (:withdraw opts)})
                      (println "ok"))
        "attest" (let [claim (canonical/parse (or (first args) (fail! 1 "usage: tik attest <id> <claim-edn>")))]
                   (write! c {:verb :attest :ticket t :claim claim :body (some-> (:body opts) canonical/parse)})
                   (println "attested" (pr-str claim) "as" (:actor c)))
        "comment" (let [text (str/join " " args)]
                    (when (str/blank? text) (fail! 1 "a comment needs text: tik comment " ref " <words…>"))
                    (let [h (put-blob! c t (compose/comment-bytes text))]
                      (write! c {:verb :comment :ticket t :text text})
                      (println "ok" h)))
        "attach" (let [src (io/file (str (or (first args) (fail! 1 "usage: tik attach <id> <file> [--as PATH]"))))
                       _ (when-not (.isFile src) (fail! 1 "no such file: " src))
                       h (put-blob! c t (java.nio.file.Files/readAllBytes (.toPath src)))]
                   (write! c {:verb :attach :ticket t :hash h
                              :path (or (:as opts) (str "repro/" (.getName src)))})
                   (println "attached" h))))))

(defn- agent-verb [c {:keys [pos opts]}]
  (let [[sub ref arg] pos
        _ (when-not (and (#{"actions" "set" "attest"} sub) ref)
            (fail! 1 "usage: tik agent actions|set|attest <id> ..."))
        ;; a write names the full id in what it signs; the read asks once
        t (when (not= "actions" sub) (ticket-id c ref))]
    (case sub
      "actions" (let [data (:data (ticket-read c "actions" ref))]
                  (when-not (emit-data opts data) (prn data)))
      "set" (let [[i] (set-intents t [(or arg (fail! 1 "usage: tik agent set <id> key=value"))])]
              (write! c (assoc i :gated true))
              (println "ok" (pr-str [:set (:path i)])))
      "attest" (let [claim (canonical/parse (or arg (fail! 1 "usage: tik agent attest <id> <claim-edn>")))]
                 (write! c {:verb :attest :ticket t :claim claim :gated true})
                 (println "ok" (pr-str [:attest claim]))))))

(defn- process-verb [c {:keys [pos]}]
  (let [[sub n] pos
        _ (when-not (and (#{"sign" "publish"} sub) n)
            (fail! 1 "usage: tik process sign <name|file.edn>"))
        proc (named-definition c n)
        bs (.getBytes (canonical/emit proc) "UTF-8")
        hash (process/process-hash proc)
        {:keys [signature fingerprint]}
        (try (object-signature/sign (:signing-key c) object-signature/process-context bs)
             (catch clojure.lang.ExceptionInfo e (fail! 1 "cannot sign " hash ": " (ex-message e))))
        msg (answer! c (str "definitions/" hash)
                     (request c :put (str "definitions/" hash)
                              {"bytes" bs
                               "signatures" [{"name" (object-signature/sidecar-name hash event-signature/kind fingerprint)
                                              "bytes" signature}]}))]
    (println "published" n "@" hash)
    (doseq [s (get msg "stored")] (println "signature" s))))

;; ------------------------------------------------------------ verify and witness

(defn- registry-ids
  "The ids of the server's identity-registry tickets. A server without
  GET registries answers it 404 and is asked through the ticket listing
  instead, whose :where derives every ticket of its store."
  [c]
  (let [[status _ :as r] (request c :get "registries")]
    (if (= 404 status)
      (map str (keep :id (:data (derived c "tickets" {"where" "process=identity-registry" "all" "true"}))))
      (let [ids (get (answer! c "registries" r) "registries")]
        (when-not (and (vector? ids) (every? #(and (string? %) (parse-uuid %)) ids))
          (unavailable! c "it answered registries with a malformed message"))
        ids))))

(defn- want
  "What the server answers the want `rows`, asked in requests of at most
  remote/want-chunk: {:tickets [row] :definitions [{hash bytes}]}."
  [c rows]
  (let [answers (mapv #(post! c "want" {"tickets" (vec %)}) (partition-all remote/want-chunk rows))]
    {:tickets (into [] (mapcat #(get % "tickets")) answers)
     :definitions (into [] (mapcat #(get % "definitions")) answers)}))

(defn- want-tickets
  "The whole tickets with the ids `ids` and the definitions they pin, as
  `want` answers them."
  [c ids]
  (want c (for [i ids] {"ticket" (str i) "have" [] "sidecars" []})))

(defn- served-definitions
  "The definitions, probe files and populations.edn the server serves, as
  `fetched` answers them."
  [c]
  (let [defs (get! c "definitions")]
    {:files (definitions-of defs) :probes (probe-files c defs)
     :populations (populations-bytes c defs)}))

(defn- register-ticket
  "The id of the role register's ticket the entry of `c` pins or the trust
  inputs `inputs` point at, as text, or nil. A pointer that is no uuid
  names no ticket to fetch; the private store then refuses it."
  [c inputs]
  (or (some-> (seq (:register-root c)) register/register-id str)
      (some (fn [{:strs [name bytes]}]
              (when (= membership/pointer-name name)
                (some-> (parse-uuid (str/trim (String. ^bytes bytes "UTF-8"))) str)))
            inputs)))

(defn- judging-ids
  "The ids of the tickets every ticket is judged by beside the trust
  inputs `inputs`: the identity registries and the role register."
  [c inputs]
  (concat (registry-ids c) (some-> (register-ticket c inputs) list)))

(defn- fetched
  "The tickets `ts`, the identity-registry tickets, the role register's
  ticket and the trust inputs and definitions they need, as the server
  serves them now:
  {:trust [{name bytes}] :tickets [want rows] :definitions [{hash bytes}]
  :files {[dir name] bytes} :probes {name {:bytes :executable}}
  :populations bytes}, :files being the definitions it serves by name and
  by hash with their publishing signatures, :probes the probe scripts and
  the helpers below probes/lib/ it serves, :populations its
  populations.edn or nil. Every trust input must hash to the digest the
  server states for it."
  [c ts]
  (let [inputs (trust-inputs c)
        tickets (want-tickets c (distinct (concat (map str ts) (judging-ids c inputs))))]
    (merge {:trust inputs} tickets (served-definitions c))))

(defn- stage-probe!
  "Write one served probe file to probes/<name> below `root`, for its
  owner alone and executable when the server's is."
  [root name {:keys [bytes executable]}]
  (let [dir (.normalize (.toPath (io/file root "probes")))
        target (.normalize (.toPath (io/file root "probes" (str name))))]
    (when-not #_{:splint/disable [style/prefer-clj-string]} (.startsWith target dir)
      (fail! refused "the probe file " (pr-str name) " is not a plain path below probes/"))
    (java.nio.file.Files/createDirectories (.getParent target)
                                           (make-array java.nio.file.attribute.FileAttribute 0))
    (java.nio.file.Files/write target ^bytes bytes
                               ^"[Ljava.nio.file.OpenOption;" (make-array java.nio.file.OpenOption 0))
    (java.nio.file.Files/setPosixFilePermissions
     target (java.nio.file.attribute.PosixFilePermissions/fromString (if executable "rwx------" "rw-------")))))

(defn- place-inputs!
  "Write what every ticket is judged by into the store at `root`: the
  trust inputs, the definition files, the probe files and the
  populations.edn of a `fetched`."
  [root {:keys [trust files probes populations]}]
  (let [s (fstore/file-store (str root))]
    (when populations (io/copy ^bytes populations (io/file root "populations.edn")))
    (doseq [[n file] probes] (stage-probe! root n file))
    (doseq [[[k n] bs] files
            :when (re-matches #"[A-Za-z0-9._-]+" n)
            :let [dir (if (= "named" k) (io/file root "processes") (io/file root "processes" "by-hash"))]]
      (.mkdirs dir)
      (java.nio.file.Files/write (.toPath (io/file dir n)) ^bytes bs
                                 ^"[Ljava.nio.file.OpenOption;" (make-array java.nio.file.OpenOption 0)))
    (doseq [{:strs [name bytes]} trust] (store/put-trust-input! s name bytes))))

(defn- admit-tickets!
  "Admit the tickets of a `want-tickets` into the store at `root` by the
  steps a replica's pull runs (bytes, canonical form, parents,
  signatures): the refusals, an empty vector when everything passed."
  [root {:keys [tickets definitions]}]
  (let [s (fstore/file-store (str root))]
    (doseq [{:strs [hash bytes]} definitions :when (and (store/address? hash) (bytes? bytes))]
      (store/put-definition! s hash bytes))
    (binding [core/*root* (str root)]
      (let [batch {:events (vec (for [{:strs [ticket events]} tickets
                                      {:strs [id bytes]} events]
                                  {:ticket (parse-uuid ticket) :id id :bytes bytes}))
                   :sidecars (vec (for [{:strs [ticket sidecars]} tickets
                                        {:strs [name bytes]} sidecars]
                                    {:ticket (parse-uuid ticket) :name name :bytes bytes}))}
            result (admit/admit (assoc (core/admission-ctx {}) :store-only true :covered-classical? true) batch)]
        (doseq [e (admit/admitted-events batch result)] (store/append! s e))
        (doseq [{:keys [ticket name bytes]} (admit/admitted-sidecars batch result)]
          (store/put-sidecar! s ticket name bytes))
        (vec (admit/refused result))))))

(defn- checked-store!
  "Write what `fetched` served into a fresh store at `root`, its tickets
  through `admit-tickets!`, whose refusals it answers."
  [root served]
  (place-inputs! root served)
  (admit-tickets! root served))

(defn- with-private-root
  "(f) with the root bound to the private directory `dir` and the
  migration anchor and the role register's roots to those the acting entry
  pins, which the private root itself names nowhere. Whatever judges or
  derives served events in a private store runs inside it, so every such
  store credits alike."
  [c dir f]
  (binding [core/*root* (str dir)
            core/*anchor-pin* (:anchor c)
            core/*register-pin* (:register-root c)]
    (f)))

(defn- in-private-store
  "Run `f` with the root bound to a private directory holding the
  tickets `ts` as the server serves them, checked; the directory is
  removed when `f` returns or ends the command. `f` gets the refusals of
  the check and the heads the server's receipt names for the first of
  `ts`. A command `f` ends with exit 0 counts as a return. The check and
  `f` run `with-private-root`."
  [c ts f]
  (let [d (private-dir)
        served (fetched c ts)
        receipt (when-let [t (first ts)]
                  (set (get-in (derived c (str "status/" t)) [:receipts 0 "heads"])))
        code (volatile! nil)]
    (try
      (with-private-root
        c d
        (fn []
          (let [refusals (checked-store! d served)]
            (binding [core/*exit-fn* (fn [n] (vreset! code n) (throw (ex-info "exit" {::exit n})))]
              (try (f refusals receipt)
                   (catch clojure.lang.ExceptionInfo e
                     (when-not (contains? (ex-data e) ::exit) (throw e))))))))
      (finally (bfs/delete-tree! d)))
    (when (and @code (not (zero? (long @code)))) (core/exit! @code))))

(defn- heads-of [t]
  (set (dag/heads (store/events (fstore/file-store (str core/*root*)) t))))

(defn- report-check! [refusals receipt t]
  (doseq [{:keys [id name step reason detail]} refusals]
    (println (tint "31" (str "  FAIL  " (or id name) " step " step " " reason (some->> detail (str ": "))))))
  (let [heads (heads-of t)
        same? (= receipt heads)]
    (println (str (if same? "  ok    " "  FAIL  ") "the server's receipt names "
                  (if same? "the heads fetched" (str (count receipt) " head(s), the fetched ticket has " (count heads)))))
    (and (empty? refusals) same?)))

(defn- verify-verb [c {:keys [pos] :as parsed}]
  (when (empty? pos)
    (fail! 1 "tik verify of the whole store is refused in direct mode: it is a job of the host that holds the export"))
  (let [t (ticket-id c (first pos))]
    (in-private-store c [t]
                      (fn [refusals receipt]
                        (let [ok? (report-check! refusals receipt t)]
                          (audit/cmd-verify (assoc parsed :pos [(str t)]))
                          (when-not ok? (core/exit! 1)))))))

(defn- witness-verb [c {:keys [pos] :as parsed}]
  (let [t (ticket-id c (or (first pos) (fail! 1 "usage: tik witness <id>")))
        marks (volatile! nil)]
    (in-private-store c [t]
                      (fn [refusals receipt]
                        (when-not (report-check! refusals receipt t)
                          (fail! 1 "refusing to witness ticket " t ": it did not check"))
                        (audit/cmd-verify (assoc parsed :pos [(str t)]))
                        (let [at (core/now)]
                          (vreset! marks (vec (for [h (sort (heads-of t))]
                                                (assoc (witness-mark/sign (:signing-key c) h (witness-mark/head-body t h at))
                                                       :head h)))))))
    (refused-rows! c (submit! c {"events" []
                                 "sidecars" (vec (for [{:keys [name bytes]} @marks]
                                                   {"ticket" (str t) "name" name "bytes" bytes}))}
                              "the witness marks"))
    (doseq [{:keys [head]} @marks] (println "witnessed" (shash head) "…"))
    (println (count @marks) "head(s) countersigned — each timestamps its entire ancestry")))

;; ------------------------------------------------- local verbs, submitted

(defn- held
  "What the private store at the bound root holds: per ticket its event
  ids and sidecar names, and the publishing signatures beside its archived
  definitions."
  []
  (let [s (fstore/file-store (str core/*root*))]
    {:tickets (into {} (for [t (store/ticket-ids s)]
                         [t {:events (set (map :event/id (store/events s t)))
                             :sidecars (set (store/sidecar-names s t))}]))
     :signatures (set (for [^java.io.File f (.listFiles (io/file (str core/*root*) "processes" "by-hash"))
                            :when (re-matches #"sha256-[0-9a-f]{64}\.csig\.[0-9a-f]+" (.getName f))]
                        (.getName f)))}))

(defn- added
  "What the private store gained over `before` (a `held`), tickets it
  minted included: {:units :definitions}, the definition signatures to PUT
  and the submit units remote/submits cuts between. A unit is an event
  with its sidecars, a ticket's events parents first, or the sidecars an
  event the server already holds gained."
  [before]
  (let [s (fstore/file-store (str core/*root*))
        now (held)
        gained (fn [t k] (into (sorted-set) (remove (get-in before [:tickets t k] #{})) (get-in now [:tickets t k])))
        dir (io/file (str core/*root*) "processes" "by-hash")
        bytes-of #(java.nio.file.Files/readAllBytes (.toPath (io/file dir %)))]
    {:units (vec (for [t (sort-by str (keys (:tickets now)))
                       :let [ids (gained t :events)
                             sidecar (fn [n] {"ticket" (str t) "name" n "bytes" (store/read-sidecar s t n)})
                             by-event (update-vals (group-by store/sidecar-target (gained t :sidecars))
                                                   #(mapv sidecar %))]
                       unit (concat (for [{id :event/id} (remote/parents-first s t ids)]
                                      (into [{"ticket" (str t) "id" id "bytes" (store/event-bytes s t id)}]
                                            (by-event id)))
                                    (for [[id side] (sort-by key by-event) :when (not (ids id))] side))]
                   unit))
     :definitions (vec (for [n (sort (remove (:signatures before) (:signatures now)))
                             :let [hash (first (str/split n #"\.csig\."))]]
                         {:hash hash :name n :bytes (bytes-of (str hash ".edn")) :signature (bytes-of n)}))}))

(defn- refuse-moved!
  "End the command, before anything is sent, when a ticket the submit
  `units` write to has other heads on the server than `heads`, {id heads} as it was
  fetched with. The whole log's heads are compared, which are the ones
  the server names."
  [c units heads]
  (when-let [ids (seq (distinct (for [unit units entry unit :when (get entry "id")] (get entry "ticket"))))]
    (let [rows (:tickets (want c (for [i ids] {"ticket" i "have" (vec (sort (heads i))) "sidecars" []})))
          now (into {} (map (juxt #(get % "ticket") #(set (get % "heads")))) rows)]
      (when-let [moved (seq (remove #(= (heads %) (now %)) ids))]
        (fail! 1 "sent nothing: " (str/join ", " (map #(subs % 0 8) moved))
               " changed on the server since it was checked; review again")))))

(defn- submit-message
  "The submit of `entries`, events and sidecars in one list."
  [entries]
  {"events" (filterv #(get % "id") entries)
   "sidecars" (filterv #(get % "name") entries)})

(defn- put-definition!
  "`attempt` to publish one of the definitions `added` answers."
  [c {:keys [hash name bytes signature]}]
  (attempt c :put (str "definitions/" hash)
           {"bytes" bytes "signatures" [{"name" name "bytes" signature}]}))

(defn- submit-units!
  "Submit `units` in requests of at most remote/submit-chunk entries. The
  first request that is refused or stays unanswered ends the command;
  when the server then already holds events of the command, stderr says
  how many, and `resume`, what completes it."
  [c units resume]
  (let [stored (volatile! 0)
        exit-fn core/*exit-fn*]
    (binding [core/*exit-fn* (fn [code]
                               (when (pos? (long @stored))
                                 (binding [*out* *err*]
                                   (println (str "tik: " @stored " event(s) the command wrote are stored; " resume))))
                               (exit-fn code))]
      (doseq [entries (remote/submits remote/submit-chunk units)
              :let [rows (submit! c (submit-message entries) "what the command wrote")]]
        (vswap! stored + (count (filter #(and (get % "id") (not= "refused" (get % "verdict"))) rows)))
        (refused-rows! c rows)))))

(defn- archived-hashes
  "The hashes of the definitions archived in the store at the bound root."
  []
  (into #{} (keep #(second (re-matches #"(sha256-[0-9a-f]{64})\.edn" (.getName ^java.io.File %))))
        (.listFiles (io/file (str core/*root*) "processes" "by-hash"))))

(defn- run-locally!
  "Run the local verb `f` over the tickets `ts` fetched into a private
  store, as the connection's actor with its signing key, then submit
  what it wrote, tickets it minted included: the events and sidecars
  through the server's admission gate, the definitions it published
  through PUT definitions/<hash>. The server judges client-composed bytes
  as it judges prepared ones, so a write the frontier no longer admits is
  refused there (exit 3). The verb pins only definitions the server
  served (:archived, core/pin-refusal). `resume` says how to complete a
  run only part of which was stored. With `unmoved?`, `refuse-moved!`
  runs before anything is sent.

  `settle` does the sending itself, for a verb that reports what the
  server made of its writes: a function of what `f` returned and of what
  it wrote (`added`), called while the private store still stands, and
  not at all when `f` returned nil."
  [c ts parsed f & {:keys [resume unmoved? settle]}]
  (let [out (volatile! nil)
        heads (volatile! nil)
        unmoved! #(when unmoved? (refuse-moved! c (:units @out) @heads))
        parsed (update parsed :opts assoc :actor (:actor c) :key (:signing-key c))]
    (in-private-store c ts
                      (fn [refusals _]
                        (when (seq refusals)
                          (fail! 1 "the server served events that do not check: "
                                 (str/join ", " (map #(or (:id %) (:name %)) refusals))))
                        (let [before (held)]
                          (when unmoved?
                            (vreset! heads (into {} (for [t ts] [(str t) (heads-of t)]))))
                          (let [answer (try (f (assoc-in parsed [:opts :archived] (archived-hashes)))
                                            (finally (vreset! out (added before))))]
                            (when (and settle (some? answer))
                              (unmoved!)
                              (settle answer @out))))))
    (when-not settle
      (unmoved!)
      (doseq [d (:definitions @out) :let [r (put-definition! c d)]]
        (when-not (:msg r) (stop! c r)))
      (submit-units! c (:units @out) (or resume "run it again to write the rest")))))

(defn- open-ids
  "The ids of the open tickets the server lists, narrowed by `where`."
  [c where]
  (keep :id (:data (derived c "tickets" {"where" where}))))

(defn- working-directory
  "The directory this command stands in, which takes the place of a store
  holder: a ticket's repository or a member's directory lies below it."
  ^java.io.File []
  (.getCanonicalFile (io/file ".")))

(def ^:dynamic *probe-poll-ms*
  "How long `probe --server` waits between two looks at its request."
  2000)

(def ^:dynamic *probe-wait-ms*
  "How long `probe --server` waits for the probe to end."
  120000)

(def outcome-unknown
  "The exit code of `probe --server` when the probe may still run or the
  server lost the request: EX_TEMPFAIL of sysexits.h. It says nothing
  about whether the probe ran."
  75)

(defn- unknown-outcome!
  "End the command: the server took, or may have taken, the request for a
  probe of `ticket`, and `why` its outcome cannot be told."
  [ticket & why]
  (fail! outcome-unknown "the outcome of the probe of " ticket " is unknown: " (str/join why)))

(defn- in-short
  "What the refusal [status message] says, on one line."
  [[status msg]]
  (str "it answered " status (when-let [e (when (map? msg) (get msg "error"))] (str " " e))))

(def ^:private never-sent
  "The failures of a connection that was not opened, so that the server
  read nothing of the request."
  #{::http/connect-failed ::http/connect-timeout ::http/tls-failed})

(defn- ask-for-probe!
  "Ask for a probe of the ticket `ref` names: the message of the accepted
  request. A server that was not reached, or that refused, ends the
  command as for any verb. One whose answer got lost, or that failed while
  it answered, may have queued the probe, so the outcome is unknown."
  [c ref]
  (let [path (str "probe/" ref)
        [status msg :as answer]
        (try (remote/call c :post (str "v1/" path))
             (catch clojure.lang.ExceptionInfo e
               (case (:reason (ex-data e))
                 :remote/unreachable (if (never-sent (:type (ex-data (ex-cause e))))
                                       (unavailable! c (ex-message e))
                                       (unknown-outcome! ref (ex-message e)))
                 :remote/malformed (unknown-outcome! ref (ex-message e))
                 (throw e))))
        {:strs [ticket request error]} (when (map? msg) msg)]
    (cond
      (and (= 202 status) (string? ticket) (parse-uuid ticket) (string? request)) msg
      (or (<= 200 (long status) 299) (<= 500 (long status)))
      (unknown-outcome! ref (:url c) ": " (in-short answer))
      (and (= 404 status) (= "sync/not-found" error))
      (fail! refused (:url c) " is too old for probe --server; nothing was asked")
      :else (answer! c path answer))))

(declare probe-data)

(defn- look-at-probe
  "One look at the accepted request `token` for a probe of ticket `id`,
  taking `timeout-ms` at most: {:ended data}, {:going state}, {:retry why}
  when the server could not be asked or gave no usable answer for now, or
  {:lost why} when asking again cannot help."
  [c id token timeout-ms]
  (try
    (let [[status msg :as answer]
          (remote/call c :get (str "v1/probe/" id (query {"request" token})) nil {:timeout-ms timeout-ms})
          {:strs [state error]} (when (map? msg) msg)]
      (cond
        (and (= 200 status) (= "ended" state)) (if-let [data (probe-data id msg)]
                                               {:ended data}
                                               {:retry "it answered with a malformed message"})
        (and (= 200 status) (#{"waiting" "running"} state)) {:going state}
        (= "probe/unknown-request" error) {:lost "it no longer knows the request, as after a restart"}
        (or (#{200 401 408 429} status) (<= 500 (long status))) {:retry (in-short answer)}
        :else {:lost (in-short answer)}))
    (catch clojure.lang.ExceptionInfo e
      (if (#{:remote/unreachable :remote/malformed} (:reason (ex-data e)))
        {:retry (ex-message e)}
        (throw e)))))

(defn- await-probe!
  "What the probe of ticket `id` behind the accepted request `token` found,
  as `probe-data`. The probe may run and sign facts whatever happens to
  the connection, so a look that fails is repeated until the wait is over,
  and the command then says that the outcome is unknown."
  [c id token]
  (let [until (+ (System/currentTimeMillis) (long *probe-wait-ms*))]
    (loop []
      (let [left (- until (System/currentTimeMillis))
            {:keys [ended going retry lost]} (look-at-probe c id token (max 1000 (min 30000 left)))]
        (cond
          ended ended
          lost (unknown-outcome! (sid id) (:url c) ": " lost)
          (<= until (System/currentTimeMillis))
          (unknown-outcome! (sid id) "after " (quot (long *probe-wait-ms*) 1000) " s "
                            (if going
                              (str "it is still " going " on " (:url c))
                              (str (:url c) " gives no answer: " retry)))
          :else (do (Thread/sleep (long *probe-poll-ms*)) (recur)))))))

(defn- probe-data
  "What `tik probe <id> --edn` prints, from the ended request `msg`, or nil
  when the message is malformed."
  [id {:strs [outcome facts reclaimed gained reason]}]
  (let [pairs (fn [xs] (mapv (fn [{:strs [key value]}] [key (read-edn value)]) xs))]
    (when (#{"ran" "failed" "blocked" "unprobeable"} outcome)
      (try (cond-> {:ticket (parse-uuid id) :outcome (keyword outcome)}
             (= "ran" outcome) (assoc :facts (pairs facts) :reclaimed (pairs reclaimed) :gained (mapv keyword gained))
             reason (assoc :reason reason))
           (catch RuntimeException _ nil)))))

(defn- probe-on-server
  "`probe <id> --server`: ask the server to probe one ticket, wait for the
  probe to end and print what it found. Nothing runs and nothing is
  signed here."
  [c {:keys [pos opts]}]
  (when-let [flag (first (filter opts [:where :command :reclaim :at :period]))]
    (fail! 1 "probe --server takes a ticket id and no --" (name flag)
           "; the server's own pipeline decides what runs and for whom"))
  (when-not (first pos)
    (fail! 1 "probe --server needs the id of the ticket to probe"))
  (output-format opts)
  (let [{:strs [ticket request]} (ask-for-probe! c (ticket-ref (first pos)))
        {:keys [outcome facts reclaimed gained reason] :as data} (await-probe! c ticket request)]
    (when-not (emit-data opts data)
      (if (= :ran outcome)
        (do (doseq [[fs note] [[facts nil] [reclaimed " (reclaimed)"]] [k v] fs]
              (println (str (sid ticket) " " k " = " (pr-str v) note)))
            (when (seq gained)
              (println (str (sid ticket) " -> " (tint "32" (str/join ", " (map name gained))))))
            (println (str (+ (count facts) (count reclaimed)) " fact(s) derived from the world by " (:url c))))
        (println (str (if (= :failed outcome) "probe failed for " "cannot probe ") (sid ticket) ": " reason))))
    (when-not (= :ran outcome) (core/exit! 1))))

(defn- probe-verb [c {:keys [pos opts] :as parsed}]
  (let [ts (if-let [ref (first pos)] [(ticket-id c ref)] (open-ids c (:where opts)))
        here (working-directory)
        code (volatile! 0)]
    (run-locally! c ts parsed
                  (fn [p]
                    (binding [core/*holder* here
                              storeops/*served-probes* true
                              storeops/*acting-entry* {:name (:store c) :actor (:actor c) :key (:key c)}]
                      (vreset! code
                               (storeops/probe!
                                (cond-> (assoc p :pos (mapv str (take 1 pos)))
                                  (first pos) (update :opts dissoc :where)))))))
    ;; only now, when the facts of the probes that did run are stored on
    ;; the server
    (when-not (zero? (long @code)) (core/exit! @code))))

(defn- review-candidates
  "The tickets a review with the positionals `pos` has to look at, as
  {:ids [uuid] :judged? bool}. A server that reads waiting=self names the
  ones that may wait on the caller alone, judged over its whole store,
  their upstream dependencies included. One that does not answers the
  caller's inbox instead, whose every unlocked ticket may wait. A key EDN
  cannot carry names no fact any definition declares, so it is not sent."
  [c pos]
  (let [readable? #(= % (try (read-edn (pr-str %)) (catch Exception _ nil)))
        paths (filterv readable? (distinct (map (comp parse-key first) (review/given-pairs pos))))
        data (:data (derived c "next" {"waiting" "self" "paths" (pr-str paths)
                                       "filters" (pr-str (review/filters pos))}))
        {:keys [waiting tickets items]} (when (map? data) data)]
    (cond
      (and (= :self waiting) (vector? tickets) (every? #(and (map? %) (uuid? (:id %))) tickets))
      {:ids (mapv :id tickets) :judged? true}

      (and (not= :self waiting) (vector? items))
      {:ids (vec (distinct (for [{:keys [unlocks]} items {:keys [ticket]} unlocks
                                 :let [id (parse-uuid (str ticket))]
                                 :when id]
                             id)))}

      :else (unavailable! c "it answered next?waiting=self with neither the waiting tickets nor an inbox"))))

(defn- served-review
  "The list of a review that passes the [key text] pairs `given` and the
  `filters`, drawn by the server in one request (POST review), as
  tik.waiting/rows-of reads it, without any row the filters do not
  select; nil when the server has no such route or answers in a format
  this client does not know."
  [c given filters]
  (let [[status _ :as r] (request c :post "review" {"given" (mapv vec given) "filters" (vec filters)})]
    (when-not (= 404 status)
      (let [text (get (answer! c "review" r) "edn")
            data (try (canonical/parse text) (catch clojure.lang.ExceptionInfo _ nil))
            format (when (map? data) (:format data))]
        (when (or (not (int? format)) (= waiting/format-version format))
          (or (when (int? format) (some-> (waiting/rows-of data) (waiting/selected filters)))
              (unavailable! c "it answered review with a malformed list")))))))

(defn- ready-as-named
  "tik.review/*blocked-by* for a private store that holds the tickets
  `ids` and none of their upstreams: the server judged those ready."
  [ids]
  (let [named (set ids)]
    (fn [_ _ id _] (when-not (named id) [{:target (str id) :tid nil}]))))

(defn- publish-reviewed!
  "Publish the `definitions` a review signed (`added`), whose names the
  rows `listed` hold, and print each once the server stored it. The first
  that fails ends the command, saying what became of every one."
  [c definitions listed]
  (let [names (update-vals (group-by :hash listed) #(str/join ", " (map :process %)))
        named #(get names (:hash %) (:hash %))]
    (loop [[d & more] definitions done []]
      (when d
        (let [{:keys [msg code why lost?]} (put-definition! c d)]
          (if msg
            (do (println (str "published " (named d)))
                (recur more (conj done d)))
            (fail! code (when (= unavailable code) (str (:url c) " is unavailable: ")) why
                   "; " (if lost? "whether it published " "it did not publish ") (named d)
                   (when lost? " is unknown")
                   (when (seq done) (str "; published before: " (str/join ", " (map named done))))
                   (when (seq more) (str "; not tried: " (str/join ", " (map named more))))
                   "; no ticket was signed")))))))

(defn- submit-reviewed
  "Submit `units` in requests of at most remote/submit-chunk entries and
  stop at the first that is refused or stays unanswered: the submission
  tik.review-result takes, with the :why of one that did not complete."
  [c units]
  (loop [[entries & more] (remote/submits remote/submit-chunk units)
         so-far {:end :complete :stored #{} :refused {} :unsent #{}}]
    (if (nil? entries)
      so-far
      (let [{:keys [rows code] :as r} (submitted c (submit-message entries))
            bad (refusals-in rows)
            event-of #(or (get % "id") (store/sidecar-target (get % "name")))
            so-far (-> so-far
                       (update :stored into (comp (filter #(#{"stored" "present"} (get % "verdict")))
                                                  (keep #(get % "id")))
                               rows)
                       (update :refused into (for [row (reverse bad)] [(event-of row) (refusal-reason row)])))
            unsent (into #{} (comp cat (keep #(get % "id"))) more)]
        (cond
          (= refused code)
          (assoc so-far :end :refused :why (:why r) :unsent unsent
                 :refused (into (:refused so-far) (for [{:strs [id]} entries :when id] [id (:why r)])))
          code (assoc so-far :end :unanswered :why (:why r) :unsent unsent)
          bad (assoc so-far :end :refused :why (:why (write-refused c bad)) :unsent unsent)
          :else (recur more so-far))))))

(defn- own-events
  "The events of the submit `units` per ticket id, in the order they were
  written: {id [{:id :path :names}]}, :names being the signatures sent
  with each."
  [units]
  (let [names (group-by store/sidecar-target (for [unit units {:strs [name]} unit :when name] name))]
    (update-vals (group-by #(get % "ticket") (for [unit units entry unit :when (get entry "id")] entry))
                 #(vec (for [{:strs [id bytes]} %]
                         {:id id :names (get names id)
                          :path (get-in (canonical/parse (String. ^bytes bytes "UTF-8"))
                                        [:event/body :fact/path])})))))

(defn- usable-row?
  "Is `row` of a want's answer one that says what the server holds?"
  [{:strs [ticket heads unknown events sidecars sidecar-names]}]
  (let [texts? #(and (sequential? %) (every? string? %))
        files? (fn [k xs] (and (sequential? xs)
                               (every? #(and (map? %) (string? (get % k)) (bytes? (get % "bytes"))) xs)))]
    (and (string? ticket) (texts? heads) (texts? unknown) (texts? sidecar-names)
         (files? "id" events) (files? "name" sidecars))))

(defn- read-back
  "What the server holds of the tickets `haves`, [[id [event id]] …], beside
  the named events: {:rows {id want row} :definitions [{hash bytes}]}, and
  :why when a request got no answer, after which no other is made."
  [c haves]
  (loop [[chunk & more] (partition-all remote/want-chunk haves)
         so-far {:rows {} :definitions []}]
    (if (nil? chunk)
      so-far
      (let [{:keys [msg why]} (attempt c :post "want"
                                       {"tickets" (vec (for [[id have] chunk]
                                                         {"ticket" id "have" (vec (sort have)) "sidecars" []}))})
            {:strs [tickets definitions]} msg]
        (if (and (sequential? tickets) (every? map? tickets)
                 (sequential? definitions) (every? map? definitions))
          (recur more (-> so-far
                          (update :rows into (comp (filter usable-row?) (map (juxt #(get % "ticket") identity))) tickets)
                          (update :definitions into definitions)))
          (assoc so-far :why (or why "it answered want with a malformed message")))))))

(defn- addressed?
  "Does the definition of a want's answer hash to the name it has there?"
  [{:strs [hash bytes]}]
  (and (bytes? bytes) (= hash (canonical/address-of-bytes bytes))))

(defn- checked-row?
  "Admit what the want row `row` of ticket `id` returned into the private
  store: is everything in it admissible, and does the store then have the
  heads the server states?"
  [id row definitions]
  (and (some? row)
       (empty? (admit-tickets! core/*root* {:tickets [row] :definitions definitions}))
       (= (set (get row "heads")) (heads-of (parse-uuid id)))))

(defn- derived-after
  "What tik.review-result takes as :derived of the ticket `id`, from its
  checked events in the private store, or nil when it does not derive or
  an event of `own` or a newer one of `row` is credited with nothing: the
  server may credit it by what this client did not fetch."
  [id own row]
  (let [own-ids (set (map :id own))
        newer (into #{} (comp (map #(get % "id")) (remove own-ids)) (get row "events"))
        {:keys [state process events roles uncredited log]}
        (try (core/ticket-ctx (core/the-store) (parse-uuid id)) (catch clojure.lang.ExceptionInfo _ nil))]
    (when (and state (not-any? #(or (own-ids (:event %)) (newer (:event %))) uncredited))
      {:facts (into {} (for [{:keys [path]} own :when path] [path (red/fact-status state path)]))
       :reached (stage/effective-reached process events (core/now) roles)
       :newer (into #{} (comp (filter (comp newer :event/id)) (map :event/actor)) log)})))

(defn- judging-here
  "The ids, as text, of the tickets in the private store that every ticket
  is judged by: the identity registries and the role register."
  [c]
  (let [pointer (io/file (str core/*root*) membership/pointer-name)
        inputs (when (.isFile pointer)
                 [{"name" membership/pointer-name "bytes" (java.nio.file.Files/readAllBytes (.toPath pointer))}])]
    (distinct (concat (map str (core/registry-ticket-ids (core/the-store)))
                      (some-> (register-ticket c inputs) list)))))

(defn- reread
  "Read the signed `tickets` once more from the server, with the tickets
  they are judged by, and derive each: {:reads {id read} :why}, a read
  being what tik.review-result/classify takes. `own` is `own-events`.

  The judging tickets are admitted first, and delegations, bindings and
  roles are then read afresh. When one of them cannot be checked, no
  ticket derives, because credit rests on them, and none does when a
  definition is not the one its name promises."
  [c tickets own]
  (let [judging (judging-here c)
        shown (into {} (map (juxt (comp str :id) :heads)) tickets)
        have (fn [id] (into (set (or (shown id) (heads-of (parse-uuid id)))) (map :id) (own id)))
        {:keys [rows definitions why]} (read-back c (for [id (distinct (concat judging (keys shown)))] [id (have id)]))
        sound? (and (every? addressed? definitions)
                    (every? true? (mapv #(checked-row? % (rows %) definitions) judging)))]
    (credit/refresh-delegations!)
    (run! (comp membership/forget! parse-uuid) judging)
    {:why why
     :reads (into {} (for [[id {:strs [unknown sidecar-names] :as row}] (select-keys rows (keys shown))
                           :let [unknown (set unknown)
                                 names (set sidecar-names)
                                 held (into #{} (comp (remove (comp unknown :id)) (filter #(every? names (:names %))) (map :id))
                                            (own id))]]
                       [id {:held held
                            :derived (when (and sound? (checked-row? id row definitions))
                                       (derived-after id (own id) row))}]))}))

(defn- settle-review!
  "The `settle` of a review against the server of `c`: publish and submit
  what it signed, read the signed tickets back, print what each became,
  and end the command unless all of them are approved. Nothing is called
  published or approved before the server holds it."
  [c]
  (fn [{:keys [definitions tickets]} {:keys [units] signed :definitions}]
    (publish-reviewed! c signed definitions)
    (when (seq tickets)
      (let [own (own-events units)
            {:keys [end] :as submission} (submit-reviewed c units)
            {:keys [reads why]} (reread c tickets own)
            outcomes (vec (for [{:keys [id] :as row} tickets]
                            (result/classify row (own (str id)) submission (reads (str id)))))
            code (result/exit-code outcomes submission)
            told (when-not (= :complete end)
                   (if (= :refused end)
                     (:why submission)
                     (str (:url c) " is unavailable: "
                          (if (every? #(reads (str (:id %))) tickets)
                            (str (:why submission) "; the lines above show what the server holds")
                            (landed-unknown (:why submission) "what the command wrote")))))]
        (doseq [[row outcome] (map vector tickets outcomes)] (println (result/line row outcome)))
        (flush)
        (binding [*out* *err*]
          (when told (println (str "tik: " told)))
          (when why (println (str "tik: " (:url c) " did not say what it holds after the submit: " why))))
        (when-not (zero? (long code)) (core/exit! code))))))

(defn- review-fetched
  "`tik review` against a server that does not draw the list: the tickets
  it names as candidates are fetched and checked first, and the list is
  drawn from them here."
  [c {:keys [pos] :as parsed}]
  (let [{:keys [ids judged?]} (review-candidates c pos)]
    (binding [review/*blocked-by* (if judged? (ready-as-named ids) review/*blocked-by*)]
      (run-locally! c ids parsed
                    (fn [{:keys [opts] :as p}]
                      (let [s (core/the-store)]
                        (review/review! p (review/local-listing s)
                                        #(if (:pick opts)
                                           (review/sign-shown! s (core/now) % opts (constantly nil))
                                           (review/sign-rows! s % opts (constantly nil)))
                                        (fn [who given rows] (review/inspect-rows s who given rows)))))
                    :unmoved? true :settle (settle-review! c)))))

(defn- sign-reviewed!
  "Sign the rows `shown` of the server's list: their tickets are fetched
  and checked, and tik.review/sign-shown! signs only what it derives from
  them exactly as shown."
  [c parsed shown]
  (let [ids (mapv :id (:tickets shown))]
    (binding [*out* *err*]
      (println (str "checking " (count ids) " ticket(s) against the list before signing")))
    (binding [review/*blocked-by* (ready-as-named ids)]
      (run-locally! c ids parsed
                    (fn [{:keys [opts]}]
                      (review/sign-shown! (core/the-store) (core/now) shown opts (constantly nil)))
                    :unmoved? true :settle (settle-review! c)))))

(defn- views
  "The `inspect` of tik.review/review! over the server of `c`, keeping what
  it fetched in the private directory `dir`. Its first call fetches what
  every ticket is judged by, the identity registry and the role register
  included; each call fetches the tickets it is asked about in one
  request. The rows are judged by the checked events alone. Nothing is signed from this store."
  [c dir]
  (let [inputs (delay (let [trust (trust-inputs c)
                            judging (judging-ids c trust)]
                        (place-inputs! dir (assoc (served-definitions c) :trust trust))
                        (when (seq judging) (admit-tickets! dir (want-tickets c judging)))))]
    (fn [who given rows]
      (with-private-root
        c dir
        (fn []
          @inputs
          (let [ids (keep :id rows)
                refused (group-by :ticket (when (seq ids) (admit-tickets! dir (want-tickets c ids))))
                bad (fn [{:keys [id]}] (when id (get refused id)))]
            (into (review/inspect-rows (core/the-store) who given (remove bad rows))
                  (for [row rows :when (bad row)]
                    [(:pin row) {:changed (str "the server served events that do not check: "
                                               (str/join ", " (map #(or (:id %) (:name %)) (bad row))))}]))))))))

(defn- with-views
  "(f inspect) with the `views` over a private directory that is removed
  once f returns, throws or the command ends."
  [c f]
  (let [dir (private-dir)]
    (exit/call-with-cleanup #(bfs/delete-tree! dir) #(f (views c dir)))))

(defn- review-verb [c {:keys [pos opts] :as parsed}]
  (when (:batch opts)
    (fail! 1 "tik review --batch signs a delegation on the identity registry; it is not served in direct mode"))
  (review/refuse-pick-with! opts)
  (let [filters (review/filters pos)]
    (if-let [listed (served-review c (review/given-pairs pos) filters)]
      (do
        ;; the list a bare pin was read from may have shown other values,
        ;; and without a prompt nobody sees the ones of this run
        (when-let [p (when (and (:yes opts) (not (:list opts))) (waiting/planless-pin filters))]
          (fail! 1 "the pin " p " names no plan; take :pin from tik review --list --format json"))
        (with-views
          c (fn [inspect]
              (review/review! (update parsed :opts assoc :actor (:actor c) :key (:signing-key c))
                              (constantly listed)
                              #(sign-reviewed! c parsed %)
                              inspect))))
      (review-fetched c parsed))))

(defn- sign-verb [c {:keys [pos] :as parsed}]
  (let [t (ticket-id c (or (first pos) (fail! 1 "usage: tik sign <id>")))]
    (run-locally! c [t] (assoc parsed :pos [(str t)]) admin/cmd-sign)))

;; a definition the server never received cannot be pinned there, so
;; direct mode names the target by the hash the store archived
(defn- reprocess-verb [c {:keys [pos] :as parsed}]
  (let [[ref target] pos
        t (ticket-id c (or ref (fail! 1 "usage: tik reprocess <id> <sha256-…> [--reason R] [--apply]")))]
    (when-not (store/address? target)
      (fail! 1 "tik reprocess in direct mode names the definition by its hash: "
             "publish the file with tik process sign <file.edn>, then name the hash it prints"))
    (run-locally! c [t] (assoc parsed :pos [(str t) target]) admin/cmd-reprocess)))

;; ------------------------------------------------------------ rollout and recur

(defn- process-argument
  "The process name a minting verb was given, which goes into a selector:
  the name of a definition the server can serve, or the end of the
  command with `usage`."
  [{:keys [pos]} usage]
  (let [p (str (first pos))]
    (if (re-matches wire/named-definition-re (str p ".edn")) p (fail! 1 usage))))

(defn- listed
  "The rows of every ticket, settled ones included, `where` selects on
  the server."
  [c where]
  (:data (derived c "tickets" {"where" where "all" "true"})))

(defn- titled-ids
  "The ids of the tickets whose title is exactly `title`. The server
  selects by the words of the title, which a selector can carry."
  [c title]
  (for [row (listed c (str/join " " (map #(str "~" %) (remove str/blank? (str/split title #"\s+")))))
        :when (= title (str (:title row)))]
    (:id row)))

(defn- mint-locally!
  "`run-locally!` for a verb that mints, its output held back until the
  server has stored what it wrote, so no ticket is reported that the
  server refused."
  [c ts parsed f]
  (let [out (java.io.StringWriter.)]
    (run-locally! c ts parsed
                  (fn [p] (binding [*out* out] (f p)))
                  :resume "run it again with the same --period or --at to write the rest")
    (print (str out))
    (flush)))

(defn- rollout-verb
  "`tik rollout` over the process's tickets and the parent candidates,
  settled ones included: a child that left counts into a returning
  subject's ticket id, and a second run of a settled parent's period
  mints that same id."
  [c {:keys [opts] :as parsed}]
  (let [p (process-argument parsed "usage: tik rollout <process> [--population P] [--parent <id>] [--parent-title T] [--scope C]")
        title (or (:parent-title opts) (str p " rollout"))
        _ (when-not (string? title) (fail! 1 "rollout --parent-title needs a value"))
        parent (when-let [ref (:parent opts)] (ticket-id c ref))
        ts (distinct (concat (map :id (listed c (str "process=" p)))
                             (if parent [parent] (titled-ids c title))))
        here (working-directory)
        unanswered (volatile! 0)]
    (mint-locally! c ts (cond-> parsed parent (assoc-in [:opts :parent] (str parent)))
                   (fn [p]
                     (binding [core/*holder* here
                               storeops/*served-probes* true]
                       (vreset! unanswered (storeops/rollout! p)))))
    ;; only now, when the tickets of the members that answered are stored
    (when (pos? (long @unanswered)) (core/exit! 1))))

(defn- recur-verb
  "`tik recur` over the tickets that may already carry the period. A
  label with whitespace fits no selector, which is split at ASCII
  whitespace and trimmed of any, so every ticket of the process is fetched
  for it."
  [c {:keys [opts] :as parsed}]
  (let [p (process-argument parsed "usage: tik recur <process> --period <label> [--at <inst>] [--title T]")
        period (:period opts)
        where (str "process=" p (when (and (string? period) (not-any? #(Character/isWhitespace (char %)) period))
                                  (str " fact:period=" period)))]
    (mint-locally! c (map :id (listed c where)) parsed storeops/cmd-recur)))

;; ------------------------------------------------------------ dispatch

(defn- dispatch-verb
  "`tik dispatch plan|why|policy` over the answers of the server."
  [c parsed]
  (let [edn-of (fn [path msg]
                 (let [[status _ :as r] (request c :post path msg)]
                   (when (= 404 status)
                     (fail! refused (:url c) " is too old to answer a dispatcher: it has no route " path))
                   (let [text (str (get (answer! c path r) "edn"))
                         data (try (canonical/parse text)
                                   (catch clojure.lang.ExceptionInfo _ nil))]
                     (if (map? data) data (unavailable! c (str "it answered " path " with a malformed message"))))))]
    (dispatching/run
     {:plan (fn [{:keys [role readings ticket]}]
              (edn-of "dispatch" (cond-> {"role" (pr-str role)}
                                   readings (assoc "readings" readings)
                                   ticket (assoc "ticket" (str ticket)))))
      :check (fn [{:keys [role record value]}]
               (edn-of "dispatch/check" (cond-> {"role" (pr-str role)}
                                          record (assoc "record" (pr-str record) "value" (canonical/emit value)))))
      :actor (:actor c)
      :ticket #(ticket-id c %)
      :write! (fn [ticket path value heads]
                (write! c {:verb :set :ticket ticket :path path :raw (canonical/emit value)} heads))}
     parsed)))

(defn run
  "Run `cmd` against the direct-mode store entry `e`: the verb's result,
  or the end of the command with an exit code. A verb direct mode does
  not serve is refused before any request."
  [e cmd {:keys [opts transport] :as parsed}]
  (when-not (served-verbs cmd)
    (fail! 1 "tik " cmd " is not served in direct mode (store " (:name e) " at " (:url e) ")"
           (when (#{"clone" "sync" "outbox" "remote"} cmd) ": it is a replica verb, and direct mode keeps no replica")))
  (let [c (client e opts transport (= "explain" cmd))]
    (cond
      (read-verbs cmd) (read-verb c cmd parsed)
      (write-verbs cmd) (write-verb c cmd parsed)
      (= "agent" cmd) (agent-verb c parsed)
      (= "process" cmd) (process-verb c parsed)
      (= "verify" cmd) (verify-verb c parsed)
      (= "witness" cmd) (witness-verb c parsed)
      (= "probe" cmd) ((if (:server (:opts parsed)) probe-on-server probe-verb) c parsed)
      (= "review" cmd) (review-verb c parsed)
      (= "reprocess" cmd) (reprocess-verb c parsed)
      (= "dispatch" cmd) (dispatch-verb c parsed)
      (= "sign" cmd) (sign-verb c parsed)
      (= "rollout" cmd) (rollout-verb c parsed)
      (= "recur" cmd) (recur-verb c parsed))))

