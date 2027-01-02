;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatching
  "tik dispatch plan, why and policy: the answer a role's dispatcher asks
  for (tik.dispatch-plan) and the commands that read and sign its policy
  (tik.dispatch-policy).

  `plan-answer` and `check-answer` gather the board and the policy tickets
  of the bound store; tik.sync-server serves both. The commands work
  through a PORT, so that a store on this host and a server in direct mode
  print and sign the same:

    :plan    request -> what `plan-answer` answers
    :check   request -> what `check-answer` answers
    :actor   who signs what :write! writes
    :ticket  an id or prefix -> the full id
    :write!  ticket path value heads -> the id of the signed event, which
             is refused when the ticket's heads are no longer `heads`"
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :as args]
            [tik.canonical :as canonical]
            [tik.cli-core :as core :refer [die]]
            [tik.compose :as compose]
            [tik.derivation-cache :as dc]
            [tik.dispatch-plan :as plan]
            [tik.dispatch-policy :as policy]
            [tik.rank :as rank]
            [tik.ranking :as ranking]
            [tik.reduce :as red]
            [tik.render :refer [emit-data sid tint]]
            [tik.role-source :as membership]
            [tik.select :as select]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.time Duration Instant)))

(set! *warn-on-reflection* true)

(defn- refuse [reason & msg]
  (throw (ex-info (str/join msg) {:reason reason})))

;; ------------------------------------------------------------ gathering

(defonce ^{:private true :doc "{path [size modified names]}: what a definition file names, read once per
  size and modification time."} named-in
  (atom {}))

(defn- names-in
  "{:stages :processes :roles} of the definition file `f` as sets of
  strings; a file that does not read names nothing."
  [^File f]
  (let [stamp [(.length f) (.lastModified f)]
        [held names] (get @named-in (str f))]
    (if (= stamp held)
      names
      (let [proc (try (args/read-edn-file f) (catch Exception _ nil))
            text #(str/replace (str %) #"^:" "")
            names (if (map? proc)
                    {:stages (into #{} (map (comp text :stage/id)) (:process/stages proc))
                     :processes #{(text (:process/id proc))}
                     :roles (into #{} (map text) (keys (:process/roles proc)))}
                    {})]
        (swap! named-in assoc (str f) [stamp names])
        names))))

(defn- known-names
  "Every stage, process and role the store's named and archived
  definitions name, and the roles its bindings `register` name."
  [register]
  (let [dir (io/file (core/root) "processes")
        definitions (for [d [dir (io/file dir "by-hash")]
                          ^File f (.listFiles ^File d)
                          :let [n (.getName f)]
                          :when (and (.isFile f) (str/ends-with? n ".edn") (not (str/ends-with? n ".tests.edn")))]
                      f)]
    (merge-with into
                {:stages #{} :processes #{"track"} :roles (into #{} (map name) (keys register))}
                (apply merge-with into (map names-in definitions)))))

(defn- policy-of-log
  "What a ticket that does not derive still says about a policy:
  {:ticket :error :dispatch} when its create event names the policy
  process, without :dispatch when its log cannot be read, nil for a ticket
  of another process."
  [s {:keys [id] :as record}]
  (let [found {:ticket id :error (dc/unexplained record)}]
    (try
      (let [creates (filter #(= :ticket/create (:event/type %)) (fstore/create-candidates s id))
            processes (map #(get-in % [:event/body :ticket/process]) creates)]
        (cond
          (empty? creates) found
          (some #(policy/policy-ticket? {:process/id %}) processes)
          (assoc found :dispatch (policy/dispatch-of (red/ticket-state (:credited (core/credit-ticket s id (store/events s id))))))
          :else nil))
      (catch Exception _ found))))

(defn- gathered
  "What both answers read of store `s` at `t`: {:board :tickets :steering
  :known :register}."
  [s t]
  (let [rows (:rows (dc/warm-records s t))
        {:keys [tickets records settled unread]} (ranking/open-tickets s t)
        source (core/role-source)
        register (membership/bindings source)
        definition (try (core/named-process policy/definition-name)
                        (catch clojure.lang.ExceptionInfo e
                          (when-not (= :process/missing (:reason (ex-data e))) (throw e))))]
    {:board {:tickets (mapv merge records tickets) :settled settled :unread unread}
     :tickets (into (vec (for [r rows :when (:dispatch r)] {:ticket (:id r) :dispatch (:dispatch r) :heads (:heads r)}))
                    (keep #(policy-of-log s %))
                    (filter :error rows))
     :steering (policy/steering definition (core/roles-for definition source))
     :known (known-names register)
     :register register}))

(defn- members-of
  "Who may report for `role` under the role `source`: its members in the
  bindings the source decides for every ticket, or those it gives the named
  definitions for a role it does not name."
  [source role]
  (let [bindings (membership/bindings source)]
    (if (contains? bindings role)
      (set (get-in bindings [role :members]))
      (into #{} (mapcat (fn [nm]
                          (when-let [proc (try (core/named-process nm) (catch Exception _ nil))]
                            (get-in (core/roles-for proc source) [role :members]))))
            (core/available-processes)))))

(defn member?
  "Is `actor` a member of `role` in the bound store?"
  [role actor]
  (contains? (members-of (core/role-source) role) actor))

(defn- known-role!
  [known role & [every?]]
  (when-not (and (keyword? role)
                 (or (and every? (= :every-role role)) (contains? (:roles known) (subs (str role) 1))))
    (refuse :dispatch/unknown-role "no definition and no register of the store names the role " (rank/abridged role)
            (when-let [roles (seq (:roles known))] (str "; they name " (str/join ", " (take 20 (sort roles))))))))

(defn- in-request
  "Run `f` with one set of records for everything it reads."
  [f]
  (if dc/*warm* (f) (binding [dc/*warm* (dc/request-scope)] (f))))

(defn plan-answer
  "What the dispatcher of `role` does at `t` over store `s`, or with
  `ticket` what the answer says about that one. `readings` are checked
  ones (tik.dispatch-plan/check-readings) and `from` says whose they are."
  [s t {:keys [role readings ticket from]}]
  (in-request
   (fn []
     (let [{:keys [board known] :as g} (gathered s t)
           _ (known-role! known role)
           answer (assoc (plan/decide board (policy/policy g role t) readings role t)
                         :from (or from {:kind (if readings :readings :none)}))]
       (if ticket (plan/about answer board ticket) answer)))))

(defn answered-tickets
  "The tickets an `answer` of `plan-answer` or `check-answer` rests on."
  [answer]
  (distinct (concat (when (uuid? (:ticket answer)) [(:ticket answer)])
                    (get-in answer [:policy :tickets])
                    (map :ticket (mapcat answer [:continue :start :next :end :keep :held]))
                    (when (sequential? (:tickets answer)) (map :ticket (:tickets answer))))))

(defn- selected
  "How many open tickets of `board` that wait on `role`, or on any role
  for :every-role, a policy with the values `fields` selects."
  [board role fields]
  (let [turns (rank/turns (:tickets board) (policy/compose fields))
        where (:where fields)
        inside? (if (vector? where) (apply some-fn (map select/compile where)) (constantly true))]
    (count (filter #(let [roles (:stages-of (turns (:ticket %)))]
                      (and (if (= :every-role role) (seq roles) (contains? roles role)) (inside? %)))
                   (:tickets board)))))

(defn check-answer
  "The policy tickets of `role`, every one with its records and heads, and
  what stands against signing `value` as its `record`, :standing,
  :override or :first: {:format :role :at :policy :steering :tickets
  :problems :warnings :selects :selects-later}. :selects counts the
  tickets the policy selects once the record is signed, :selects-later
  those of a standing record once the overrides in force have ended, when
  that is another policy. Without a record it describes only."
  [s t {:keys [role record value]}]
  (in-request
   (fn []
     (let [{:keys [board tickets steering known] :as g} (gathered s t)
           _ (known-role! known role true)
           current (policy/policy g role t)
           problems (case record
                      nil []
                      (:standing :override)
                      (let [bad (policy/record-problems role record value t)
                            until (when (map? value) (:until value))]
                        (cond-> (into bad (when (empty? bad) (policy/name-problems value known)))
                          (and (empty? bad) (= :override record) (<= (inst-ms until) (inst-ms t)))
                          (conj {:field :until :problem "has passed; tik dispatch policy end ends an override"})))
                      :first (if-let [p (policy/request-problem value t)] [{:field :first :problem p}] [])
                      (refuse :dispatch/bad-request "a policy has no record " (rank/abridged record)))
           with (fn [kinds] (policy/fields-with g role record value t kinds))
           fields (when (and (#{:standing :override} record) (empty? problems)) (with #{:standing :override}))
           later (when (and fields (= :standing record)) (with #{:standing}))]
       {:format plan/answer-format
        :role role
        :at t
        :policy current
        :steering steering
        :tickets (filterv :dispatch tickets)
        :problems problems
        :warnings (if (and fields (not= :none (:limit fields)) (= :none (:holds-new fields)))
                    [{:note :limit-holds-nothing}]
                    [])
        :selects (when fields (selected board role fields))
        :selects-later (when (and later (not= later fields)) (selected board role later))}))))

;; ------------------------------------------------------------ requests

(defn read-readings
  "The checked readings of the EDN `text`, which is bounded."
  [text]
  (when (< (long plan/max-readings-bytes) (alength (.getBytes ^String text "UTF-8")))
    (refuse :dispatch/bad-readings "the readings are larger than " plan/max-readings-bytes " bytes"))
  (let [readings (canonical/parse text)]
    (when-not (map? readings) (refuse :dispatch/bad-readings "the readings are no EDN map"))
    (plan/check-readings readings)))

(def refusals
  "The reasons an answer is refused for what was asked, as against a fault
  of this process."
  #{:dispatch/bad-readings :dispatch/unknown-role :dispatch/bad-request :rank/bad-readings :rank/bad-order
    :edn/malformed :canonical/too-deep :select/bad-term})

;; ------------------------------------------------------------ the text

(defn- note-text [{:keys [note layer until field problem by cause ticket error repair]}]
  (let [at (when layer (str (name (first layer)) "'s " (name (second layer))))]
    (case note
      :expired (str "the override in " at " expired at " until)
      :limit-holds-nothing "the limit holds nobody: :holds-new names no role"
      :unknown-name (str at " " field " " problem)
      :requests-broken (str "the requests do not count: " (or problem (name cause)) (when by (str ", by " by)) " - " repair)
      :unread-ticket (str "ticket " (sid ticket) " cannot be read and may hold a policy: " error)
      :selects-none "the policy selects no ticket that waits on the role"
      :no-definition (str "the store has no definition named " policy/definition-name)
      :no-steering-role (str "the definition " policy/definition-name " names no single role that signs the standing record")
      (pr-str note))))

(defn- damage-text [{:keys [layer cause by problems error repair ticket]}]
  (str (name (first layer)) "'s " (name (second layer)) ": " (name cause)
       (when by (str ", by " by))
       (when ticket (str ", ticket " (sid ticket)))
       (when (seq problems) (str ", " (str/join "; " (map #(str (:field %) " " (:problem %)) problems))))
       (when error (str ", " error))
       (when repair (str " - " repair))))

(defn- print-policy-state [{:keys [state notes broken unclaimed]}]
  (when-not (= :in-force state)
    (println (tint "31" (str "policy " (name state) ": nothing starts"))))
  (doseq [b broken] (println (str "broken: " (damage-text b))))
  (doseq [{:keys [ticket role by]} unclaimed]
    (println (str "unclaimed: ticket " (sid ticket) " by " by " names the role " (name role)
                  "; sign it again if " by " was a member, ignore it otherwise")))
  (doseq [n notes] (println (str "note: " (note-text n)))))

(defn- why-text [{:keys [why since until note upstreams waiting-for]}]
  (cond
    (and (map? why) (= :requested (:key why))) "asked for"
    (map? why) (ranking/why-text {:why why :since since})
    :else (str (name why)
               (when until (str " until " until))
               (when waiting-for (str ": " waiting-for))
               (when note (str ": " note))
               (when (seq upstreams) (str " " (str/join ", " (map sid upstreams)))))))

(defn- held-text [{:keys [reason limit] :as because}]
  (case reason
    :selector "outside the policy's :where"
    :last "taken only when nothing else can start"
    :policy "no policy in force"
    :count-missing (str "new, and the open pull requests were not counted (limit " limit ")")
    (ranking/because-text because)))

(defn- entry-line [label {:keys [ticket title session requested how] :as entry}]
  (println (str (format "%-9s" label) (tint "2" (sid ticket)) (when title (str "  " title))
                (when session (str "  session " session)) (when how (str "  " (name how)))
                "  " (why-text entry)
                (when requested (str "  (" (:by requested) ": " (:note requested) ")")))))

(defn- from-text [{:keys [kind actor at others]} now]
  (case kind
    :report (str "over the report of " actor ", " (.toMinutes (Duration/between ^Instant at ^Instant now)) " min old"
                 (when (seq others) (str "; others reported too: " (str/join ", " (map :actor others)))))
    :none "without readings: sessions, slots and pull requests are unknown"
    nil))

(defn print-plan
  "Print the `answer` of `plan-answer` in the format `opts` choose. As text
  the lists stand in the order a dispatcher works them off, and the
  tickets held back are counted per reason."
  [opts {:keys [role slots requests off unread from at held] :as answer}]
  (when-not (emit-data opts answer)
    (print-policy-state (:policy answer))
    (when-let [t (from-text from at)] (println t))
    (println (str "slots: " (:free slots) " free, " (:held slots) " held, cap " (or (:cap slots) "unknown")
                  ", policy " (or (:policy slots) "the cap") "; the policy selects " (get-in answer [:policy :selects]) " ticket(s)"))
    (doseq [[place label] [[:continue "continue"] [:start "start"] [:next "next"] [:end "end"] [:keep "keep"]]
            entry (place answer)]
      (entry-line label entry))
    (when (every? (comp empty? answer) [:continue :start :next])
      (println "Nothing to start for" (pr-str role)))
    (doseq [[text n] (sort (frequencies (map (comp held-text :because) held)))]
      (println (str "held back: " n " " text)))
    (doseq [{:keys [ticket state why until by]} requests
            :when (#{:held :waiting :ended} state)]
      (println (str "request: " (sid ticket) " by " by " until " until ": " (name state) (when why (str ", " (name why))))))
    (when (seq off) (println (str "not applied: " (str/join ", " (map name off)))))
    (doseq [{:keys [ticket error]} unread] (println (str "unread: " (sid ticket) ": " error)))))

(defn- print-about [opts {:keys [ticket role place entry request slots from at] :as answer}]
  (when-not (emit-data opts answer)
    (print-policy-state (:policy answer))
    (when-let [t (from-text from at)] (println t))
    (println (str (sid ticket) " for " (pr-str role) ": "
                  (case place
                    :not-waiting "does not wait on the role"
                    :settled "settled"
                    :unread (str "does not derive: " (:error entry))
                    :held (str "held back, " (held-text (:because entry)))
                    :next (str "starts with more slots (" (:free slots) " free), " (why-text entry))
                    (str (name place) ", " (why-text entry)))))
    (when request
      (println (str "asked for by " (:by request) " at " (:at request) " until " (:until request) ": " (:note request)
                    " (" (name (:state request)) (when (:why request) (str ", " (name (:why request)))) ")")))))

(defn- print-layers [opts role {:keys [policy] :as view}]
  (when-not (emit-data opts (select-keys view [:format :role :at :policy :steering]))
    (println (str "policy of " (name role) ": " (name (:state policy))))
    (print-policy-state policy)
    (doseq [field policy/field-names
            :let [{:keys [value from by]} (get-in policy [:fields field])]]
      (println (format "  %-14s %s  %s" (str field) (if (some? value) (pr-str value) "the cap of the account")
                       (if from (str "(" (name (first from)) " " (name (second from)) ", by " by ")") "(default)"))))
    (doseq [{:keys [ticket note by until expired?]} (:requests policy)]
      (println (str "  first " (sid ticket) " until " until (when expired? " (expired)") "  " by ": " note)))))

;; ------------------------------------------------------------ the commands

(defn- role-of [opts]
  (let [role (some-> (:role opts) str (str/replace #"^:" "") keyword)]
    (when-not role (die "which role? name it with --role worker"))
    role))

(def ^:private ^Duration longest-wait (Duration/ofDays 366))

(defn- duration-of [opts]
  (let [x (:for opts)
        d (when x (try (Duration/parse (str x)) (catch Exception _ nil)))]
    (when (and x (or (nil? d) (not (pos? (.compareTo ^Duration d Duration/ZERO)))
                     (pos? (.compareTo ^Duration d longest-wait))))
      (die (str "--for takes an ISO 8601 duration such as PT4H or P2D, of at most a year, not " x)))
    d))

(defn- check-format! [{:keys [format] :as answer}]
  (when-not (= plan/answer-format format)
    (binding [*out* *err*]
      (println (str "tik: the server answers in format " (pr-str format) ", and this tik knows format "
                    plan/answer-format "; update the older of the two")))
    (core/exit! 69))
  answer)

(defn- members [view] (or (get-in view [:steering :members]) #{}))

(defn- steered
  "What the check says of the policy of `role`, for a command that signs.
  Refused when the actor is no member of the steering role: a record of
  theirs would only take the policy out of force."
  [{:keys [check actor]} role]
  (let [{{:keys [problem] steering-role :role} :steering :as view} (check {:role role})]
    (when problem (die (note-text {:note problem})))
    (when-not (contains? (members view) actor)
      (die (str actor " is no member of " steering-role ", whose members sign policies: "
                (str/join ", " (sort (members view))))))
    view))

(defn- ticket-of
  "The policy ticket the command works on: the one --ticket names, or the
  only one for the role."
  [port {:keys [role tickets] :as view} opts]
  (if-let [ref (:ticket opts)]
    (let [id ((:ticket port) ref)]
      (or (first (filter #(= id (:ticket %)) tickets))
          (die (str "ticket " (sid id) " is no " policy/definition-name " ticket that can be read"))))
    (let [found (policy/claimed (members view) role tickets)]
      (case (count found)
        0 (die (str "no ticket holds the policy of " (name role) ": mint one with tik new " policy/definition-name
                    " and name it with --ticket"))
        1 (first found)
        (die (str "several tickets hold the policy of " (name role) ", retire one with --ticket: "
                  (str/join ", " (map (comp str :ticket) found))))))))

(defn- sign!
  "Sign `writes`, each {:path :value}, one after the other on the policy
  ticket `t`, the first only while its heads are those `t` was read at."
  [port {:keys [ticket heads]} writes]
  (loop [heads (set heads) [{:keys [path value]} & more] writes]
    (let [id ((:write! port) ticket path value heads)]
      (when more (recur #{id} more))))
  (println (str "signed " (count writes) " record(s) on " ticket)))

(def ^:private lost-first [:limit :stage-roles :own-policies])

(defn- former-record
  "The record a new one takes the place of without merging into it: the
  last readable one somebody outside the steering role signed on ticket
  `t`, or one on another ticket that names the role."
  [{:keys [role tickets] :as view} t path]
  (let [readable (fn [{:keys [dispatch]}]
                   (:value (last (filter #(and (= path (:path %)) (empty? (policy/record-problems role (second path) (:value %) (:at %))))
                                         (:writes dispatch)))))
        names-role? (fn [{:keys [dispatch]}] (some #(and (= policy/role-path (:path %)) (= role (:value %))) (:writes dispatch)))]
    (when (nil? (policy/last-readable (members view) role path (:dispatch t)))
      (some readable (cons t (filter #(and (not= (:ticket t) (:ticket %)) (names-role? %)) tickets))))))

(defn- confirm! [opts question]
  (when-not (or (:yes opts)
                (when (System/console)
                  (print (str question " [y/N] "))
                  (flush)
                  (contains? #{"y" "yes"} (str/lower-case (str/trim (str (read-line)))))))
    (die (str question " Nothing was signed; say --yes to sign it."))))

(defn- merged
  "The record after `change` over `old`; nil removes a field."
  [old change]
  (into {} (remove (comp nil? val)) (merge old change)))

(defn- in-effect
  "The record at `path` a change starts from: the last one a member signed
  that reads, unless it is an override that has ended."
  [{:keys [role at] :as view} t path]
  (let [v (:value (policy/last-readable (members view) role path (:dispatch t)))]
    (when-not (and (:until v) (<= (inst-ms (:until v)) (inst-ms at))) v)))

(defn- put-in-force!
  "Refuse to make `t` the policy ticket of the role when it is another
  role's, when the role has one, or when the store names no such role."
  [{:keys [role tickets] :as view} t]
  (let [claimed (policy/claimed (members view) role tickets)]
    (when-let [other (first (filter #(not= (:ticket t) (:ticket %)) claimed))]
      (die (str "ticket " (:ticket other) " holds the policy of " (name role) "; retire it first")))
    (when-not (contains? #{[] [role]} (vec (mapcat #(when (seq (policy/claimed (members view) % [t])) [%])
                                                   (distinct (for [w (:writes (:dispatch t)) :when (= policy/role-path (:path w))] (:value w))))))
      (die (str "ticket " (:ticket t) " is the policy ticket of another role")))))

(defn- cmd-set [port opts kind text]
  (when-not (and (#{"standing" "override"} kind) text)
    (die "usage: tik dispatch policy set standing|override '{…}' --role R [--for D] [--ticket ID] [--allow-empty] [--yes]"))
  (let [role (role-of opts)
        path [:dispatch (keyword kind)]
        change (args/parse-value text)
        _ (when-not (map? change) (die (str "a record is an EDN map of fields, not " text)))
        override? (= "override" kind)
        wait (duration-of opts)
        _ (when (and wait (not override?)) (die "--for belongs to an override; a standing record has no end"))
        _ (when (and override? (:ticket opts)) (die "--ticket puts a new ticket in force, which starts with its standing record"))
        view (steered port role)
        t (ticket-of port view opts)
        _ (when (:ticket opts) (put-in-force! view t))
        dispatch (:dispatch t)
        _ (when (some #(= :half-retired (:cause %)) (policy/ticket-damage (members view) role t))
            (die (str "ticket " (:ticket t) " is half retired; finish with tik dispatch policy retire --ticket " (:ticket t))))
        old (in-effect view t path)
        value (cond-> (merged old change)
                wait (assoc :until (.plus ^Instant (:at view) ^Duration wait)))
        {:keys [problems warnings selects selects-later]} ((:check port) {:role role :record (keyword kind) :value value})]
    (when (seq problems)
      (die (str/join "\n" (for [{:keys [field problem]} problems] (str (when field (str field " ")) problem)))))
    (doseq [k (distinct (concat policy/field-names [:until]))
            :let [a (get old k) b (get value k)]
            :when (not= a b)]
      (println (str "  " k " " (if (nil? a) "unset" (pr-str a)) " -> " (if (nil? b) "unset" (pr-str b)))))
    (doseq [w warnings] (println (str "warning: " (note-text w))))
    (println (str "selects " selects " open ticket(s)" (if (= :every-role role) "" (str " that wait on " (name role)))))
    (when selects-later (println (str "selects " selects-later " once the overrides in force have ended")))
    (when (and (some #{0} [selects selects-later]) (not (:allow-empty opts)))
      (die "the policy would select no ticket; say --allow-empty to sign it"))
    (let [former (former-record view t path)
          lost (remove #(contains? value %) (keys (dissoc former :until)))
          lost (sort-by #(let [i (.indexOf ^java.util.List lost-first %)] [(if (neg? i) 9 i) (str %)]) lost)]
      (when (seq lost)
        (println "the former record holds what this one lacks:")
        (doseq [k lost] (println (str "  " k " " (pr-str (get former k)))))
        (confirm! opts "Sign a record without them?")))
    (sign! port t (into (policy/writes-for dispatch path value)
                        (when (:ticket opts) (policy/writes-for dispatch policy/role-path role))))
    (when (and (:ticket opts) (not= :every-role role))
      (let [listed (get-in view [:policy :fields :own-policies :value])
            listed (if (vector? listed) listed [])]
        (when-not (some #{role} listed)
          (println (str "add the role to :own-policies, so that it stops when this ticket is damaged:\n"
                        "  tik dispatch policy set standing --role every-role '" (pr-str {:own-policies (conj listed role)}) "'")))))))

(defn- cmd-first [port opts ref]
  (let [role (role-of opts)
        _ (when (= :every-role role) (die "a request belongs to one role"))
        _ (when (str/blank? (str ref)) (die "usage: tik dispatch policy first <ticket> --role R --for D --note T | --drop"))
        id ((:ticket port) ref)
        view (steered port role)
        {:keys [dispatch] :as t} (ticket-of port view opts)
        at (:at view)
        old (or (:value (last (filter #(and (= policy/first-path (:path %))
                                            ((members view) (:by %))
                                            (nil? (policy/request-problem (:value %) (:at %))))
                                      (:writes dispatch))))
                [])
        ;; an entry past its end asks for nothing and would fill the list
        others (filterv #(and (not= (str id) (str (:ticket %))) (< (inst-ms at) (inst-ms (:until %)))) old)
        wait (duration-of opts)
        _ (when-not (or (:drop opts) (and wait (string? (:note opts))))
            (die "a request needs --for and --note: how long it holds, and what its session is told"))
        _ (when (and (:drop opts) (not-any? #(= (str id) (str (:ticket %))) old))
            (die (str "nobody asked for " (sid id) " first")))
        value (cond-> others
                (not (:drop opts)) (conj {:ticket id :note (:note opts) :at at :until (.plus ^Instant at ^Duration wait)}))
        {:keys [problems]} ((:check port) {:role role :record :first :value value})]
    (when (seq problems) (die (str "the list " (str/join "; " (map :problem problems)))))
    (sign! port t (policy/writes-for dispatch policy/first-path value))))

(defn- cmd-end [port opts]
  (let [role (role-of opts)
        view (steered port role)
        t (ticket-of port view opts)]
    (if (and (nil? (in-effect view t policy/override-path))
             (not-any? #(= [role :override] (:layer %)) (policy/ticket-damage (members view) role t)))
      (println (str "no override of " (name role) " is in force"))
      (sign! port t (policy/writes-for (:dispatch t) policy/override-path {:until (:at view)})))))

(defn- cmd-repair [port opts]
  (let [role (role-of opts)
        view (steered port role)
        t (ticket-of port view opts)
        damage (policy/ticket-damage (members view) role t)
        by-hand (remove #(str/includes? (str (:repair %)) "policy repair") damage)
        whole? (some #{:two-roles :half-retired :underivable} (map :cause damage))
        writes (when-not whole? (policy/repair (members view) role (:dispatch t)))]
    (if (seq writes)
      (do (sign! port t writes)
          (doseq [{:keys [path value]} writes] (println (str "  " path " " (pr-str value)))))
      (when (empty? damage) (println (str "the policy ticket of " (name role) " needs no repair"))))
    (when (seq by-hand)
      (doseq [d by-hand] (println (str "still broken: " (damage-text d))))
      (core/exit! 1))))

(defn- cmd-retire [port opts]
  (let [named? (boolean (:ticket opts))
        role (if (and named? (nil? (:role opts))) :every-role (role-of opts))
        view (steered port role)
        t (ticket-of port view opts)
        ours (members view)
        roles (filter #(seq (policy/claimed ours % [t]))
                      (distinct (for [w (:writes (:dispatch t)) :when (= policy/role-path (:path w))] (:value w))))
        roles (if (seq roles) roles [role])
        listed (get-in ((:check port) {:role :every-role}) [:policy :fields :own-policies :value])
        spare? (fn [r] (or (< 1 (count (policy/claimed ours r (:tickets view))))
                           (seq (policy/ticket-damage ours r t))))
        bound (first (filter #(and (vector? listed) (some #{%} listed) (not (and named? (spare? %)))) roles))]
    (when bound
      (die (str (name bound) " is in :own-policies of the policy for every role and would stop; take it off first")))
    (when (some #{:every-role} roles)
      (confirm! opts "Every role stops once the policy for every role is retired. Retire it?"))
    (let [todo (policy/retirement ours (:dispatch t))]
      (if (seq todo)
        (sign! port t (mapv #(hash-map :path % :value :retired) todo))
        (println (str "ticket " (:ticket t) " is retired"))))))

(defn run
  "Run `tik dispatch plan|why|policy` with the `parsed` arguments through
  `port`."
  [port {:keys [pos opts]}]
  (let [[sub & more] pos
        ask (fn [m]
              (check-format!
               ((:plan port) (merge m {:role (role-of opts)}
                                    (when-let [f (:readings opts)]
                                      {:readings (args/slurp-existing "readings" (str f))})))))
        port (update port :check #(comp check-format! %))]
    (case sub
      "plan" (print-plan opts (ask {}))
      "why" (print-about opts (ask {:ticket ((:ticket port) (or (first more) (die "usage: tik dispatch why <ticket> --role R")))}))
      "policy"
      (case (first more)
        nil (let [role (role-of opts)] (print-layers opts role ((:check port) {:role role})))
        "set" (cmd-set port opts (second more) (nth more 2 nil))
        "first" (cmd-first port opts (second more))
        "end" (cmd-end port opts)
        "repair" (cmd-repair port opts)
        "retire" (cmd-retire port opts)
        (die "usage: tik dispatch policy [set standing|override '{…}' | first <ticket> | end | repair | retire] --role R")))))

(defn- local-port
  "The port to the bound store of this host."
  [opts]
  (let [s (core/the-store)]
    {:plan (fn [request] (plan-answer s (core/now) (cond-> request (:readings request) (update :readings read-readings))))
     :check (fn [request] (check-answer s (core/now) request))
     :actor (args/actor opts)
     :ticket (fn [ref] (core/resolve-id s (str ref)))
     :write! (fn [ticket path value heads]
               (let [{:keys [process]} (core/load-ticket s (str ticket))
                     event (compose/event-for s process {:verb :set :ticket ticket :path path :raw (canonical/emit value)}
                                              (args/actor opts) (core/now))]
                 (when-not (= (set (map str heads)) (set (map str (:event/parents event))))
                   (die (str "ticket " ticket " changed since it was read; nothing was signed, run the command again")))
                 (:event/id (core/append!* s event opts))))}))

(defn cmd-dispatch
  "plan, why and policy over a store on this host."
  [{:keys [opts] :as parsed}]
  (run (local-port opts) parsed)
  (core/cache-flush!))
