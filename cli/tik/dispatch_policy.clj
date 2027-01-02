;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatch-policy
  "What the signed records of a store's dispatch-policy tickets say a
  role's dispatcher may start: a pure function of those records, the
  members of the steering role and the time.

  A policy ticket is for one role, or for :every-role, and holds a
  standing record, an override with an expiry and a list of requests. The
  layers decide field by field, lowest first: standing of every role,
  standing of the role, override of every role, override of the role.

  Everything here fails closed. A record somebody outside the steering
  role wrote, one that is disputed, retracted, contested or unreadable,
  and a second ticket for the same role make the policy broken, never
  narrower in what it forbids. A broken or missing policy starts nothing.

  The input per ticket is its DISPATCH map (`dispatch-of`):

    :writes   every assertion of a policy fact, in fold order, as
              {:path :value :by :at}
    :disputed the paths ever disputed, a withdrawn dispute included
    :status   {path fact-status}"
  (:require [clojure.string :as str]
            [tik.guard :as guard]
            [tik.rank :as rank]
            [tik.reduce :as red]
            [tik.select :as select])
  (:import (java.time Duration Instant)))

(set! *warn-on-reflection* true)

(def definition-name
  "The name of the process definition policy tickets pin."
  "dispatch-policy")

(def role-path [:dispatch :role])
(def standing-path [:dispatch :standing])
(def override-path [:dispatch :override])
(def first-path [:dispatch :first])
(def paths [role-path standing-path override-path first-path])

(defn policy-ticket?
  "Is `process`, a definition, the one policy tickets pin?"
  [process]
  (let [p (:process/id process)]
    (and (or (keyword? p) (string? p)) (= definition-name (name p)))))

(defn dispatch-of
  "The DISPATCH map of a ticket with the folded `state`."
  [state]
  {:writes (vec (for [e (:log state)
                      :let [{:fact/keys [path value]} (:event/body e)]
                      :when (and (= :fact/assert (:event/type e)) (some #{path} paths))]
                  {:path path :value value :by (:event/actor e) :at (:event/at e)}))
   :disputed (set (for [e (:log state)
                             :let [path (:fact/path (:event/body e))]
                             :when (and (= :fact/dispute (:event/type e)) (some #{path} paths))]
                         path))
   :status (into {} (map (juxt identity #(red/fact-status state %))) paths)})

;; ------------------------------------------------------------ the fields

(def longest-override (Duration/ofDays 31))
(def longest-request (Duration/ofDays 7))
(def ^:private most-requests 20)
(def ^:private longest-note 500)

(def ^:private latest-second (.getEpochSecond (Instant/parse "9999-12-31T23:59:59Z")))

(defn instant?
  "Is `x` an instant from 1970 to 9999? One outside them cannot be counted in
  milliseconds or moved by a duration."
  [x]
  (and (inst? x)
       (<= 0
           (if (instance? Instant x) (.getEpochSecond ^Instant x) (quot (inst-ms x) 1000))
           (long latest-second))))

(defn- between? [lo hi x] (and (int? x) (<= (long lo) (long x) (long hi))))
(defn- some-of? [hi ok? x] (and (vector? x) (<= 1 (count x) (long hi)) (every? ok? x)))
(defn- selector? [x]
  (and (string? x) (not (str/blank? x)) (<= (count x) 500)))
(defn- bad-selector
  "Why the selectors `v` of a field do not compile, or nil."
  [v]
  (when (vector? v)
    (some #(try (select/compile %) nil
                (catch clojure.lang.ExceptionInfo e (ex-message e)))
          v)))

(def ^:private split-fields
  "The fields of an order that stand in a policy on their own."
  [:limit :holds-new :stage-roles :begun :group])

(def defaults
  "The value of each field no layer names. :slots has none: the cap the
  caller reports stands for it."
  {:where :all :last :none :order :finish-first :limit :none :holds-new :none
   :stage-roles :none :begun [:pr :url] :group [:repo] :own-policies :none})

(defn compose
  "The order tik.rank reads, out of the policy values `fields`. :begun and
  :group are always given, since a preset may lack what a limit needs, and
  :holds-new only under a limit."
  [fields]
  (let [{:keys [order limit holds-new stage-roles begun group]} (merge defaults fields)
        order (if (keyword? order) {:preset order} order)]
    (cond-> (assoc (apply dissoc order split-fields) :begun begun :group group)
      (not= :none limit) (assoc :limit limit)
      (not (or (= :none limit) (= :none holds-new))) (assoc :holds-new holds-new)
      (not= :none stage-roles) (assoc :stage-roles stage-roles))))

(defn- bad-order
  "Why `v` is no :order, or nil."
  [v]
  (if-let [own (when (map? v) (first (filter #(contains? v %) split-fields)))]
    (str "holds " own ", which is a field of the policy")
    (when (or (keyword? v) (map? v))
      (try (rank/check-order (compose {:order v})) nil
           (catch clojure.lang.ExceptionInfo e (ex-message e))))))

(def ^:private every-layer-fields
  {:where [#(or (= :all %) (some-of? 10 selector? %)) ":all or 1 to 10 selectors of at most 500 characters" bad-selector]
   :last [#(or (= :none %) (some-of? 10 selector? %)) ":none or 1 to 10 selectors of at most 500 characters" bad-selector]
   :order [#(or (keyword? %) (map? %)) "the name of an order or a map of its fields" bad-order]
   :limit [#(or (= :none %) (between? 0 100 %)) ":none or a whole number from 0 to 100"]
   :holds-new [#(or (= :none %) (some-of? 20 keyword? %)) ":none or 1 to 20 roles"]
   :slots [#(between? 0 50 %) "a whole number from 0 to 50"]})

(def ^:private every-role-fields
  {:stage-roles [#(or (= :none %) (some-of? 100 (fn [p] (and (some-of? 2 keyword? p) (= 2 (count p)))) %))
                 ":none or 1 to 100 pairs [stage role]"]
   :begun [#(some-of? 10 keyword? %) "a fact path such as [:pr :url]"]
   :group [#(some-of? 10 keyword? %) "a fact path such as [:repo]"]
   :own-policies [#(or (= :none %) (some-of? 50 keyword? %)) ":none or 1 to 50 roles"]})

(def field-names
  "Every field a record may hold, those of the policy for every role
  last."
  (into (vec (keys every-layer-fields)) (keys every-role-fields)))

(defn record-problems
  "Why `value` is no readable `kind` (:standing or :override) of the policy
  for `role`, signed at `at`: a vector of {:field :problem}, empty when it
  is readable."
  [role kind value ^Instant at]
  (cond
    (not (map? value)) [{:field nil :problem (str "is " (rank/abridged value) ", expected a map of fields")}]
    (not (instant? at)) [{:field nil :problem (str "was signed at " (rank/abridged at) ", expected an instant from 1970 to 9999")}]
    :else
    (let [fields (cond-> every-layer-fields (= :every-role role) (merge every-role-fields))]
      (into
       (if (= :override kind)
         (let [until (:until value)]
           (cond
             (nil? until) [{:field :until :problem "is missing: an override names when it ends"}]
             (not (instant? until)) [{:field :until :problem (str "is " (rank/abridged until) ", expected an instant from 1970 to 9999")}]
             (.isAfter (Instant/ofEpochMilli (inst-ms until)) (.plus at ^Duration longest-override))
             [{:field :until :problem "is more than 31 days after the signature"}]
             :else []))
         [])
       (for [[k v] (sort-by (comp str key) (cond-> value (= :override kind) (dissoc :until)))
             :let [[ok? expected why-not] (get fields k)
                   problem (cond
                             (and (nil? ok?) (contains? every-role-fields k))
                             "belongs to the policy for every role"
                             (nil? ok?) (str "is no field; a policy takes " (str/join ", " (sort (keys fields))))
                             (not (ok? v)) (str "is " (rank/abridged v) ", expected " expected)
                             why-not (why-not v))]
             :when problem]
         {:field k :problem problem})))))

(defn- ticket-uuid [x]
  (cond (uuid? x) x
        (and (string? x) (= 36 (count x))) (parse-uuid x)))

(defn request-problem
  "Why the list `value`, signed at `at`, holds no readable requests, or
  nil."
  [value ^Instant at]
  (letfn [(after? [a b] (pos? (compare (inst-ms a) (inst-ms b))))]
    (cond
      (not (instant? at)) (str "was signed at " (rank/abridged at) ", expected an instant from 1970 to 9999")
      (not (vector? value)) (str "is " (rank/abridged value) ", expected a vector of requests")
      (< (long most-requests) (count value)) (str "holds more than " most-requests " requests")
      (not-every? #(and (map? %) (= #{:ticket :note :at :until} (set (keys %)))) value)
      "holds an entry without exactly :ticket, :note, :at and :until"
      (not-every? (comp ticket-uuid :ticket) value) "holds an entry without a full ticket id"
      (not-every? #(and (string? (:note %)) (not (str/blank? (:note %))) (<= (count (:note %)) (long longest-note))) value)
      (str "holds a note that is blank or longer than " longest-note " characters")
      (not-every? #(and (instant? (:at %)) (instant? (:until %))) value)
      "holds an entry whose :at or :until is no instant from 1970 to 9999"
      (some #(after? (:at %) at) value) "holds a request made after the list was signed"
      (some #(after? (:until %) (.plus (Instant/ofEpochMilli (inst-ms (:at %))) ^Duration longest-request)) value)
      "holds a request of more than 7 days"
      (and (seq value) (not (apply distinct? (map (comp ticket-uuid :ticket) value)))) "names a ticket twice")))

;; ------------------------------------------------------------ the names

(defn name-problems
  "The names in the selectors of `record` that `known`, {:stages
  :processes :roles} with sets of strings, does not hold, and a bare `or`,
  as {:field :problem :name}. A selector that does not compile names
  nothing."
  [record known]
  (vec (for [field [:where :last]
             :let [v (when (map? record) (get record field))]
             selector (when (and (vector? v) (not (bad-selector v))) v)
             :let [named (select/names selector)]
             [kind word] [[:processes "process"] [:stages "stage"] [:roles "role"] [:or? "or"]]
             nm (if (= :or? kind) (when (:or? named) ["or"]) (remove (get known kind #{}) (kind named)))]
         {:field field :name nm
          :problem (if (= :or? kind)
                     "holds the bare word or, which is a search for that word; write two selectors instead"
                     (str "names the " word " " nm ", which no definition of the store has"))})))

;; ------------------------------------------------------------ who steers

(defn steering
  "{:role :members} of the role that signs policies: the one the named
  definition `definition` lets sign the standing record, with its members
  out of `roles`. {:problem :no-definition} without a definition and
  {:problem :no-steering-role} for one that names none or several."
  [definition roles]
  (let [signers (when (map? definition)
                  (distinct (for [stage (:process/stages definition)
                                  g (:guards stage)
                                  [role path] (guard/positive-signatures g)
                                  :when (= standing-path path)]
                              role)))]
    (cond
      (nil? definition) {:problem :no-definition}
      (not= 1 (count signers)) {:problem :no-steering-role}
      :else {:role (first signers) :members (set (get-in roles [(first signers) :members]))})))

;; ------------------------------------------------------------ one ticket

(defn- member-writes [members {:keys [writes]}] (filterv (comp members :by) writes))

(defn- last-value
  "The value of the last write to `path` among `writes`, or ::none."
  [writes path]
  (:value (last (filter #(= path (:path %)) writes)) ::none))

(defn- claims
  "The roles a ticket is the policy of: those a present member signed on
  it. Without one, the role its role fact holds counts once a present
  member signed another of its records, since the ticket then was a policy
  of the steering role."
  [members {:keys [status writes] :as dispatch}]
  (let [ours (member-writes members dispatch)
        role? #(and (keyword? %) (not (#{:none :retired :repairing} %)))
        signed (into [] (comp (filter #(= role-path (:path %))) (map :value) (filter role?) (distinct)) ours)]
    (or (seq signed)
        (when (seq ours)
          (let [held (if status (get-in status [role-path :value]) (last-value writes role-path))]
            (when (role? held) [held]))))))

(defn- retired-by-member
  "Of the policy facts, those whose last value by a present member is
  :retired."
  [members dispatch]
  (let [ours (member-writes members dispatch)]
    (filterv #(= :retired (last-value ours %)) paths)))

(defn retirement
  "The facts of a policy ticket still to be set to :retired, the role
  last."
  [members dispatch]
  (let [done (set (retired-by-member members dispatch))]
    (into [] (remove done) [standing-path override-path first-path role-path])))

(defn- damage
  "Why the fact with status `fs` does not hold what a member signed, as
  {:cause :by}, or nil."
  [members {:keys [status by claims]}]
  (case status
    :present (when-not (members by) {:cause :foreign :by by})
    :conflicted {:cause :conflicted :by (str/join ", " (sort (distinct (map :by claims))))}
    :absent {:cause :absent}
    {:cause status :by by}))

(defn- record-damage
  "Why the record at `path` of the policy ticket for `role` is not in
  force, or nil; an override nobody wrote is none."
  [members role path {:keys [status]}]
  (let [{:keys [value by at] :as fs} (get status path)
        {:keys [cause] :as broken} (damage members fs)
        kind (second path)]
    (cond
      (and (= :absent cause) (= override-path path)) nil
      (= :absent cause) {:cause :no-standing}
      broken broken
      (= :repairing value) {:cause :repairing :by by}
      (= :retired value) {:cause :half-retired :by by}
      :else (when-let [problems (seq (record-problems role kind value at))]
              {:cause :unreadable :by by :problems (vec problems)}))))

(defn last-readable
  "The last value a present member signed for the record at `path` of the
  policy for `role` that is readable, as {:value :by :at}, or nil."
  [members role path dispatch]
  (last (filter #(and (= path (:path %))
                      (empty? (record-problems role (second path) (:value %) (:at %))))
                (member-writes members dispatch))))

(defn writes-for
  "The values to sign one after the other so that `value` holds at `path`:
  one, or after any dispute of the path two, since a disputed value does
  not count when it is only signed again."
  [dispatch path value]
  (if (contains? (:disputed dispatch) path)
    [{:path path :value (if (= role-path path) :none :repairing)} {:path path :value value}]
    [{:path path :value value}]))

(defn- command [role & more]
  (str "tik dispatch policy " (str/join " " more) (when role (str " --role " (name role)))))

(defn ticket-damage
  "Everything that keeps the claimed policy ticket `t`, {:ticket :dispatch
  :error}, for `role` out of force: a vector of {:layer :ticket :cause :by
  :repair}, empty when it is sound."
  [members role {:keys [ticket dispatch error]}]
  (let [retire (str "tik dispatch policy retire --ticket " ticket)
        entry (fn [layer m repair] (cond-> (merge {:layer [role layer] :ticket ticket} m)
                                     repair (assoc :repair repair)))
        two? (< 1 (count (claims members dispatch)))
        retired (retired-by-member members dispatch)]
    (cond
      error [(entry :ticket {:cause :underivable :error error} nil)]
      two? [(entry :role {:cause :two-roles :roles (vec (claims members dispatch))} retire)]
      (seq retired) [(entry :ticket {:cause :half-retired} retire)]
      :else
      (let [fs (get-in dispatch [:status role-path])
            role-fact (or (damage members fs)
                          (when (not= role (:value fs)) {:cause :repairing :by (:by fs)}))]
        (into (if role-fact [(entry :role role-fact (command role "repair"))] [])
              (for [path [standing-path override-path]
                    :let [broken (record-damage members role path dispatch)]
                    :when broken]
                (entry (second path) broken
                       (cond
                         (last-readable members role path dispatch) (command role "repair")
                         (= override-path path) (command role "end")
                         :else (command role "set standing '{…}'")))))))))

(defn repair
  "What `policy repair` signs on the policy ticket with `dispatch` for
  `role`, in order, as {:path :value}. A record no member signed a
  readable value of is left alone: what it held may have been a former
  member's restriction."
  [members role dispatch]
  (let [fs (get-in dispatch [:status role-path])]
    (into (vec (mapcat (fn [path]
                         (when (record-damage members role path dispatch)
                           (when-let [{:keys [value]} (last-readable members role path dispatch)]
                             (writes-for dispatch path value))))
                       [standing-path override-path]))
          (when (or (damage members fs) (not= role (:value fs)))
            (writes-for dispatch role-path role)))))

;; ------------------------------------------------------------ every ticket

(defn claimed
  "The policy tickets for `role` among `tickets` that are not retired."
  [members role tickets]
  (filterv (fn [{:keys [dispatch]}]
             (and dispatch
                  (some #{role} (claims members dispatch))
                  (not= (count paths) (count (retired-by-member members dispatch)))))
           tickets))

(defn- source
  "How the policy of `role` stands: {:ticket} when one sound ticket holds
  it, {:broken [damage]} when something keeps it out of force, nil when no
  ticket is for the role."
  [members role tickets]
  (let [found (claimed members role tickets)]
    (when (seq found)
      (let [broken (into (if (< 1 (count found))
                           (mapv (fn [{:keys [ticket]}]
                                   {:layer [role :ticket] :ticket ticket :cause :doubled
                                    :repair (str "tik dispatch policy retire --ticket " ticket)})
                                 found)
                           [])
                         (mapcat #(ticket-damage members role %))
                         found)]
        (if (seq broken) {:broken broken} {:ticket (first found)})))))

(defn- layers-of
  "The layers of the sound policy ticket `t` for `role`, as {:layer :kind
  :value :by :at}."
  [role {:keys [dispatch]}]
  (for [path [standing-path override-path]
        :let [{:keys [status value by at]} (get-in dispatch [:status path])]
        :when (= :present status)]
    {:layer [role (second path)] :kind (second path) :value value :by by :at at}))

(defn- passed? [until ^Instant now] (<= (inst-ms until) (.toEpochMilli now)))

(defn- decide-fields
  "{field {:value :from :by}} over `layers`, lowest first."
  [layers]
  (reduce (fn [m {:keys [layer value by]}]
            (reduce-kv (fn [m k v] (assoc m k {:value v :from layer :by by})) m (dissoc value :until)))
          (update-vals defaults #(hash-map :value % :from nil))
          layers))

(defn- by-precedence
  "`layers`, lowest first."
  [layers]
  (sort-by (fn [{:keys [kind] [role] :layer}] [(if (= :standing kind) 0 1) (if (= :every-role role) 0 1)]) layers))

(defn- ended?
  "Is `layer` an override that has ended at `now`?"
  [now {:keys [kind value]}]
  (and (= :override kind) (passed? (:until value) now)))

(defn fields-with
  "{field value} of the policy of `role` at `now` once `value` is the record
  `kind` of its own ticket, out of the layers whose kind is in `kinds`. A
  field `value` lacks is decided by the other layers that are readable and
  signed by a member."
  [{:keys [tickets steering]} role kind value now kinds]
  (let [members (or (:members steering) #{})
        others (for [r (distinct [:every-role role])
                     t (take 1 (claimed members r tickets))
                     {[_ k :as layer] :layer :as l} (layers-of r t)
                     :when (and (not= [role kind] layer)
                                (nil? (record-damage members r [:dispatch k] (:dispatch t)))
                                (not (ended? now l)))]
                 l)]
    (update-vals (decide-fields (by-precedence (filter (comp kinds :kind)
                                                       (conj others {:layer [role kind] :kind kind :value value}))))
                 :value)))

(defn- requests-of
  "{:requests :note} of the sound policy ticket `t`: the requests its list
  holds that have not expired at `now`, each with its signer, or a note
  naming why the list does not count."
  [members role {:keys [dispatch]} now]
  (let [{:keys [value at] :as fs} (get-in dispatch [:status first-path])
        {:keys [cause by]} (damage members fs)
        problem (when-not cause
                  (cond (= :repairing value) "is being repaired"
                        :else (request-problem value at)))
        signer (fn [entry]
                 (:by (first (filter #(and (= first-path (:path %)) (vector? (:value %)) (some #{entry} (:value %)))
                                     (member-writes members dispatch)))))]
    (cond
      (= :absent cause) {:requests []}
      (or cause problem)
      {:requests []
       :note (cond-> {:note :requests-broken :layer [role :first] :cause (or cause :unreadable)
                      :repair (command role "first <ticket> --for D --note T")}
               by (assoc :by by)
               problem (assoc :problem problem))}
      :else {:requests (vec (for [r value]
                              (assoc r :ticket (ticket-uuid (:ticket r)) :by (signer r)
                                     :expired? (passed? (:until r) now))))})))

(defn- unclaimed
  "The tickets no present member claimed whose role fact names `role`."
  [members role tickets]
  (vec (for [{:keys [ticket dispatch]} tickets
             :when (and dispatch (empty? (claims members dispatch)))
             :let [{:keys [value by]} (last (filter #(= role-path (:path %)) (:writes dispatch)))]
             :when (= role value)]
         {:ticket ticket :role role :by by})))

(defn policy
  "The policy of `role` at `now`. `tickets` are the store's policy tickets,
  each {:ticket id :dispatch}, with an :error when the ticket does not
  derive and without :dispatch when its log cannot be read; `steering` is
  what `steering` answers, `known` the names a selector may use.

  Returns {:state :role :fields :order :turns :notes :broken :unclaimed
  :requests :tickets}. :state is :in-force, :broken or :missing. :turns is
  :all while a policy for every role is in force, and :declared without
  one: whose turn a ticket is may then be read off its own stages only.
  :fields and :order hold what the sound layers say, and bind nobody
  unless :state is :in-force."
  [{:keys [tickets steering known]} role now]
  (let [{:keys [members problem]} steering
        members (or members #{})
        unread (for [{:keys [ticket error dispatch]} tickets :when (and error (nil? dispatch))]
                 {:note :unread-ticket :ticket ticket :error error})
        every (source members :every-role tickets)
        common (when-let [t (:ticket every)]
                 (remove (partial ended? now) (layers-of :every-role t)))
        listed (let [v (get-in (decide-fields common) [:own-policies :value])]
                 (if (vector? v) (set v) #{}))
        own (when-not (= :every-role role) (source members role tickets))
        orphan (when (and (:ticket every) (listed role) (nil? own))
                 [{:layer [role :ticket] :cause :no-policy-of-its-own
                   :repair (command role "set standing '{…}' --ticket <id>")}])
        broken (into (vec (:broken every)) (concat (:broken own) orphan))
        state (cond
                (:broken every) :broken
                (nil? every) :missing
                (seq broken) :broken
                :else :in-force)
        all-layers (concat (when-let [t (:ticket every)] (layers-of :every-role t))
                           (when-let [t (:ticket own)] (layers-of role t)))
        {dropped true layers false} (group-by (partial ended? now) all-layers)
        fields (decide-fields (by-precedence layers))
        value #(get-in fields [% :value])
        {:keys [requests note]} (when (:ticket own) (requests-of members role (:ticket own) now))]
    {:state state
     :role role
     :fields fields
     :order (compose (update-vals fields :value))
     :turns (if (:ticket every) :all :declared)
     :notes (vec (concat
                  (when problem [{:note problem}])
                  (for [{:keys [layer value]} dropped] {:note :expired :layer layer :until (:until value)})
                  (when (and (not= :none (value :limit)) (= :none (value :holds-new)))
                    [{:note :limit-holds-nothing}])
                  (for [{:keys [layer value]} layers
                        p (name-problems value known)]
                    (assoc p :note :unknown-name :layer layer))
                  (when note [note])
                  unread))
     :broken broken
     :unclaimed (into (if (nil? every) (unclaimed members :every-role tickets) [])
                      (when-not (or own (listed role) (= :every-role role)) (unclaimed members role tickets)))
     :requests (if (= :in-force state) (vec requests) [])
     :tickets (into [] (comp (mapcat #(claimed members % tickets)) (map :ticket) (distinct))
                    [:every-role role])}))
