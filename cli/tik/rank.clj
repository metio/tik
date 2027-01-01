;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.rank
  "The order in which a role could start the tickets it is waited on for:
  a pure function of the open tickets, an order, the caller's readings
  and the time. It starts nothing, reserves nothing and stores nothing.

  An ORDER is a map (see `presets` and `check-order`):

    :keys         the sort keys, compared one after the other:
                  :begun, :frees-limit, :blocks-others, :waited
    :begun        the fact path that marks begun work
    :group        the fact path that names the ticket's repository
    :oldest-after the ISO 8601 wait after which one old ticket may move to
                  the front
    :limit        how many open pull requests a repository may hold
    :holds-new    the roles whose new tickets the limit holds back
    :stage-roles  ordered pairs [stage role], read for a ticket whose
                  current stages declare no role

  READINGS are what only the caller knows (see `check-readings`):

    :open         {repository open-pull-requests}; one it leaves out has 0
    :slots        how many sessions the role may run
    :running      the tickets with a running session of the role
    :unstartable  {ticket note}: tickets the caller will not start

  A reading that is missing switches off the part of the ranking that
  needs it, and the answer names that part under :off."
  (:require [clojure.string :as str]
            [tik.next :as next-lens])
  (:import (java.time Duration Instant)))

(set! *warn-on-reflection* true)

(def presets
  "The orders with a name. None holds a limit or a stage: those belong to
  one store."
  {:finish-first {:keys [:begun :frees-limit :blocks-others :waited]
                  :begun [:pr :url]
                  :group [:repo]
                  :oldest-after "P2D"}
   :oldest-first {:keys [:waited]}})

;; ------------------------------------------------------------ the checks

(defn abridged
  "`x` as EDN, cut short after 80 characters: a refusal names the value it
  refuses without repeating a long one."
  [x]
  (let [text (pr-str x)]
    (if (< 80 (count text)) (str (subs text 0 80) "…") text)))

(defn- refuse [what field & msg]
  (throw (ex-info (apply str "the " ({:order "order's" :readings "readings'"} what) " " (abridged field) " " msg)
                  {:reason (keyword "rank" (str "bad-" (name what))) :field field})))

(defn- check-fields
  "`m` when it is a map whose every key `fields` (key -> [ok? expectation])
  names with a value that satisfies its ok?."
  [what m fields]
  (when-not (map? m)
    (throw (ex-info ({:order "the order is no EDN map" :readings "the readings are no EDN map"} what) {:reason (keyword "rank" (str "bad-" (name what)))})))
  (doseq [[k v] m
          :let [[ok? expected] (get fields k)]]
    (when-not ok?
      (refuse what k "is no field of it; it takes " (str/join ", " (sort (keys fields)))))
    (when-not (ok? v)
      (refuse what k "is " (abridged v) ", expected " expected)))
  m)

(def ^:private largest-count
  "Far above any real number of pull requests or sessions, and small
  enough that no sum of counts overflows."
  1000000)

(def ^:private ^Duration longest-wait
  "Longer than any store has lived, and short enough to subtract from any
  real instant."
  (Duration/ofDays 36500))

(defn- count? [x] (and (int? x) (<= 0 (long x) (long largest-count))))
(defn- list-of? [ok? x] (and (vector? x) (every? ok? x)))
(defn- fact-path? [x] (and (list-of? keyword? x) (seq x)))

(defn- duration
  "The ISO 8601 duration `x` names, or nil when it names none, a negative
  one or one past `longest-wait`."
  ^Duration [x]
  (when (string? x)
    (let [d (try (Duration/parse x) (catch java.time.format.DateTimeParseException _ nil))]
      (when (and d (not (.isNegative ^Duration d)) (not (pos? (.compareTo ^Duration d longest-wait)))) d))))

(def ^:private key-needs
  "Per sort key, the fields of the order it reads. :frees-limit reads
  :limit too, and is switched off without it."
  {:begun [:begun] :frees-limit [:begun :group] :blocks-others [] :waited []})

(def ^:private key-names (str/join ", " (sort (keys key-needs))))

(def ^:private order-fields
  {:preset [#(contains? presets %) (str "one of " (str/join ", " (sort (keys presets))))]
   :keys [#(and (list-of? key-needs %) (seq %) (apply distinct? %))
          (str "a vector of different keys out of " key-names)]
   :begun [fact-path? "a fact path such as [:pr :url]"]
   :group [fact-path? "a fact path such as [:repo]"]
   :oldest-after [duration "an ISO 8601 duration such as \"P2D\", up to 100 years"]
   :limit [count? (str "a whole number up to " largest-count)]
   :holds-new [#(list-of? keyword? %) "a vector of roles"]
   :stage-roles [#(list-of? (fn [p] (and (list-of? keyword? p) (= 2 (count p)))) %)
                 "a vector of [stage role] pairs"]})

(defn check-order
  "The whole order `order` stands for: its fields over those of the
  :preset it starts from. Throws an ex-info {:reason :rank/bad-order},
  whose message names the field, for an unknown field, an unknown or
  repeated sort key, a value of the wrong type, or a field that needs
  another one the order lacks."
  [order]
  (check-fields :order order order-fields)
  (let [whole (merge (get presets (:preset order)) (dissoc order :preset))
        needs (fn [field who fields]
                (doseq [f fields :when (nil? (get whole f))]
                  (refuse :order f "is missing: " (pr-str who) " in " (pr-str field) " needs it")))]
    (when-not (:keys whole)
      (refuse :order :keys "is missing: name the sort keys, or a :preset"))
    (doseq [k (:keys whole)] (needs :keys k (key-needs k)))
    (when (seq (:holds-new whole))
      (needs :holds-new (first (:holds-new whole)) [:limit :group :begun]))
    ;; one order of the fields, so equal orders print the same text
    (into (array-map) (keep #(find whole %))
          [:keys :begun :group :oldest-after :limit :holds-new :stage-roles])))

(defn- ticket-uuid [x]
  (cond (uuid? x) x
        (string? x) (when (= 36 (count x)) (parse-uuid x))))

(def ^:private reading-fields
  {:open [#(and (map? %) (every? (fn [[k v]] (and (string? k) (count? v))) %))
          "a map from repository to its number of open pull requests"]
   :slots [count? (str "a whole number up to " largest-count)]
   :running [#(list-of? ticket-uuid %) "a vector of full ticket ids"]
   :unstartable [#(and (map? %) (every? (fn [[k v]] (and (ticket-uuid k) (string? v) (not (str/blank? v)))) %))
                 "a map from full ticket id to a note"]})

(defn group-name
  "The one name of the repository `v` names, in a fact or in :open; nil
  for none. A keyword and a string spell the same name, as in a selector:
  :tik, \":tik\" and \"tik\" are \"tik\"."
  [v]
  (when (some? v) (str/replace (str v) #"^:" "")))

(defn- by-group-name
  "`open` keyed by `group-name`; refuses two counts for one repository."
  [open]
  (let [named (update-keys open group-name)]
    (when (< (count named) (count open))
      (refuse :readings :open "names a repository twice, once with a leading colon"))
    named))

(defn check-readings
  "`readings` with its ticket ids as uuids and its repositories by
  `group-name`. Throws an ex-info {:reason :rank/bad-readings}, whose
  message names the field, for an unknown field, a value of the wrong type
  or a repository counted twice."
  [readings]
  (cond-> (check-fields :readings (or readings {}) reading-fields)
    (:open readings) (update :open by-group-name)
    (:running readings) (update :running #(vec (distinct (map ticket-uuid %))))
    (:unstartable readings) (update :unstartable update-keys ticket-uuid)))

;; ------------------------------------------------------------ whose turn

(defn- stage-index
  "{stage [place role]} of the ordered pairs `stage-roles`, the first pair
  of a stage counting, so that a lookup costs the same however many pairs
  an order holds."
  [stage-roles]
  (into {} (map (fn [[i [stage role]]] [stage [i role]])) (rseq (vec (map-indexed vector stage-roles)))))

(defn- stage-pair
  "The [stage role] of the first pair in `index` (`stage-index`) whose
  stage is among `current`."
  [index current]
  (when-let [found (seq (keep #(find index %) current))]
    (let [[stage [_ role]] (apply min-key (comp first val) found)]
      [stage role])))

(defn- step-roles
  "{:by :stages-of} read off the steps of an acts-next answer, or nil when
  no step names a role."
  [by steps]
  (when (seq (mapcat :roles steps))
    {:by by
     :stages-of (reduce (fn [m [role stage]] (update m role (fnil conj []) stage)) {}
                        (for [{:keys [stage roles]} steps role roles] [role stage]))}))

(defn- turn
  "Whose turn `ticket` is: {:by :stages-of {role [stage]}}, or nil when
  nothing gives a role. The first that does decides: the roles its current
  stages declare (:declared), the first of the order's :stage-roles, given
  as their `index` (`stage-index`), whose stage is current (:stage), the
  roles that may sign a next step (:derived)."
  [index {:keys [current acts-next]}]
  (let [{:keys [kind steps]} acts-next]
    (or (when (= :declared kind) (step-roles :declared steps))
        (when-let [[stage role] (stage-pair index current)]
          {:by :stage :stages-of {role [stage]}})
        (when (= :derived kind) (step-roles :derived steps)))))

(defn turns
  "Whose turn each of `tickets` is under `order`, as {ticket {:by
  :stages-of {role [stage]}}}: :by names what gave the roles, :declared,
  :stage or :derived, and a ticket no rule gives to a role is left out.
  `rank` takes the turns from here."
  [tickets {:keys [stage-roles]}]
  (let [index (stage-index stage-roles)]
    (into {} (keep (fn [t] (when-let [whose (turn index t)] [(:ticket t) whose]))) tickets)))

(defn- since
  "Since when `ticket` waits on `role` without a break. A turn read off
  the current stages is asked again at every point of the :trail. The
  trail holds no facts to derive a :derived turn from, so that one waits
  since a stage its step leads to has been open."
  [index {:keys [trail]} role {:keys [by stages-of]} now]
  (or (if (= :derived by)
        (->> (stages-of role)
             (keep (fn [stage] (next-lens/holding-since trail #(contains? (:open %) stage) now)))
             (sort)
             (first))
        (next-lens/holding-since trail
                                 (fn [{:keys [current waits-on]}]
                                   (if (seq waits-on)
                                     (contains? waits-on role)
                                     (= role (second (stage-pair index current)))))
                                 now))
      now))

;; ------------------------------------------------------------ the ranking

(defn- by-id [t] (str (:ticket t)))

(defn- key-value
  "What sort key `k` compares of the candidate `c`."
  [k c]
  (case k
    :begun (:begun c)
    :frees-limit (:frees-limit c)
    :blocks-others (:blocks c)
    :waited (:since c)
    :id (by-id c)))

(defn- compare-key [k a b]
  (let [x (key-value k a) y (key-value k b)]
    (case k
      (:begun :frees-limit :blocks-others) (compare y x)
      (:waited :id) (compare x y))))

(defn- comparator-of
  "Compares two candidates by each of `ks` in turn."
  [ks]
  (fn [a b] (or (first (remove zero? (map #(compare-key % a b) ks))) 0)))

(def ^:private older
  "The longer wait first, and of equal waits the smaller id, so that of
  tickets which began to wait together exactly one is the oldest."
  (comparator-of [:waited :id]))

(defn- parts-off
  "The parts of the ranking `order` asks `role` for and `readings` cannot
  serve, each with what it lacks."
  [order role readings]
  (let [ks (set (:keys order))
        given (merge readings (select-keys order [:limit]))
        lacks (fn [fields] (vec (remove #(some? (get given %)) fields)))
        part (fn [asked? p fields] (when-let [missing (and asked? (seq (lacks fields)))]
                                     {:part p :needs (vec missing)}))
        slots (:slots readings)]
    (vec (remove nil?
                 [(part (some #{role} (:holds-new order)) :limit [:open])
                  (part (:frees-limit ks) :frees-limit [:limit :open])
                  (when (:oldest-after order)
                    (or (part true :oldest [:slots :running])
                        (when (< (long slots) 2) {:part :oldest :slots slots})))
                  (part true :running [:running])
                  (part true :unstartable [:unstartable])]))))

(defn- move-oldest
  "`ranked` with its longest waiting ticket in front, marked :moved?, when
  that ticket has waited for `after` or longer and none of the tickets
  `running`, which wait on the same role, is older."
  [ranked running ^Duration after ^Instant now]
  (let [oldest (first (sort older ranked))]
    (if (and oldest
             (not= (:ticket oldest) (:ticket (first ranked)))
             (not (.isAfter ^Instant (:since oldest) (.minus now after)))
             (not-any? #(neg? (long (older % oldest))) running))
      (into [(assoc oldest :moved? true)] (remove #(= (:ticket oldest) (:ticket %))) ranked)
      ranked)))

(defn- use-places
  "{:ranked :held}: walks `ranked` from the top, where each new ticket
  takes one of its repository's `free` places, and holds back one that
  finds none left."
  [ranked free limit-reason]
  (loop [[c & more] ranked, taken {}, ranked [], held []]
    (if-not c
      {:ranked ranked :held held}
      (let [group (:group c)
            ahead (get taken group 0)]
        (cond
          (or (:begun c) (nil? group)) (recur more taken (conj ranked c) held)
          (< (long ahead) (long (free group))) (recur more (assoc taken group (inc (long ahead))) (conj ranked c) held)
          :else (recur more taken ranked (conj held (assoc c :because (limit-reason group ahead)))))))))

(defn- why
  "The reason candidate `a` stands before its next one `b`: the first of
  the sort keys `ks` that tells them apart, with both values."
  [ks a b]
  (cond
    (:moved? a) {:key :oldest}
    (nil? b) {:key :last}
    :else (let [k (first (remove #(zero? (long (compare-key % a b))) ks))]
            {:key k :this (key-value k a) :next (key-value k b)})))

(defn rank
  "The tickets `role` could start at `now`, in the order `order`, given
  the caller's `readings`; both are checked first (`check-order`,
  `check-readings`).

  `tickets` are the open tickets of the store, each {:ticket uuid :title
  :current #{stage} :acts-next :trail :facts {path value} :blocked-by
  [upstream]}, with :acts-next as tik.next/acts-next and :trail as
  tik.next/trail answer them, and :blocked-by the unsettled upstreams.

  Returns {:role :order :ranked :held :unowned :off}. Every ticket whose
  turn is the role's (`turn`) is in :ranked with the reason for its place
  (:why) or in :held with the reason it cannot start (:because). :unowned
  holds the begun tickets no role is responsible for, whichever role was
  asked for."
  [tickets role order readings ^Instant now]
  (let [{:keys [begun group limit oldest-after] :as order} (check-order order)
        {:keys [open slots unstartable] :as readings} (check-readings readings)
        index (stage-index (:stage-roles order))
        running? (set (:running readings))
        blocks (frequencies (mapcat (comp distinct :blocked-by) tickets))
        group-of (fn [t] (when group (group-name (get (:facts t) group))))
        begun? (fn [t] (boolean (and begun (contains? (:facts t) begun))))
        open-in (fn [g] (get open g 0))
        running-new (frequencies (for [t tickets :when (and (running? (:ticket t)) (not (begun? t)))] (group-of t)))
        places? (and (some #{role} (:holds-new order)) open)
        free (fn [g] (if places? (- (long limit) (long (open-in g)) (long (get running-new g 0))) Long/MAX_VALUE))
        limit-reason (fn [g ahead] {:reason :limit :group g :open (open-in g) :running (get running-new g 0)
                                    :ahead ahead :limit limit})
        full? (fn [g] (boolean (and limit open g (>= (long (open-in g)) (long limit)))))
        ks (conj (vec (remove #(and (= :frees-limit %) (not (and limit open))) (:keys order))) :id)
        brief (fn [t] (-> (select-keys t [:ticket :title]) (assoc :current (vec (sort-by str (:current t))))))
        whose-turn (turns tickets order)
        candidates (for [t tickets
                         :let [{:keys [by stages-of] :as whose} (whose-turn (:ticket t))]
                         :when (contains? stages-of role)
                         :let [begun? (begun? t) g (group-of t)]]
                     (cond-> (assoc (brief t)
                                    :turn {:by by :stages (vec (distinct (stages-of role)))}
                                    :since (since index t role whose now)
                                    :blocks (get blocks (:ticket t) 0)
                                    :blocked-by (:blocked-by t)
                                    :frees-limit (and begun? (full? g)))
                       begun (assoc :begun begun?)
                       g (assoc :group g)))
        because (fn [{:keys [ticket blocked-by begun group]}]
                  (cond
                    (running? ticket) {:reason :running}
                    (seq blocked-by) {:reason :depends-on :upstreams (vec (distinct blocked-by))}
                    (contains? unstartable ticket) {:reason :unstartable :note (get unstartable ticket)}
                    (and (not begun) group (not (pos? (long (free group))))) (limit-reason group 0)))
        judged (map #(assoc % :because (because %)) candidates)
        held (filter :because judged)
        sorted (sort (comparator-of ks) (map #(dissoc % :because) (remove :because judged)))
        placed (use-places (if (and oldest-after slots (:running readings) (<= 2 (long slots)))
                             (move-oldest sorted (filter (comp running? :ticket) candidates)
                                          (duration oldest-after) now)
                             sorted)
                           free limit-reason)
        ranked (:ranked placed)
        shown #(dissoc % :blocked-by :frees-limit :moved?)]
    {:role role
     :order order
     :ranked (mapv (fn [a b] (assoc (shown a) :why (why ks a b))) ranked (concat (rest ranked) [nil]))
     :held (mapv shown (sort (comparator-of ks) (concat held (:held placed))))
     :unowned (vec (for [t (sort-by by-id tickets)
                         :when (and (not (contains? whose-turn (:ticket t))) (begun? t))]
                     (assoc (brief t) :acts-next (:acts-next t))))
     :off (parts-off order role readings)}))
