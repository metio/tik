;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.review-view
  "What a reviewer sees of one waiting item before signing it: the values
  the signature sets, what else waits on the reviewer there, and the facts
  the decision rests on.

  `ticket-view` and `definition-view` answer a view as data, `render` lays
  one out in lines no wider than the terminal, and `confirmation` lists
  the items that are about to be signed. Everything here is pure.

  A stage may declare the order of its facts under :review (`review-of`).
  A declaration orders and never hides: a fact it leaves out stands under
  the other facts.

  Titles, values, signers and definitions are written by others, so every
  text passes through `visible` before it is laid out."
  (:require [briko.text :as text]
            [clojure.set :as set]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.reduce :as red]
            [tik.render :refer [shash]]
            [tik.stage :as stage]))

(set! *warn-on-reflection* true)

;; ----------------------------------------------------------- declaration

(defn- fact-path?
  "Is `x` the path of a fact, a vector of keywords?"
  [x]
  (and (vector? x) (pos? (count x)) (every? keyword? x)))

(defn- stage-of
  "The stage `id` of `process`."
  [process id]
  (first (filter #(= id (:stage/id %)) (:process/stages process))))

(defn review-of
  "The :review declaration of the stage `stage-id` of `process`: {:facts
  [path …] :text #{path …}}, or nil when it declares no fact. Every
  malformed part, and every path the process does not declare, is dropped,
  so a definition cannot break a review."
  [process stage-id]
  (let [declared? #(and (fact-path? %) (contains? (:process/facts process) %))
        paths #(when (sequential? %) (filter declared? %))
        {:keys [facts text]} (let [r (:review (stage-of process stage-id))] (when (map? r) r))
        facts (vec (distinct (paths facts)))]
    (when (seq facts)
      {:facts facts :text (set/intersection (set (paths text)) (set facts))})))

;; ------------------------------------------------------------------ text

(defn visible
  "`s` with every hidden code point (control and format characters, ESC
  included) written as \\uXXXX. Nothing is removed, so what is signed is
  what is shown."
  [s]
  (str/replace (str s) text/hidden-pattern
               (fn [^String c]
                 (let [cp (.codePointAt c 0)]
                   (if (< 0xFFFF cp) (format "\\u{%X}" cp) (format "\\u%04X" cp))))))

(defn- line-length
  "How many of the grapheme clusters `gs` fill a line of `width` columns,
  at least one: up to the last space in the second half of the line, else
  as many as fit."
  [gs width]
  (let [fit (loop [n 0 used 0]
              (if (< n (count gs))
                (let [used (+ used (long (text/columns (nth gs n))))]
                  (if (<= used (long width)) (recur (inc n) used) n))
                n))]
    (if (= fit (count gs))
      fit
      (or (first (filter #(= " " (nth gs (dec (long %)))) (range fit (quot fit 2) -1)))
          (max 1 fit)))))

(defn wrap
  "The `visible` text `s` in lines of at most `width` columns. Line breaks
  and indentation stay, and joining the lines of a paragraph gives the
  paragraph back."
  [s width]
  (into []
        (mapcat (fn [line]
                  (loop [gs (vec (re-seq #"\X" (visible line))) out []]
                    (if (empty? gs)
                      (if (empty? out) [""] out)
                      (let [n (line-length gs width)]
                        (recur (subvec gs n) (conj out (str/join (subvec gs 0 n)))))))))
        (str/split (str s) #"\n" -1)))

(defn one-line
  "`s` as one `visible` line of at most `width` columns, cut with the
  number of characters left out."
  [s width]
  (let [line (visible s)]
    (if (<= (long (text/columns line)) (long width))
      line
      (let [gs (vec (re-seq #"\X" line))
            mark #(str "… (+" % " characters)")
            room (max 0 (- (long width) (count (mark (count line)))))
            n (loop [n 0 used 0]
                (let [used (+ used (long (text/columns (nth gs n))))]
                  (if (<= used room) (recur (inc n) used) n)))
            left (str/join (subvec gs n))]
        (text/cut (str (str/join (subvec gs 0 n)) (mark (.codePointCount ^String left 0 (count left))))
                  width)))))

(defn pretty
  "The EDN value `x` as text that puts what does not fit into `width`
  columns on lines of its own, map keys in a stable order."
  ([x width] (pretty x width 0))
  ([x width indent]
   (let [flat (pr-str x)
         indent (long indent)
         pad (str "\n" (str/join (repeat (inc indent) \space)))
         inner #(pretty % width (inc indent))]
     (cond
       (or (not (coll? x)) (empty? x) (<= (+ indent (count flat)) (long width))) flat
       (map? x) (str "{"
                     (str/join pad (for [[k v] (sort-by (comp pr-str key) x)
                                         :let [k (pr-str k)
                                               at (+ indent 2 (count k))]]
                                     (if (or (not (coll? v)) (<= (+ at (count (pr-str v))) (long width)))
                                       (str k " " (pr-str v))
                                       (str k pad " " (pretty v width (+ 2 indent))))))
                     "}")
       (set? x) (str "#{" (str/join (str pad " ") (map #(pretty % width (+ 2 indent)) (sort-by pr-str x))) "}")
       (vector? x) (str "[" (str/join pad (map inner x)) "]")
       :else (str "(" (str/join pad (map inner x)) ")")))))

;; ------------------------------------------------------------------ view

(defn path-text
  "The fact path `path` written with dots."
  [path] (str/join "." (map name path)))

(defn- schema-reads
  "The fact paths a :malli guard's `schema` over the fact map names: the
  keys of its :map, also inside :and, :or and :not."
  [schema]
  (let [[op & args] (when (vector? schema) schema)]
    (case op
      :map (into [] (comp (filter vector?) (map first) (filter fact-path?)) args)
      (:and :or :not) (into [] (mapcat schema-reads) args)
      [])))

(defn- guard-reads
  "{:facts [path …] :stages [id …]} that the `guard` reads."
  [guard]
  (let [[op a b] (when (vector? guard) guard)]
    (case op
      (:fact :fact=) {:facts [a]}
      :signed-by {:facts (when b [b])}
      :different-person {:facts [a b]}
      :stage-reached {:stages [a]}
      :malli {:facts (schema-reads a)}
      (:and :or :not) (apply merge-with into {:facts [] :stages []} (map guard-reads (rest guard)))
      nil)))

(defn- stage-reads
  "What the guards of `stage` read together, as `guard-reads` answers it."
  [stage]
  (apply merge-with into {:facts [] :stages []} (map guard-reads (:guards stage))))

(defn- behind
  "The stages that the stage `id` of `process` rests on and itself: its
  :after ancestors and the stages their guards name, each after what it
  rests on."
  [process id]
  (letfn [(visit [{:keys [seen] :as acc} id]
            (let [stage (stage-of process id)]
              (if (or (nil? stage) (seen id))
                acc
                (update (reduce visit (update acc :seen conj id)
                                (concat (:after stage) (:stages (stage-reads stage))))
                        :order conj stage))))]
    (:order (visit {:seen #{} :order []} id))))

(defn- ancestors-of
  "The ids of the stages the stage `id` of `process` comes after."
  [process id]
  (loop [seen #{} todo (vec (:after (stage-of process id)))]
    (if-let [a (peek todo)]
      (recur (conj seen a) (into (pop todo) (when-not (seen a) (:after (stage-of process a)))))
      seen)))

(defn- fact-of
  "The fact `path` of `state` as a view shows it, or nil when there is
  none: {:label :status :value :by :note :full?}."
  [state path full?]
  (let [{:keys [status value by note claims]} (red/fact-status state path)]
    (when (not= :absent status)
      {:label (path-text path)
       :path path
       :status status
       :value (if (= :conflicted status) (mapv :value claims) value)
       :by by
       :note note
       :full? (boolean full?)})))

(defn- recorded
  "Where the value `value` the reviewer signs on `path` comes from, in
  words."
  [state path value]
  (let [fact (red/fact-status state path)]
    (cond
      (and (= :present (:status fact)) (= value (:value fact))) (str "on record, by " (:by fact))
      (= :present (:status fact)) (str "passed on the command line, in place of " (one-line (pr-str (:value fact)) 60)
                                       " by " (:by fact))
      :else "passed on the command line")))

(defn ticket-view
  "What `who` sees of the ticket row `row` (tik.waiting/entry), derived
  from the ticket's `ctx` (tik.cli-core/ticket-ctx) at `t`: {:head [text]
  :signs [{:label :value :note}] :also [{:stage :purpose :facts}] :basis
  [fact] :others [fact]}. A fact of :signs stands in :basis as {:signed
  label}. :also names the other stages that wait on `who`; one the signed
  stage comes after is answered by the signature."
  [{:keys [events process roles state]} t row who]
  (let [{:keys [id title steps]} row
        target (stage-of process (:stage row))
        declared (review-of process (:stage row))
        signed (into {} (map (fn [[path]] [path {:signed (path-text path)}])) steps)
        member? #(contains? (set (get-in roles [% :members])) who)
        reached (stage/effective-reached process events t roles)
        answered (ancestors-of process (:stage row))
        also (for [s (:process/stages process)
                   :when (and (reached (:stage/id s)) (not (answered (:stage/id s))) (:waits-on s) (member? (:waits-on s)))]
               {:stage (:stage/id s)
                :purpose (:purpose s)
                :facts (into [] (keep #(when-not (signed %) (fact-of state % true)))
                             (distinct (:facts (stage-reads s))))})
        paths (distinct (if declared
                          (:facts declared)
                          (mapcat (comp :facts stage-reads) (behind process (:stage row)))))
        full? (if declared (:text declared) (constantly true))
        shown (set paths)]
    {:head (into [(str (subs (str id) 0 8) "  " title)
                  (str (:process row) " v" (:process/version process) " → " (name (:stage row)))]
                 (when-let [p (:purpose target)] [(str p)]))
     :signs (mapv (fn [[path value]]
                    {:label (path-text path) :value value :note (recorded state path value)})
                  steps)
     :also (vec also)
     :basis (into [] (keep #(or (signed %) (fact-of state % (full? %)))) paths)
     :others (into [] (keep #(when-not (or (shown %) (signed %)) (fact-of state % false)))
                   (sort-by path-text (keys (:facts state))))}))

(defn definition-diff
  "Where the definition `new` differs from `old`: [{:at path :old :new}],
  the value nil on the side that lacks it. Roles, facts and stages are
  compared one by one, stages by their id and key by key."
  [old new]
  (let [by-id #(into {} (map (juxt :stage/id identity)) (:process/stages %))
        compared (fn [at a b]
                   (for [k (sort-by pr-str (distinct (concat (keys a) (keys b))))
                         :when (not= (find a k) (find b k))]
                     {:at (conj at k) :old (get a k) :new (get b k)}))
        [olds news] (map by-id [old new])
        both (filter olds (keys news))
        order (fn [p] (filterv (set both) (map :stage/id (:process/stages p))))]
    (vec (concat (compared [] (dissoc old :process/roles :process/facts :process/stages)
                           (dissoc new :process/roles :process/facts :process/stages))
                 (mapcat #(compared [%] (% old) (% new)) [:process/roles :process/facts])
                 (mapcat (fn [id]
                           (if (and (olds id) (news id))
                             (compared [:process/stages id] (olds id) (news id))
                             [{:at [:process/stages id] :old (olds id) :new (news id)}]))
                         (distinct (concat (map :stage/id (:process/stages old))
                                           (map :stage/id (:process/stages new)))))
                 (when (not= (order old) (order new))
                   [{:at [:process/stages :order] :old (order old) :new (order new)}])))))

(defn definition-view
  "What `who` sees of an unsigned definition `new`, {:name :hash :process},
  beside `published`, the published one of the same id it replaces,
  {:process :hash :publishers :count}, or nil for a first one: a view as
  `ticket-view` answers it, with :changes, a `definition-diff`. :count
  says how many published definitions share that version."
  [{:keys [hash process] nm :name} published who]
  {:head (into [(str "definition " nm " v" (:process/version process))
                hash]
               (if published
                 (cond-> [(str "replaces v" (get-in published [:process :process/version]) " "
                               (shash (:hash published)) "…, published by "
                               (str/join ", " (:publishers published)))]
                   (< 1 (long (:count published)))
                   (conj (str (:count published) " published definitions have that version; this is the one"
                              " with the lowest hash")))
                 ["no published definition has this id yet"]))
   :signs [{:label (str "definition " nm)
            :value (pretty (canonical/parse (canonical/emit process)) 76)
            :raw? true
            :note (str "published by " who " as " hash)}]
   :changes (when published (definition-diff (:process published) process))
   :also [] :basis [] :others []})

;; ---------------------------------------------------------------- layout

(def ^:private short-lines
  "The most lines a signed value takes where it is announced; a longer one
  is shown in full once, further down."
  10)

(defn- indented
  "`lines` behind `n` spaces."
  [n lines]
  (let [pad (str/join (repeat n \space))]
    (map #(str pad %) lines)))

(defn- value-text
  "The value `v` as the text a reader compares: text of several lines as
  it is, anything else as EDN."
  [v]
  (if (and (string? v) (str/includes? v "\n")) v (pr-str v)))

(defn- labelled
  "`label = value (note)` in lines of `width` columns behind `n` spaces; a
  text of several lines follows its label."
  [n label v note width]
  (let [n (long n)
        text (value-text v)
        note (when note (str "  (" note ")"))
        room (- (long width) n)]
    (if (str/includes? text "\n")
      (concat (indented n (wrap (visible (str label ":" note)) room))
              (indented (+ 2 n) (wrap text (- room 2))))
      (indented n (wrap (visible (str label " = " text note)) room)))))

(defn- signed-lines
  "The signed value `s` in full, in lines of `width` columns."
  [n {:keys [label value raw? note]} width]
  (let [n (long n)]
    (if raw?
      (concat (indented n (wrap (visible (str label ":  (" note ")")) (- (long width) n)))
              (indented (+ 2 n) (wrap value (- (long width) n 2))))
      (labelled n label value note width))))

(defn- long-value?
  "Does the signed value `s` take more than `short-lines` lines?"
  [s width]
  (< (long short-lines) (count (signed-lines 2 s width))))

(defn- announced
  "The signed value `s` by its first line and the number of its lines,
  `where` saying where the rest is."
  [n {:keys [label value raw? note]} where width]
  (let [n (long n)
        text (if raw? value (value-text value))
        room (- (long width) n)]
    (concat (indented n (wrap (visible (str label "  (" note ")")) room))
            (indented (+ 2 n) [(one-line (first (str/split-lines text)) (- room 2))])
            (indented (+ 2 n) (wrap (str (count (str/split text #"\n" -1)) " line(s), "
                                         (.codePointCount ^String text 0 (count text)) " characters, " where)
                                    (- room 2))))))

(defn- fact-note
  "Who signed the fact, or why it does not count."
  [{:keys [status by note]}]
  (case status
    :present (str "by " by)
    :disputed (str "DISPUTED by " by ": " note)
    :retracted (str "retracted by " by (when note (str ": " note)))
    (str/upper-case (name status))))

(defn- fact-lines
  "The fact `f` in full, or cut to one line of `width` columns."
  [n {:keys [label value full? status] :as f} width]
  (let [n (long n)
        value? (#{:present :conflicted} status)
        note (fact-note f)]
    (cond
      (not value?) (indented n (wrap (visible (str label "  (" note ")")) (- (long width) n)))
      full? (labelled n label value note width)
      :else
      (let [tail (str "  (" (one-line note (quot (long width) 3)) ")")]
        (indented n [(str (one-line (str label " = " (pr-str value))
                                    (- (long width) n (long (text/columns tail))))
                          tail)])))))

(defn- section
  "`lines` under `heading`, or nothing when there are none."
  [heading lines]
  (when (seq lines) (concat ["" heading] lines)))

(defn render
  "The `view` in lines of at most `width` columns, every signed value in
  full."
  [{:keys [head signs changes also basis others]} width]
  (let [by-label (into {} (map (juxt :label identity)) signs)
        long? #(long-value? % width)
        in-basis (set (keep :signed basis))
        in-full (fn [s] (cons "  you sign this:" (signed-lines 2 s width)))]
    (vec
     (concat
      (mapcat #(wrap (visible %) width) head)
      (section "Your signature sets"
               (mapcat #(if (long? %) (announced 2 % "in full below" width) (signed-lines 2 % width)) signs))
      (when changes
        (section "What changed"
                 (if (seq changes)
                   (mapcat (fn [{:keys [at old new]}]
                             (concat (indented 2 (wrap (visible (str/join " " (map pr-str at))) (- (long width) 2)))
                                     (when (some? old) (indented 4 (wrap (str "- " (pretty old 70)) (- (long width) 4))))
                                     (when (some? new) (indented 4 (wrap (str "+ " (pretty new 70)) (- (long width) 4))))))
                           changes)
                   ["  nothing"])))
      (section "Also waiting on you"
               (mapcat (fn [{:keys [stage purpose facts]}]
                         (concat (indented 2 (wrap (visible (str (name stage) (when purpose (str ": " purpose))))
                                                   (- (long width) 2)))
                                 (mapcat #(fact-lines 4 % width) facts)))
                       also))
      (section "What the decision rests on"
               (concat (mapcat in-full (filter #(and (long? %) (not (in-basis (:label %)))) signs))
                       (mapcat (fn [{:keys [signed] :as f}]
                                 (cond (nil? signed) (fact-lines 2 f width)
                                       (long? (by-label signed)) (in-full (by-label signed))))
                               basis)))
      (section "Other facts" (mapcat #(fact-lines 2 % width) others))))))

(defn confirmation
  "What the reviewer is about to sign, in lines of at most `width`
  columns: every item of `items` ({:name :view :read?}) with every value.
  A long value of an item whose view was read to its end is given by its
  first line; any other value stands in full."
  [items width]
  (vec
   (mapcat (fn [{:keys [view read?] nm :name}]
             (concat
              (wrap (visible nm) width)
              (mapcat #(if (and read? (long-value? % width))
                         (announced 4 % "read in the view" width)
                         (signed-lines 4 % width))
                      (:signs view))
              (when-let [also (seq (:also view))]
                (indented 4 (wrap (visible (str "also waiting on you, and not answered: "
                                                (str/join ", " (map (comp name :stage) also))))
                                  (- (long width) 4))))
              [""]))
           items)))
