;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.review-result
  "What became of the tickets a review signed and sent to a server: one
  outcome per ticket, the line that reports it, and the exit code of the
  whole review.

  A signature counts once the server holds it, and a ticket is approved
  when the listed stage derives from what the server holds. Whoever signs
  for a server collects three things and passes them here:

  - the events it signed per ticket, `own`, [{:id :path} …];
  - how the sending ended, `submission`: {:end :complete|:refused|:unanswered
    :stored #{id} :refused {id reason} :unsent #{id}};
  - what it read from the server afterwards, `read`: nil when the server
    gave no usable answer about the ticket, else {:held #{id}} with the
    own events the server holds, and :derived once the returned events
    were checked: {:facts {path fact-status} :reached #{stage-id}
    :newer #{actor}}, the facts the review signed, the reached stages and
    who else wrote in the meantime.

  Pure: nothing here reads a store or prints."
  (:require [clojure.string :as str]
            [tik.review-view :as view]))

(set! *warn-on-reflection* true)

;; ------------------------------------------------------------ outcomes

(defn- unaccounted
  "The ids of `own` the server neither holds, as `held` says, nor refused,
  though they were sent to it."
  [own {:keys [refused unsent]} held]
  (into #{} (comp (map :id) (remove #(or (held %) (contains? refused %) (contains? unsent %)))) own))

(defn- why-not-held
  "Why the server does not hold an event of `own`: its refusal first."
  [own {:keys [stored refused unsent]} held]
  (let [ids (remove held (map :id own))]
    (or (some refused ids)
        (when (some stored ids) "the server answered that it stored it, and does not hold it now")
        (when (some unsent ids) "it was not sent; tik review lists it again")
        "the server does not hold it; tik review lists it again")))

(defn classify
  "The outcome of the signed ticket `row` ({:stage}): a map with :outcome,
  the first that applies of

    :unknown      no answer about the ticket, and not every event is known
                  to be stored
    :unread       stored, and the state could not be read or checked
    :not-signed   the server holds none of the events
    :partly       it holds some of them
    :conflicted   a signed fact has competing values
    :approved     the listed stage is reached
    :not-reached  it is not

  and what its `line` needs. A conflict goes before a reached stage: a
  sticky stage stays reached while the fact under it is contested.
  :unaccounted? says that an event is neither held nor refused."
  [{:keys [stage]} own submission {:keys [held derived] :as read}]
  (let [not-held (when read (remove (comp held :id) own))
        conflicts (into (sorted-map) (filter (comp #{:conflicted} :status val)) (:facts derived))]
    (cond
      (nil? read)
      {:outcome (if (every? (comp (:stored submission) :id) own) :unread :unknown)}

      (seq not-held)
      (let [kept (filter (comp held :id) own)]
        {:outcome (if (seq kept) :partly :not-signed)
         :held (mapv :path kept)
         :not-held (mapv :path not-held)
         :why (why-not-held own submission held)
         :unaccounted? (boolean (seq (unaccounted own submission held)))})

      (nil? derived) {:outcome :unread}
      (seq conflicts) {:outcome :conflicted :conflicts conflicts}
      (contains? (:reached derived) stage) {:outcome :approved}
      :else {:outcome :not-reached
             :newer (:newer derived)
             :facts (:facts derived)
             :own (set (map :id own))})))

;; ------------------------------------------------------------ lines

(def ^:private value-length
  "How much of a value a line shows; a longer one is cut."
  80)

(defn- show-value
  "The value `v` as EDN on one line, cut when it is long."
  [v]
  (let [s (view/visible (pr-str v))]
    (if (< (long value-length) (count s)) (str (subs s 0 value-length) "…") s)))

(defn- show-path
  "The fact path `path` as `tik set` takes it."
  [path]
  (view/visible (str/join "." (map name path))))

(defn- show-paths
  "The fact paths `paths` with the verb `be` agrees with: one or more."
  [paths]
  (str (str/join ", " (map show-path paths)) (if (= 1 (count paths)) " is" " are")))

(defn- show-claims
  "Who says what about the conflicted fact `path`."
  [[path {:keys [claims]}]]
  (str (show-path path) " is "
       (str/join " and " (for [{:keys [kind value by]} claims]
                           (str (if (= :retract kind) "retracted" (show-value value)) " (" (view/visible by) ")")))))

(defn- changed-fact
  "How the signed fact `path` with the fact-status `fact` stands against
  the events `own` of the review, or nil while it is the one signed."
  [own [path {:keys [status value by event]}]]
  (case status
    :disputed (str (show-path path) " is disputed by " (view/visible by))
    :retracted (str (show-path path) " is retracted by " (view/visible by))
    :present (when-not (contains? own event)
               (str (show-path path) " is now " (show-value value) " (" (view/visible by) ")"))
    (str (show-path path) " is absent")))

(defn- why-not-reached
  "Why the listed stage of a stored ticket is not reached, as far as the
  facts signed and the newer events tell."
  [{:keys [newer facts own]}]
  (let [changed (keep #(changed-fact own %) (sort-by key facts))]
    (str/join ", " (or (seq (cond->> changed
                              (seq newer) (cons (str (str/join ", " (map view/visible (sort newer)))
                                                     " wrote to it before the signature arrived"))))
                       ["the stage does not derive from what the server holds"]))))

(defn line
  "The line that reports the `outcome` (`classify`) of the ticket `row`,
  {:id :process :stage}."
  [{:keys [id process stage]} {:keys [outcome why held not-held conflicts] :as result}]
  (let [id8 (subs (str id) 0 8)
        ticket (str process " " id8 " → " (name stage))]
    (case outcome
      :unknown (str "unknown " ticket ": tik status " id8 " shows whether it was signed")
      :unread (str "signed, result unknown " ticket ": tik status " id8 " shows it")
      :not-signed (str "not signed " ticket ": " (view/visible why))
      :partly (str "signed in part " ticket ": " (show-paths held) " stored, "
                   (show-paths not-held) " not: " (view/visible why))
      :conflicted (str "conflicted " ticket ": " (str/join "; " (map show-claims conflicts))
                       "; record the value you mean with tik set " id8 " "
                       (str/join " " (map #(str (show-path %) "=<value>") (keys conflicts))))
      :approved (str "approved " ticket)
      :not-reached (str "signed, but not yet " ticket ": " (why-not-reached result)
                        "; tik explain " id8 " says what is missing"))))

;; ------------------------------------------------------------ exit code

(defn exit-code
  "The exit code of a review whose tickets have the `outcomes` and whose
  sending ended as `submission` says. 69 goes first, because whoever gets
  it has to look before acting:

    69  the submit got no answer, or what became of a ticket is unknown
    3   the server refused something
    1   a ticket is not approved for another reason
    0   every ticket is approved"
  [outcomes {:keys [end]}]
  (cond
    (or (= :unanswered end)
        (some #(or (#{:unknown :unread} (:outcome %)) (:unaccounted? %)) outcomes)) 69
    (= :refused end) 3
    (not-every? #(= :approved (:outcome %)) outcomes) 1
    :else 0))
