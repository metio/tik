;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatch-marks
  "What a dispatcher remembers of the starts it tried, as pure functions.

  A MARK is the one record per ticket of the last start, and its :outcome
  names the phase:

    :starting  the start command was about to run
    :overdue   the start command ran into its deadline
    :started   the start command exited 0
    :failed    it exited with something else than 0 or 75
    :asked     the session was ended because it waited for an answer its
               ticket does not record
    :ended     the session was ended for another role and is still listed

  `step` decides every transition. :starting and :overdue are open: whether
  the session started is settled from the session list (`settling`).

  :heads are the ticket's heads at that start, and :seen is a digest of
  what its log held then (`seen`). A mark holds its ticket back until the
  log shows an event since, `sift` says so, or what ends it sooner.

  A ticket is named by its id as a string, an instant is epoch
  milliseconds."
  (:require [clojure.string :as str]
            [tik.canonical :as canonical])
  (:import (java.time Instant)))

(set! *warn-on-reflection* true)

;; ------------------------------------------------------------ the mark

(def ^:private phases
  "{outcome [keys the mark needs, keys it may hold]}"
  (let [origin #{:request :seen :named}]
    {:starting [#{:heads :seen :at :starter} #{:request :pid :prior :named}]
     :overdue [#{:heads :seen :at :starter} #{:request :pid :prior :named}]
     :started [#{:heads :at} origin]
     :failed [#{:heads :at :why :starter} origin]
     :asked [#{:heads :at :why} origin]
     :ended [#{:heads :at} origin]}))

(defn- text? [x] (and (string? x) (not (str/blank? x))))

(def ^:private valid?
  {:outcome keyword? :heads #(and (vector? %) (every? text? %)) :seen #(or (nil? %) (text? %)) :at int?
   :request #(or (nil? %) (int? %)) :why text? :starter text? :pid #(or (nil? %) (int? %)) :named int?
   :prior #(or (nil? %) (map? %))})

(defn mark?
  "Is `m` a mark: an outcome with the keys its phase needs and no others?"
  [m]
  (boolean
   (when-let [[needs may] (and (map? m) (phases (:outcome m)))]
     (and (every? #(contains? m %) needs)
          (every? (fn [[k v]] (and (or (= :outcome k) (needs k) (may k)) ((valid? k) v))) m)
          (or (nil? (:prior m)) (mark? (:prior m)))))))

(defn open?
  "Is it unsettled whether the start of `mark` took place?"
  [mark]
  (contains? #{:starting :overdue} (:outcome mark)))

(defn- closed
  "The mark `m` in the phase `outcome`, without what only an open one or
  the phase before holds."
  [m outcome & {:as more}]
  (merge (select-keys m [:heads :seen :request :at :named]) {:outcome outcome} more))

(defn step
  "The mark that follows `mark` (nil for none) once `event` happened:

    {:event :start :heads :seen :request :pid :starter :at}
    {:event :exited :exit n :why reason}    the start command ended
    {:event :deadline}                      it was stopped at its deadline
    {:event :ran}                           the list shows that it started
    {:event :never-ran :why reason}         the list shows that it did not
    {:event :ended :cause :settled | :other-role | :question
     :listed? still-on-the-list :seen :why :at}
    {:event :echoed :heads}                 only echoes moved the heads

  An event that cannot happen in the mark's phase leaves it as it is."
  [mark {:keys [event exit why cause listed?] :as e}]
  (let [failed #(closed mark :failed :starter (:starter mark) :why (or why "it gave no reason"))]
    (case event
      :start (-> (select-keys e [:heads :seen :request :pid :starter :at])
                 (assoc :outcome :starting :prior (if (open? mark) (:prior mark) mark)))
      :exited (if-not (open? mark)
                mark
                (case (long exit)
                  0 (closed mark :started)
                  75 (:prior mark)
                  (failed)))
      :deadline (cond-> mark (open? mark) (assoc :outcome :overdue))
      :ran (if (open? mark) (closed mark :started) mark)
      :never-ran (case (:outcome mark)
                   :starting (:prior mark)
                   :overdue (failed)
                   mark)
      :ended (case cause
               :settled nil
               :other-role (when listed? (closed (merge {:heads []} mark) :ended :at (:at e)))
               ;; the request the session was started with stays consumed
               :question (closed (assoc mark :heads []) :asked :at (:at e) :seen (:seen e) :why why))
      :echoed (if (or (nil? mark) (open? mark)) mark (assoc mark :heads (:heads e))))))

(defn settling
  "The event that settles the open start of `mark`, nil while there is none:
  `session` is the listed session of its ticket or nil. A session in another
  process than the one before shows at once that the start took place. That
  it did not is known only once `timeout-ms` has passed since the mark was
  written, unless the command was stopped at its deadline: it may still run,
  also when the dispatcher that started it is gone."
  [mark session now timeout-ms]
  (when (open? mark)
    (cond
      (and (:pid session) (not= (:pid session) (:pid mark))) {:event :ran}
      (or (= :overdue (:outcome mark)) (<= (+ (long (:at mark)) (long timeout-ms)) (long now)))
      {:event :never-ran :why (str "the start command did not end within " (quot (long timeout-ms) 1000) " s")})))

(def ^:private keep-ms (* 30 24 3600000))

(defn named
  "`marks` after an answer that named the tickets `ids`, sessions included.
  A mark no answer named for 30 days belongs to a ticket that is closed."
  [marks ids now]
  (into {} (keep (fn [[id m]]
                   (cond
                     (contains? ids id) [id (assoc m :named now)]
                     (< (- (long now) (long (or (:named m) (:at m)))) (long keep-ms)) [id m])))
        marks))

;; ------------------------------------------------------------ movement

(def ^:private fact-events #{:fact/assert :fact/retract :fact/dispute})

(defn counted
  "The `entries` (tik.dispatch/log-entries) that move a ticket for its
  session: all but the facts below a path of `echo`, which record that a
  session started or ended."
  [entries echo]
  (remove (fn [{:keys [type path]}]
            (and (fact-events type) (some #(= % (vec (take (count %) path))) echo)))
          entries))

(defn seen
  "The digest of the counted `entries`, equal for two logs that differ in
  echoes only."
  [entries echo]
  (canonical/sha256-hex (str/join "\n" (sort (into #{} (map :digest) (counted entries echo))))))

;; ------------------------------------------------------------ sifting

(defn- new-request?
  "Does the answer's `entry` carry a request the `mark` was not started
  with?"
  [entry mark]
  (let [^Instant at (get-in entry [:requested :at])]
    (boolean (and at (not= (.toEpochMilli at) (:request mark))))))

(defn- held-why [{:keys [outcome why]}]
  (case outcome
    :started "its session ran and the ticket has not moved since"
    :failed (str "the start failed: " why)
    :asked (str "its session " why ", and the ticket has not moved since")
    :ended "its session ended and the ticket has not moved since"))

(defn restart?
  "Does the listed session of a ticket with `mark` start again although its
  ticket's heads are those of the mark?"
  [mark starter]
  (or (= :ended (:outcome mark))
      (and (= :failed (:outcome mark)) (not= starter (:starter mark)))))

(defn sift
  "What the dispatcher does with `entry`, which the answer would continue
  or start: {:do :go}, {:do :hold :why reason} or {:do :read-log}, when only
  the ticket's log can tell. `seen` is the digest of its log, nil before it
  was read; {:do :echo …} then holds the ticket and wants the mark to take
  the heads of the entry. The first rule that applies decides."
  [entry {:keys [mark given-up? starter seen] listed-restart? :restart?}]
  (cond
    (open? mark) {:do :hold :why "its last start is not settled yet"}
    (or listed-restart? (new-request? entry mark)) {:do :go}
    given-up? {:do :hold :why "it was given up after repeated stalls"}
    (or (nil? mark) (restart? mark starter)) {:do :go}
    (= (set (:heads entry)) (set (:heads mark))) {:do :hold :why (held-why mark)}
    (nil? (:seen mark)) {:do :go}
    (nil? seen) {:do :read-log}
    (= seen (:seen mark)) {:do :echo :why (held-why mark)}
    :else {:do :go}))

;; ------------------------------------------------------------ the starter

(def ^:private most-fingerprinted (* 1024 1024))

(defn fingerprint
  "A digest over the words of the start command `argv` and the content of
  each word that names a file. `content` answers the bytes of a readable
  file of at most the given number of bytes, or nil."
  [argv content]
  (canonical/sha256-hex
   (str/join "\n" (for [word argv] (str (canonical/sha256-hex word) " "
                                        (some-> (content word most-fingerprinted) canonical/sha256-hex-bytes))))))

;; ------------------------------------------------------------ adoption

(defn adopted
  "The marks of another starter's `records`, the parsed JSON array of
  {\"ticket\" \"heads\" \"outcome\"}, written at `now`. Throws an ex-info that
  names the first bad record; nothing of a bad list is taken over."
  [records ticket-id? now]
  (let [bad (fn [i & why] (throw (ex-info (str "the list to adopt: " (when i (str "entry " (inc (long i)) " ")) (str/join why))
                                          {:reason :dispatch/bad-adoption})))]
    (when-not (sequential? records) (bad nil "it is no JSON array"))
    (reduce
     (fn [marks [i r]]
       (let [{:strs [ticket heads outcome]} (when (map? r) r)]
         (when-not (map? r) (bad i "is no object"))
         (when-let [k (first (sort (remove #{"ticket" "heads" "outcome"} (keys r))))] (bad i "has the unknown key " (pr-str k)))
         (when-not (ticket-id? ticket) (bad i "names no full ticket id"))
         (when (contains? marks ticket) (bad i "names " ticket " a second time"))
         (when-not (#{"started" "asked" "parked"} outcome) (bad i "has an outcome other than started, asked and parked"))
         (when-not (and (sequential? heads) (every? #(and (string? %) (re-matches #"sha256-[0-9a-f]{64}" %)) heads)
                        (or (seq heads) (= "parked" outcome)))
           (bad i "has no heads, an array of event ids"))
         (assoc marks ticket
                (cond-> {:outcome ({"started" :started "asked" :asked "parked" :ended} outcome) :heads (vec heads) :at now}
                  (= "asked" outcome) (assoc :why "waited for an answer")))))
     {} (map-indexed vector records))))
