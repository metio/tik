;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.waiting
  "Which tickets of a whole store may wait on one actor alone, read off
  its derived rows. The CLI's tik.review decides what the actor would
  sign, with a dry run per ticket; a server names the tickets worth that
  look and signs nothing, so what both need lives here, apart from the
  signer."
  (:require [clojure.string :as str]
            [tik.derivation-cache :as dc]
            [tik.inspect :as inspect]))

(def settable
  "Reasons a fact the reviewer passes discharges. A disputed or conflicted
  path needs a judgment about the other claim, so it never qualifies."
  #{:fact/missing :fact/mismatch :fact/invalid :role/unsatisfied})

(declare all-dischargeable?)

(defn- dischargeable?
  "Whether `who` may discharge reason `r`, passing values for the fact
  paths `paths`: tik.review/step-for branch for branch over a derived
  record's present `facts`, without the passed values, so it is true
  wherever that one answers for some values of those paths."
  [r facts roles who paths]
  (let [{:keys [reason role path options]} r
        member? (contains? (set (get-in roles [role :members])) who)]
    (boolean
     (case reason
       :alternatives (some #(all-dischargeable? % facts roles who paths) options)
       :role/unsatisfied (and member? (or (contains? paths path) (contains? facts path)))
       (and path (contains? settable reason) (contains? paths path))))))

(defn- all-dischargeable?
  "Whether `who` may discharge every reason of `rs` (`dischargeable?`)."
  [rs facts roles who paths]
  (every? #(dischargeable? % facts roles who paths) rs))

(defn may-plan?
  "Whether tik.review/plan may offer `who` the ticket of a derived record
  {:blocks :facts :roles} once the values of the fact paths `paths` are
  passed. It answers without those values and without the dry run, so it
  is true for every ticket `plan` offers and for some it does not."
  [{:keys [blocks facts roles]} who paths]
  (boolean (some (fn [{:keys [missing]}]
                   (and (seq missing) (all-dischargeable? missing facts roles who paths)))
                 blocks)))

(defn heads-pin
  "A ticket's heads as the text a pin names: the event ids, sorted, joined
  by `+`."
  [heads]
  (str/join "+" (sort (map str heads))))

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

(defn candidates
  "The tickets of a whole store that may wait on `who` alone, as
  [{:id :heads}] by id, from its derived `rows` (tik.derivation-cache):
  every ticket tik.review/waiting-tickets lists there when `who` passes
  values for the fact paths `paths` and the filters `filters`, and some it
  does not (`may-plan?`). A pin counts by the item it names, not by its heads, so
  whoever holds the tickets judges it."
  [rows who paths filters]
  (let [wanted? (wanted-fn (map #(first (str/split % #"@" 2)) filters))
        blocked-by (inspect/warm-blocked-by rows)
        text #(when (or (ident? %) (string? %)) (name %))]
    (vec (sort-by (comp str :id)
                  (for [{:keys [id heads settled? missing-parents process-id] :as row} rows
                        :when (not (or (dc/unexplained row) settled? (seq missing-parents)))
                        :when (and (wanted? {:process (text process-id) :id (str id) :heads (set heads)})
                                   (may-plan? row who paths)
                                   (empty? (blocked-by row)))]
                    {:id id :heads (vec heads)})))))
