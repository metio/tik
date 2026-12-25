;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.waiting
  "Which tickets of a whole store wait on somebody, read off its derived
  rows.

  For one actor alone: the CLI's tik.review decides what the actor would
  sign, with a dry run per ticket; a server names the tickets worth that
  look and signs nothing, so what both need lives here, apart from the
  signer.

  For one role: `role-list`, the open tickets whose current stage names
  the role in :waits-on, with a digest a dispatch loop compares or hands
  back to be told of the next change (`tik waiting`, ADR 0064)."
  (:require [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.inspect :as inspect]
            [tik.render :refer [emit-data sid tint]]))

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

;; ------------------------------------------------------------ one role

(defn role-of
  "The role the text `s` names, `verifier` or `:verifier`, or nil."
  [s]
  (when (and (string? s) (re-matches #":?[A-Za-z0-9_.*+!?<>=-]+(/[A-Za-z0-9_.*+!?<>=-]+)?" s))
    (keyword (str/replace-first s ":" ""))))

(defn known-roles
  "Every role something in the store names: the role `register`, the
  definitions the live tickets of the derived `rows` pin, and the
  :waits-on of their stages."
  [rows register]
  (into (set (keys register))
        (comp (remove :settled?)
              (mapcat (fn [{:keys [roles contributions waits-on]}]
                        (concat (keys roles)
                                (keep :role (:actions contributions))
                                (map :role waits-on)))))
        rows))

(defn role-list
  "What waits on `role`, from the derived `rows` of a whole store:

    {:role :digest :tickets [{:id :title :stages :since :steps :inputs
                              :blocked-by}] :skipped [id]}

  :tickets holds the open tickets with a current stage that waits on the
  role, sorted by id, each with its `tik.next/owed` answer for the role
  and its unsettled upstreams. :skipped names each ticket that might
  belong there and does not derive. :digest is the content address of the
  rest of the map, which holds no clock reading, so equal inputs give an
  equal digest on every replica."
  [rows role]
  (let [blocked-by (inspect/warm-blocked-by rows)
        waits? (fn [row] (some #(= role (:role %)) (:waits-on row)))
        by-id #(sort-by (comp str :id) %)
        answer {:role role
                :tickets (vec (for [{:keys [id title owed] :as row} (by-id rows)
                                    :let [mine (get owed role)]
                                    :when mine]
                                (merge {:id id :title title}
                                       mine
                                       {:blocked-by (vec (sort (map str (blocked-by row))))})))
                :skipped (vec (for [{:keys [id settled?] :as row} (by-id rows)
                                    :when (or (:error row)
                                              (and (:blocks-error row) (not settled?) (waits? row)))]
                                id))}]
    (assoc answer :digest (canonical/address-of-text (canonical/emit answer)))))

(defn unchanged
  "The answer to a caller that holds the digest of `role-list` answer `a`."
  [{:keys [role digest]}]
  {:role role :digest digest :unchanged true})

(defn print-list
  "Print a `role-list` or `unchanged` answer: the data in the format of
  `opts`, else a line per ticket and the digest."
  [opts {:keys [role digest tickets skipped] :as answer}]
  (when-not (emit-data opts answer)
    (doseq [{:keys [id title stages steps blocked-by]} tickets]
      (println (tint "2" (sid id))
               (tint "36" (format "%-24s" (str/join "," (map name stages))))
               title
               (tint "2" (str "(" (count steps) " step" (when (not= 1 (count steps)) "s")
                              (when (seq blocked-by)
                                (str "; blocked by " (str/join ", " (map sid blocked-by))))
                              ")"))))
    (doseq [id skipped]
      (println (tint "31" (str (sid id) " does not derive"))))
    (cond
      (:unchanged answer) (println (str "unchanged for " role))
      (empty? tickets) (println (str "nothing waits on " role)))
    (println (str "digest " digest))))

(defn checked-opts
  "The --role, --known and --wait of `tik waiting` as {:role :known :wait},
  the wait in whole seconds; a missing role or a malformed wait ends the
  command."
  [{:keys [role known wait]}]
  {:role (or (role-of role) (core/die "usage: tik waiting --role R [--known DIGEST] [--wait SECONDS]"))
   :known known
   :wait (cond
           (nil? wait) 0
           (re-matches #"[0-9]{1,9}" (str wait)) (parse-long (str wait))
           :else (core/die (str "--wait takes whole seconds, not " wait)))})

(defn cmd-waiting
  "waiting --role R [--known DIGEST]: what waits on a role in a store this
  host holds. Only a server holds a request, so --wait above 0 is refused
  here."
  [{:keys [opts]}]
  (let [{:keys [role known wait]} (checked-opts opts)
        _ (when (pos? (long wait))
            (core/die "--wait needs a store in direct mode, whose server holds the request; nothing here tells of a change"))
        {:keys [rows]} (dc/warm-records (core/the-store) (core/now))
        _ (when-not (contains? (known-roles rows (core/role-register)) role)
            (core/die (str "nothing in this store names the role " role)))
        answer (role-list rows role)]
    (print-list opts (if (= known (:digest answer)) (unchanged answer) answer))))
