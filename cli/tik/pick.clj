;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pick
  "`tik review --pick`: the reviewer looks at each waiting item, marks the
  ones to sign and confirms exactly those.

  The mode is a state that `step` moves with every key and `frame` draws;
  both are pure. :phase names where it is:

    :list      the items, with the view of the highlighted one below
    :view      that view over the whole height
    :checking  the marked items nobody looked at are being checked
    :confirm   what is about to be signed, its end not shown yet
    :ready     the end of it was on screen, so a yes counts
    :quit      over, nothing is signed
    :sign      over, the marked items are signed

  Text only counts as shown once it was part of a drawn frame (`drawn`).
  A view moves by at most its own height and starts again at the top when
  the size changes, so its end is reached only past everything before it.

  Without a usable terminal `run!` prints the same items as a numbered
  list and takes item numbers to view and to sign."
  (:refer-clojure :exclude [run!])
  (:require [briko.text :as text]
            [clojure.string :as str]
            [tik.cli-core :as core]
            [tik.review-view :as view]
            [tik.tty :as tty])
  (:import (java.io StringWriter)))

(set! *warn-on-reflection* true)

;; ----------------------------------------------------------------- state

(defn item-name
  "One line that names the listed `row`, a definition or a ticket."
  [{:keys [id process stage title hash]}]
  (if id
    (str (subs (str id) 0 8) "  " process " → " (name stage) "  " title)
    (str "definition  " process "  " hash)))

(defn start
  "The state the mode opens in: the listed `rows` for `who`, and `notice`,
  a line for the header or nil."
  [rows who notice]
  {:phase :list :who who :notice notice :items (vec rows)
   :cursor 0 :marked #{} :checks {} :read #{} :scroll 0 :size [24 80] :message nil :lines []})

(defn- heights
  "The rows the list and the text below it take in the phase of `state`."
  [{:keys [phase size items]}]
  (let [rows (long (first size))
        ;; the header, the bar above the text and the footer
        room (- rows 3)
        listed (if (#{:list :checking} phase)
                 (min (count items) (max 3 (quot room 3)))
                 0)]
    {:list listed :text (max 0 (- room listed))}))

(defn- changed-lines
  "Why an item cannot be signed, for `width` columns."
  [why width]
  (view/wrap (str "This item is not what the list showed, so it cannot be marked:\n" why) width))

(defn- relaid
  "`state` with the text of its phase laid out for its size."
  [{:keys [phase size cursor checks items marked read] :as state}]
  (let [;; a narrower terminal shows nothing that counts (`drawn`)
        width (max 40 (long (second size)))]
    (assoc state :lines
           (if (#{:confirm :ready} phase)
             (view/confirmation (for [i (sort marked)]
                                  {:name (str (inc (long i)) ". " (item-name (items i)))
                                   :view (:view (checks i))
                                   :read? (contains? read i)})
                                width)
             (let [{:keys [changed] shown :view} (checks cursor)]
               (cond shown (view/render shown width)
                     changed (changed-lines changed width)
                     :else ["checking this item …"]))))))

(defn resized
  "`state` for a terminal of `size` [rows columns]. Another size lays the
  text out anew, so it is read from the top again."
  [state size]
  (if (= size (:size state))
    state
    (relaid (cond-> (assoc state :size size :scroll 0)
              (= :ready (:phase state)) (assoc :phase :confirm)))))

(defn- last-scroll
  "The first line shown when the end of the text is."
  [{:keys [lines] :as state}]
  (max 0 (- (count lines) (long (:text (heights state))))))

(defn drawn
  "`state` once its frame was on screen: a text whose end it showed
  counts as read. A terminal too small to show whole lines shows nothing."
  [{:keys [phase size scroll cursor checks] :as state}]
  (let [end? (and (tty/fits? size) (<= (long (last-scroll state)) (long scroll)))]
    (cond
      (not end?) state
      (= :confirm phase) (assoc state :phase :ready)
      (and (#{:list :view} phase) (:view (checks cursor))) (update state :read conj cursor)
      :else state)))

(defn unchecked
  "The items `state` needs checked: in :checking every marked one nobody
  looked at, else the highlighted one."
  [{:keys [phase marked cursor checks]}]
  (case phase
    :checking (vec (remove checks (sort marked)))
    (:list :view) (if (checks cursor) [] [cursor])
    []))

(defn- confirming
  "`state` in the confirmation of its marked items."
  [state]
  (relaid (assoc state :phase :confirm :scroll 0 :message nil)))

(defn checked
  "`state` with the `answers` of a check, {item {:view v} | {:changed
  why}}. An item that changed loses its mark, and a confirmation that was
  about to open does not."
  [state answers]
  (let [changed (set (keep (fn [[i {:keys [changed]}]] (when changed i)) answers))
        lost (count (filter changed (:marked state)))
        state (-> state (update :checks merge answers) (update :marked #(reduce disj % changed)))]
    (cond
      (pos? lost) (relaid (assoc state :phase (if (= :checking (:phase state)) :list (:phase state))
                                 :message (str lost " marked item(s) changed since the list was drawn and lost the mark")))
      (= :checking (:phase state)) (confirming state)
      :else (relaid state))))

(defn- markable
  "The items of `state` not known to have changed."
  [{:keys [items checks]}]
  (set (remove #(:changed (checks %)) (range (count items)))))

(defn- scrolled
  "`state` with its text moved by `n` lines."
  [state n]
  (assoc state :scroll (-> (+ (long (:scroll state)) (long n)) (min (long (last-scroll state))) (max 0))))

(defn- moved
  "`state` with the item `n` places further highlighted."
  [{:keys [cursor items] :as state} n]
  (let [to (-> (+ (long cursor) (long n)) (min (dec (count items))) (max 0))]
    (cond-> state (not= to cursor) (-> (assoc :cursor to :scroll 0) relaid))))

(defn- toggled
  "`state` with the mark of the highlighted item set or taken away."
  [{:keys [cursor marked] :as state}]
  (cond
    (marked cursor) (update state :marked disj cursor)
    ((markable state) cursor) (update state :marked conj cursor)
    :else (assoc state :message "this item changed since the list was drawn and cannot be marked")))

(defn- toggled-all
  "`state` with every markable item marked, or none when all are."
  [state]
  (let [all (markable state)]
    (assoc state :marked (if (= all (:marked state)) #{} all))))

(defn step
  "`state` after the key `key` (tik.tty/read-key)."
  [{:keys [phase marked] :as state} key]
  (let [state (assoc state :message nil)
        page (max 1 (dec (long (:text (heights state)))))
        confirming? (#{:confirm :ready} phase)]
    (case key
      ("q" :end) (assoc state :phase :quit)
      (:page-down "f") (scrolled state page)
      (:page-up "b") (scrolled state (- page))
      (:up "k") (if (= :list phase) (moved state -1) (scrolled state -1))
      (:down "j") (if (= :list phase) (moved state 1) (scrolled state 1))
      :enter (case phase
               :list (assoc state :phase :view)
               :view (scrolled (assoc state :phase :list) 0)
               state)
      " " (if confirming? state (toggled state))
      "a" (if confirming? state (toggled-all state))
      "s" (cond confirming? state
                (empty? marked) (assoc state :message "nothing is marked: space marks the highlighted item")
                (seq (unchecked (assoc state :phase :checking))) (assoc state :phase :checking)
                :else (confirming state))
      "n" (if confirming? (relaid (assoc state :phase :list :scroll 0)) state)
      "y" (case phase
            :ready (assoc state :phase :sign)
            :confirm (assoc state :message "read to the end first: f or page down")
            state)
      state)))

;; ----------------------------------------------------------------- frame

(defn- header
  [{:keys [who items marked notice phase]}]
  (str "tik review as " who ": "
       (if (#{:confirm :ready} phase)
         (str "sign these " (count marked) " item(s)?")
         (str (count items) " waiting, " (count marked) " marked"))
       (when notice (str " · " notice))))

(defn- footer
  [{:keys [phase message size]}]
  (or (when-not (tty/fits? size) "enlarge the terminal")
      message
      (case phase
        :list "j/k move  space mark  a all  f/b scroll  enter full view  s sign  q quit"
        :view "j/k f/b scroll  space mark  enter back  s sign  q quit"
        :checking "checking the marked items …"
        :confirm "f/b scroll to the end to sign  n back  q quit"
        :ready "y sign  n back  f/b scroll  q quit"
        "")))

(defn- bar
  "The line above the text: what it is and how much of it is shown."
  [{:keys [phase cursor scroll lines] :as state}]
  (let [scroll (long scroll)
        shown (min (count lines) (+ scroll (long (:text (heights state)))))]
    (str "── " (if (#{:confirm :ready} phase) "to sign" (str "item " (inc (long cursor))))
         " ── lines " (min (inc scroll) shown) "-" shown " of " (count lines) " ──")))

(defn frame
  "The screen of `state`: as many lines {:text :invert?} as its size has
  rows, each exactly as wide as it has columns."
  [{:keys [size items cursor marked checks scroll lines] :as state}]
  (let [[rows columns] size
        {listed :list room :text} (heights state)
        listed (long listed)
        cursor (long cursor)
        from (-> (- cursor (quot listed 2)) (min (- (count items) listed)) (max 0))
        fitted #(text/pad (text/cut (view/visible %) columns) columns)
        row (fn [i]
              {:text (str (cond (:changed (checks i)) "[!] " (marked i) "[x] " :else "[ ] ")
                          (inc (long i)) "  " (item-name (items i)))
               :invert? (= i cursor)})]
    (->> (concat [{:text (header state)}]
                 (map row (range from (+ from listed)))
                 [{:text (bar state)}]
                 (take room (concat (for [line (drop scroll lines)] {:text line}) (repeat {:text ""})))
                 [{:text (footer state) :invert? true}])
         (take rows)
         (mapv #(update % :text fitted)))))

;; ------------------------------------------------------------------- run

(defn- on-screen
  "Run the mode on the terminal from `state` and answer the marked items,
  or nil. `check` answers items as `checked` takes them."
  [state check]
  (tty/call-with-screen
   (fn [screen]
     (loop [state (relaid (resized state (or (tty/size) (:size state)))) before nil]
       (case (:phase state)
         :quit nil
         :sign (:marked state)
         (let [state (resized state (or (tty/size) (:size state)))
               _ (tty/draw! screen (frame state))
               state (drawn state)
               phase (:phase state)
               due (unchecked state)]
           ;; a key typed before the confirmation could be read answers
           ;; something the reviewer had not seen
           (when (and (#{:confirm :ready} phase) (not= phase before))
             (tty/discard-typed! screen))
           (cond
             (and (seq due) (or (= :checking phase) (not (tty/pending? screen))))
             (recur (checked state (check due)) phase)

             ;; the footer of a confirmation that has become ready differs
             (and (= :ready phase) (not= phase before)) (do (tty/draw! screen (frame state))
                                                            (recur (step state (tty/next-key! screen)) phase))
             :else (recur (step state (tty/next-key! screen)) phase))))))))

(defn- attended
  "`on-screen`, with what the checks say on stderr held back until the
  screen is closed. A check that ends the command does so then too."
  [state check]
  (let [said (StringWriter.)
        outcome (try
                  (binding [*err* said
                            core/*exit-fn* (fn [code] (throw (ex-info "exit" {::exit code})))]
                    {:marked (on-screen state check)})
                  (catch clojure.lang.ExceptionInfo e
                    (if-let [code (::exit (ex-data e))] {:exit code} (throw e)))
                  (finally
                    (binding [*out* *err*] (print (str said)) (flush))))]
    (when-let [code (:exit outcome)] (core/exit! code))
    (:marked outcome)))

(defn item-numbers
  "The items the `words` name, each a number or a range as in `3-5`, as a
  set of indices below `n`, or nil when one names none."
  [words n]
  (let [spans (for [w words]
                (when-let [[_ a b] (re-matches #"(\d{1,6})(?:-(\d{1,6}))?" w)]
                  (let [a (parse-long a) b (if b (parse-long b) a)]
                    (when (<= 1 a b (long n)) (range (dec a) b)))))]
    (when (and (seq spans) (every? some? spans))
      (into (sorted-set) cat spans))))

(def ^:private usage
  "3 shows item 3, sign 1 3-5 signs those, q quits")

(defn- print-lines
  "Print every line of `lines`."
  [lines]
  (doseq [line lines] (println line)))

(defn- numbered
  "The mode without a screen: the list, then a line per request from
  standard input. Answers as `on-screen` does."
  [{:keys [items who] :as state} check]
  (let [width (max 40 (long (or (second (tty/size)) 80)))
        prompt (fn [q] (print q) (flush) (some-> (read-line) str/trim))]
    (println (header state))
    (doseq [[i row] (map-indexed vector items)]
      (println (view/one-line (format "%3d  %s" (inc (long i)) (item-name row)) width)))
    (println usage)
    (loop [state (assoc state :size [24 width])]
      (let [line (prompt "> ")
            [word & more] (when line (remove str/blank? (str/split line #"\s+")))
            look (fn [is] (let [due (vec (remove (:checks state) is))]
                            (cond-> state (seq due) (checked (check due)))))]
        (cond
          (or (nil? line) (= "q" word)) nil

          (nil? word) (recur state)

          (= "sign" word)
          (if-let [is (item-numbers more (count items))]
            (let [state (assoc (look is) :marked (set is))]
              (if-let [changed (seq (filter #(:changed ((:checks state) %)) is))]
                (do (println (str "nothing is signed: item(s) " (str/join ", " (map (comp inc long) changed))
                                  " changed since the list was drawn"))
                    (recur state))
                (do (print-lines (:lines (confirming state)))
                    (if (contains? #{"y" "Y" "yes"}
                                   (prompt (str "Sign " (count is) " item(s) as " who "? [y/N] ")))
                      (:marked state)
                      (do (println "signed nothing so far") (recur state))))))
            (do (println usage) (recur state)))

          :else
          (if-let [is (when (empty? more) (item-numbers [word] (count items)))]
            (let [state (reduce (fn [state i]
                                  (let [state (relaid (assoc state :cursor i))]
                                    (print-lines (:lines state))
                                    (cond-> state (:view ((:checks state) i)) (update :read conj i))))
                                (look is) is)]
              (recur state))
            (do (println usage) (recur state))))))))

(defn run!
  "Let `who` choose among the listed `definitions` and `tickets`; the
  chosen ones in the same form, or nil when nothing is to be signed.
  `inspect`, a function of rows, answers by :pin the {:view v} to show or
  {:changed why} for a row that is no longer what the list says. `notice`
  is a line for the header."
  [{:keys [definitions tickets]} who notice inspect]
  (let [rows (into (vec definitions) tickets)
        check (fn [is]
                (let [answers (inspect (mapv rows is))]
                  (into {} (for [i is] [i (answers (:pin (rows i)))]))))
        state (start rows who notice)]
    (when-let [marked (if (tty/usable?) (attended state check) (numbered state check))]
      (let [chosen (map rows (sort marked))]
        {:definitions (filterv (complement :id) chosen)
         :tickets (filterv :id chosen)}))))
