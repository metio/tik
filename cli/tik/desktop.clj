;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.desktop
  "The pure half of `tik notify desktop`: what the desktop notifier decides,
  with no clock, store, bus or process in sight. tik.desktop-notifier does
  the I/O and calls these functions with what it observed.

  The notifier shows one freedesktop notification for everything that
  waits for an actor's review and nothing else. The pieces compose in one
  direction:

    waiting set --items--> items {:pin :line}
    state x items --on-waiting--> state' + raise | close | nothing
    state x raised id --raised--> state' that remembers the captured pins
    state x notify-send line --parse-action, on-signal--> state' + click | nothing
    click x argv template --click-argv--> the argv that reviews the pins

  A pin names one item exactly as it was when the notification was raised
  (`tik review` reads `NAME@HASH` and `ID@HEADS`), so a click can only
  ever act on what the notification announced: an item that changed or
  arrived since is not named. The pins come from the listener's own state
  and are matched to the notification id the bus returned when the
  listener raised it; nothing is ever read back from a notification's
  text."
  (:require [clojure.string :as str]
            [tik.notify :as n]))

;; ------------------------------------------------------------ items

(def ^:private max-line 120)
(def ^:private max-lines 8)

(def pin-pattern
  "What a pin must look like before it goes into an argv: a name or id
  that cannot be read as an option, `@`, and a hash or heads."
  #"[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9+_.:-]*")

(defn valid-pin?
  "Is `p` a string shaped like a pin?"
  [p]
  (boolean (and (string? p) (re-matches pin-pattern p))))

(defn- short-id
  "The first eight characters of a ticket id."
  [id]
  (let [s (str id)] (subs s 0 (min 8 (count s)))))

(defn items
  "The waiting set `waiting`, as `tik review --list` derives it
  ({:definitions [{:process :hash}] :tickets [{:id :title :process
  :stage :heads}] :choices [{:id :title :process :heads}]}), as a vector
  of {:pin :line :choice?} sorted by pin. `pin-of` turns an item into its
  pin. A ticket that needs a choice is announced with its two-part pin,
  so a change to it raises the notification again, and carries
  :choice? true: a click never signs it, since nobody chose. Every line
  is one clean line of text."
  [{:keys [definitions tickets choices]} pin-of]
  (vec (sort-by :pin
                (concat
                 (for [d definitions]
                   {:pin (pin-of d)
                    :line (n/clean-text (str "definition " (:process d)) max-line)})
                 (for [{:keys [id title process stage] :as t} tickets]
                   {:pin (pin-of t)
                    :line (n/clean-text (str (short-id id) " " process " → " (some-> stage name)
                                             ": " title)
                                        max-line)})
                 (for [{:keys [id title process heads]} choices]
                   {:pin (pin-of {:id id :heads heads})
                    :choice? true
                    :line (n/clean-text (str (short-id id) " " process " needs a choice: " title)
                                        max-line)})))))

;; ------------------------------------------------------------ payloads

(def stack-tag
  "The dunst stack tag every notification of ours carries, so a new one
  replaces the last instead of stacking."
  "tik-review")

(defn escape-markup
  "`s` with the characters that mean something in the notification body
  markup escaped, so a ticket title shows as text and never as a link,
  an image or formatting."
  [s]
  (-> (str s)
      (str/replace "&" "&amp;")
      (str/replace "<" "&lt;")
      (str/replace ">" "&gt;")))

(defn- plural
  "`n` and `word`, with an s unless `n` is one."
  [n word]
  (str n " " word (when (not= 1 n) "s")))

(defn waiting-notification
  "The notification announcing `items` for `actor`: {:summary :body
  :actions :category}. `mode` is :confirm or :sign and names the action;
  `action?` false, or no item a click can sign (see `items`), leaves the
  notification without one, and the label counts only signable items."
  [items actor mode action?]
  (let [n (count items)
        signable (count (remove :choice? items))
        shown (take max-lines items)
        more (- n (count shown))]
    {:summary (escape-markup (str (plural n "item") " " (if (= 1 n) "waits" "wait") " for "
                                  (n/clean-text actor 64) "'s review"))
     :body (str/join "\n" (cond-> (mapv (comp escape-markup :line) shown)
                            (pos? more) (conj (str "… and " more " more"))))
     :actions (if (and action? (pos? signable))
                ["default" (if (= mode :sign) (str "Sign " (plural signable "item")) "Review")]
                [])
     :category "tik.review.waiting"}))

(defn outcome-notification
  "The notification that reports what a signing click did: the program's
  `exit` and the last lines of its `out`, cleaned. A click that signed
  something is never silent."
  [exit out pins]
  (let [lines (->> (str/split-lines (str out))
                   (map #(n/clean-text % max-line))
                   (remove str/blank?))
        tail (take-last max-lines lines)]
    {:summary (if (and (integer? exit) (zero? (long exit)))
                (str "Signed by click: " (plural (count pins) "item") " requested")
                (str "Signing by click failed (exit " exit ")"))
     :body (str/join "\n" (map escape-markup (if (seq tail) tail ["(no output)"])))
     :actions []
     :category "tik.review.outcome"}))

;; ------------------------------------------------------------ the bus

(defn notify-argv
  "The notify-send argv that shows `note` ({:summary :body :actions
  :category}) as `app-name`, replacing the notification `replaces` (0 for
  none). It never expires on its own, carries the stack tag dunst
  replaces by, prints its id first, and with actions stays running and
  prints the key of the action invoked on it. Only the connection that
  raised a notification receives its ActionInvoked signal, so that output
  is the only way a click reaches us. `--` ends the options, so no text
  is read as one."
  [app-name replaces note]
  (let [[k label] (:actions note)]
    (cond-> ["notify-send" (str "--app-name=" app-name) "--urgency=normal" "--expire-time=0"
             (str "--category=" (:category note))
             (str "--hint=string:x-dunst-stack-tag:" stack-tag)
             "--print-id"]
      (pos? (long (or replaces 0))) (conj (str "--replace-id=" (long replaces)))
      k (conj (str "--action=" k "=" label))
      true (into ["--" (:summary note) (:body note)]))))

(defn close-argv
  "The gdbus argv that closes notification `id`."
  [id]
  ["gdbus" "call" "--session" "--dest" "org.freedesktop.Notifications"
   "--object-path" "/org/freedesktop/Notifications"
   "--method" "org.freedesktop.Notifications.CloseNotification"
   (str "uint32 " (long id))])

(defn parse-id
  "The notification id notify-send printed first, or nil."
  [line]
  (some->> (str line) str/trim (re-matches #"\d{1,10}") parse-long))

(defn parse-action
  "The line notify-send printed for notification `id` after its id, as
  {:signal :action-invoked :id :action}, else nil."
  [id line]
  (let [a (str/trim (str line))]
    (when (re-matches #"[A-Za-z0-9_-]{1,64}" a)
      {:signal :action-invoked :id id :action a})))

;; ------------------------------------------------------------ state

(defn on-waiting
  "What to do now that `items` wait, given `state`, the listener's memory
  {:shown id-or-nil :seen [pin] :pins [pin]} of the last notification it
  raised, :seen every pin it announced and :pins those a click signs.
  Returns {:state :effect}, the effect one of nil, {:close id} or
  {:raise items :replaces id-or-0}. An unchanged set raises nothing, also
  after the notification was clicked or dismissed; a raise only becomes
  the remembered set through `raised`, so a raise that failed is tried
  again."
  [state items]
  (let [pins (mapv :pin items)
        shown (:shown state)]
    (cond
      (= pins (:seen state (:pins state))) {:state state :effect nil}
      (empty? pins) {:state (assoc state :seen [] :pins [] :shown nil)
                     :effect (when shown {:close shown})}
      :else {:state state :effect {:raise items :replaces (or shown 0)}})))

(defn raised
  "`state` once the notification of `items` was raised with bus id `id`:
  the pins it captured, those of the items without :choice?, are the
  only ones a click on `id` acts on."
  [state id items]
  (assoc state :shown id :seen (mapv :pin items)
         :pins (mapv :pin (remove :choice? items))))

(def ^:private click-actions #{"default" "review"})

(defn on-signal
  "What a signal `sig` (see parse-action) means for `state`:
  {:state :effect}, the effect nil or {:click pins}. A click counts only
  for the notification this listener raised last, by the id the bus gave
  it; the pins are the ones captured when it was raised."
  [state sig]
  (let [shown (:shown state)]
    (if (and shown (= shown (:id sig))
             (= :action-invoked (:signal sig)) (contains? click-actions (:action sig)))
      {:state (assoc state :shown nil) :effect {:click (:pins state)}}
      {:state state :effect nil})))

(defn click-argv
  "The argv that acts on `pins`: `template` with the element \"{items}\"
  replaced by the pins, one argument each. nil when the template or the
  pins are empty or any pin is not shaped like one, so a malformed item
  never reaches a program as an option. No shell ever sees it."
  [template pins]
  (when (and (seq template) (seq pins) (every? valid-pin? pins))
    (vec (mapcat #(if (= "{items}" %) pins [%]) template))))
