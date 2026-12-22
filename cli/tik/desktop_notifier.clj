;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.desktop-notifier
  "`tik notify desktop`: one freedesktop notification of everything that
  waits for an actor's review, kept up to date, and a click that acts on
  exactly what it announced. The decisions are pure functions in
  tik.desktop; this namespace reads the store, talks to the notification
  server through notify-send and gdbus and runs the click's program.

  The waiting set is what `tik review --list` derives, with every ticket
  whose log does not verify left out. It is read again whenever the
  store's tickets or definitions change on disk, and at least once per
  :refresh for the guards that depend on time. An unchanged set raises
  nothing; a changed one replaces the notification; an empty one closes
  it.

  Each notification is raised by a notify-send that keeps running: the
  server sends a notification's ActionInvoked signal only to the
  connection that raised it, and notify-send prints the invoked action's
  key. A click therefore counts only when it reaches the notify-send this
  process started for the notification id it shows now, and acts on the
  pins this process captured when it raised that notification. With :on-click :confirm, the default, it
  starts the :confirm program (a terminal running the review, which shows
  every item and waits for a keypress); with :on-click :sign it runs the
  :sign program at once and replaces the notification with what it did.
  This process holds no signing key: whatever signs is the configured
  program, under the user who runs this one."
  (:require [briko.paths :as paths]
            [briko.process :as proc]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [actor read-edn-file]]
            [tik.canonical :as canonical]
            [tik.cli-core :as core :refer [die]]
            [tik.desktop :as d]
            [tik.review :as review]
            [tik.store-watch :as watch])
  (:import (java.io File)
           (java.time Duration)))

(defn- log
  "Print the `parts` to stderr as one tik notify desktop line."
  [& parts]
  (binding [*out* *err*]
    (println (str/join " " (cons "tik notify desktop:" parts)))
    (flush)))

;; ------------------------------------------------------------ config

(defn- millis
  "The ISO-8601 duration `x` in milliseconds, `default` when nil; dies on anything else."
  [x default]
  (cond (nil? x) default
        (string? x) (try (.toMillis (Duration/parse x))
                         (catch Exception _ (die (str "not an ISO-8601 duration: " x))))
        :else (die (str "not an ISO-8601 duration: " (pr-str x)))))

(defn- argv-template
  "The click program `k` of `c`, checked: nil, or a vector of strings
  holding the element \"{items}\". A program without it would act on
  whatever waits when it runs instead of on what the notification
  announced, so it is refused."
  [c k]
  (when-some [v (get c k)]
    (when-not (and (vector? v) (seq v) (every? string? v))
      (die (str "desktop.edn " k " must be a vector of strings")))
    (when-not (some #{"{items}"} v)
      (die (str "desktop.edn " k " must hold the element \"{items}\", so a click acts"
                " only on the items its notification announced")))
    v))

(defn config-from
  "The desktop notifier's settings from a parsed desktop.edn `c` and the flags."
  [c opts]
  (when-not (map? c) (die "desktop.edn must hold a map"))
  (let [mode (get c :on-click :confirm)
        given (get c :given [])
        cfg {:store (str (or (some-> (:store c) str paths/expand-home) (core/root)))
             :actor (or (:actor opts) (:actor c) (actor opts))
             :given given
             :app-name (or (:app-name c) "tik")
             :on-click mode
             :confirm (argv-template c :confirm)
             :sign (argv-template c :sign)
             :poll-ms (millis (:poll c) 30000)
             :refresh-ms (millis (:refresh c) 900000)
             :sign-timeout-ms (millis (:sign-timeout c) 600000)}]
    (when-not (contains? #{:confirm :sign} mode)
      (die "desktop.edn :on-click must be :confirm or :sign"))
    (when-not (and (vector? given) (every? #(and (string? %) (str/includes? % "=")) given))
      (die "desktop.edn :given must be a vector of \"key=value\" strings"))
    (when (and (= mode :sign) (nil? (:sign cfg)))
      (die "desktop.edn :on-click :sign needs :sign, the program that signs the items"))
    cfg))

(defn config
  "The settings from desktop.edn (`--config`) and the flags."
  [opts]
  (let [file (:config opts)]
    (config-from (if file (read-edn-file (io/file (str file))) {}) opts)))

(defn click-template
  "The program a click runs under `cfg`, or nil when there is none."
  [cfg]
  (get cfg (:on-click cfg)))

;; ------------------------------------------------------------ the store

(defn- processes-digest
  "A digest of the names, sizes and modification times of every file
  under the store's processes/ directory."
  [root]
  (let [dir (io/file root "processes")]
    (canonical/sha256-hex
     (str/join "\n" (sort (for [^File f (file-seq dir) :when (.isFile f)]
                            (str (.getPath f) " " (.length f) " " (.lastModified f))))))))

(defn fingerprint
  "What changes when the waiting set may have: every ticket's event
  directory, the trust files and the definitions."
  [cfg]
  (binding [core/*root* (:store cfg)]
    (canonical/sha256-hex
     (str (pr-str (sort (watch/fingerprints (core/the-store))))
          "\n" (processes-digest (:store cfg))))))

(defn waiting
  "What waits for the actor of `cfg`, as `tik review --list` derives it,
  {:definitions :tickets :choices}, with every ticket whose log does not
  verify left out and logged."
  [cfg]
  (binding [core/*root* (:store cfg)]
    (let [s (core/the-store)
          t (core/now)
          who (:actor cfg)
          given (for [kv (:given cfg)] (str/split kv #"=" 2))
          all (constantly true)
          {:keys [tickets choices]} (review/waiting-tickets s t who given all)
          verified (fn [{:keys [id]}]
                     (let [{:keys [ok? why]} (watch/verify s id (:events (core/ticket-ctx s id)) [])]
                       (or ok? (do (log "left out" (str id) "-" why) false))))]
      {:definitions (review/unsigned-definitions who all)
       :tickets (filterv verified tickets)
       :choices (filterv verified choices)})))

;; ------------------------------------------------------------ the bus

(defn- close!
  "Close notification `id`."
  [runner id]
  (let [r (proc/run (d/close-argv id) {:timeout-ms 10000 :runner runner})]
    (when-not (zero? (long (:exit r)))
      (log "could not close notification" id ":" (str/trim (str (:err r)))))))

(defn- show-outcome!
  "Show `note`, which has no action, and return once it is shown."
  [cfg runner note]
  (let [r (proc/run (d/notify-argv (:app-name cfg) 0 note) {:timeout-ms 10000 :runner runner})]
    (if (zero? (long (:exit r)))
      (log "reported the outcome as notification" (d/parse-id (first (str/split-lines (str (:out r))))))
      (log "could not show the outcome:" (str/trim (str (:err r)))))))

(declare handle-line!)

(defn- raise!
  "Show the notification of `items`, replacing `replaces`, through a
  notify-send that keeps running and prints the key of any action invoked
  on it. Returns the notification id once notify-send printed it, or nil;
  the program that showed the notification before is stopped."
  [{:keys [cfg runner shower] :as ctx} replaces items]
  (let [note (d/waiting-notification items (:actor cfg) (:on-click cfg)
                                     (some? (click-template cfg)))
        id (promise)
        h (proc/start (d/notify-argv (:app-name cfg) replaces note)
                      {:runner runner
                       :on-out-line (fn [line]
                                      (if (realized? id)
                                        (try (handle-line! ctx @id line)
                                             (catch Exception e (log "click:" (ex-message e))))
                                        (deliver id (d/parse-id line))))})]
    (if-let [n (deref id 10000 nil)]
      (do (some-> @shower proc/close)
          (reset! shower h)
          n)
      (do (proc/close h)
          (log "could not show a notification:" (str/trim (str (:err (proc/output h)))))
          nil))))

(defn apply-waiting!
  "Bring the notification of `ctx` ({:cfg :runner :st :lock :shower}) in
  line with `items`, the waiting set as tik.desktop/items. False when a
  notification could not be shown, so the caller tries again."
  [{:keys [runner st lock shower] :as ctx} items]
  (locking lock
    (let [{:keys [state effect]} (d/on-waiting @st items)]
      (reset! st state)
      (cond
        (:raise effect)
        (if-let [id (raise! ctx (:replaces effect) items)]
          (do (swap! st d/raised id items)
              (log "announced" (count items) "item(s) as notification" id)
              true)
          false)

        (:close effect)
        (do (some-> @shower proc/close)
            (reset! shower nil)
            (close! runner (:close effect))
            (log "nothing waits; closed notification" (:close effect))
            true)

        :else true))))

(defn click!
  "Act on a click on the notification whose captured pins are `pins`."
  [{:keys [cfg runner lock]} pins]
  (if-let [argv (d/click-argv (click-template cfg) pins)]
    (case (:on-click cfg)
      :confirm
      (let [h (proc/start argv {:runner runner :stop-on-exit? false
                                :out :discard :err :discard})]
        (log "click: opened the review of" (count pins) "item(s):" (str/join " " pins))
        (when-not (:launched? h)
          (log "click: could not start" (first argv) ":" (:err (proc/output h)))))

      :sign
      (do
        (log "click: signing" (count pins) "item(s):" (str/join " " pins))
        (let [r (proc/run argv {:runner runner :timeout-ms (:sign-timeout-ms cfg)})
              exit (if (:timed-out? r) "timed out" (:exit r))
              out (str (:out r) (when-not (str/blank? (:err r)) (str "\n" (:err r))))]
          (doseq [l (str/split-lines out) :when (not (str/blank? l))]
            (log "click:" l))
          (log "click: the signing program exited" exit)
          (locking lock
            (show-outcome! cfg runner (d/outcome-notification exit out pins))))))
    (log "click: nothing to act on")))

(defn handle-line!
  "React to a line notify-send printed after the id `id` of the
  notification it raised. A click runs on its own thread; its future is
  returned, else nil."
  [{:keys [st lock] :as ctx} id line]
  (when-let [sig (d/parse-action id line)]
    (when-let [pins (locking lock
                      (let [{:keys [state effect]} (d/on-signal @st sig)]
                        (reset! st state)
                        (:click effect)))]
      (future (try (click! ctx pins)
                   (catch Exception e (log "click failed:" (ex-message e))))))))

;; ------------------------------------------------------------ loop

(defn desktop-forever!
  "Announce what waits under `cfg` until the process ends."
  [cfg runner]
  (let [ctx {:cfg cfg :runner runner :st (atom {}) :lock (Object.) :shower (atom nil)}]
    (when-not (click-template cfg)
      (log "no" (str (:on-click cfg)) "program is configured, so a click does nothing"))
    (log "announcing what waits for" (:actor cfg) "in" (:store cfg)
         "; a click" (if (= :sign (:on-click cfg)) "signs" "opens a confirming review"))
    (loop [last-fp nil last-full 0]
      (let [now (System/currentTimeMillis)
            [fp full]
            (try
              (let [fp (fingerprint cfg)]
                (if (or (not= fp last-fp) (>= (- now last-full) (:refresh-ms cfg)))
                  (if (apply-waiting! ctx (d/items (waiting cfg) review/pin))
                    [fp now]
                    [nil last-full])
                  [fp last-full]))
              (catch Exception e
                (log "reading the store failed:" (ex-message e))
                [last-fp last-full]))]
        (Thread/sleep (long (:poll-ms cfg)))
        (recur fp full)))))

(defn cmd-desktop
  "notify desktop: announce what waits for the actor's review."
  [opts runner]
  (desktop-forever! (config opts) runner))
