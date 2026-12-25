;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.hold
  "Requests that wait for a store to change (ADR 0064). A holder is one
  store's in-memory state in one server process: its latest look, and the
  look in progress while one runs. A look is one warm pass over the
  store's tickets (tik.derivation-cache/warm-records) in a request scope
  of its own, and every held request of the store reads the same one, so
  any number of them costs one pass per interval.

  A look answers for the instant it started. While somebody waits, a new
  one starts every `interval-ms`, whatever wrote to the store, and at most
  one per `early-ms` once `changed!` said that this server stored
  something. Nothing looks while nobody waits. `changed!` only shortens a
  delay: a write it never hears of, a role register edited in place and a
  time guard are all found by the next look.

  A holder is disposable (ADR 0013): it keeps no client, no cursor and
  nothing a restart would lose."
  (:require [tik.cli-core :as core]
            [tik.derivation-cache :as dc]))

(set! *warn-on-reflection* true)

(def hold-ms-max
  "The longest a request is held, and the longest any request waits for
  its first look. Below the front end's idle timeout
  (tik.http-jetty/idle-timeout-ms), so no held connection looks idle."
  25000)

(def interval-ms
  "How old a look may be: the pace of the looks while a request is held."
  5000)

(def early-ms
  "The shortest time between two looks that admitted writes bring forward."
  1000)

(defn holder
  "The state of one store's held requests. :look is the latest finished
  look, {:started :scope}; :running a promise of the one in progress;
  :changed when this server last stored something. Instants are readings
  of System/nanoTime."
  []
  (atom {:look nil :running nil :changed nil :signal (promise)}))

(defn changed!
  "Say that this server stored something: a look that started before now no
  longer answers a new request, and those waiting may look early."
  [holder]
  (let [[old] (swap-vals! holder assoc :changed (System/nanoTime) :signal (promise))]
    (deliver (:signal old) true)
    nil))

(defn- ns-of [ms] (* 1000000 (long ms)))

(defn- since?
  "Whether the nanoTime reading `a` is not before `b`."
  [a b]
  (<= 0 (- (long a) (long b))))

(defn- latest [a b]
  (if (or (nil? b) (since? a b)) a b))

(defn- wait-until
  "Wait for promise `p` until the nanoTime reading `at`: what it was
  delivered, or nil."
  [p at]
  (let [left (- (long at) (System/nanoTime))]
    ;; rounded up, so a wait never ends before `at` and spins
    (when (pos? left) (deref p (inc (quot left 1000000)) nil))))

(defn- run-look!
  "The promise of the look in progress, starting one when there is none.
  It delivers {:look} or {:error}. The look runs on a thread of its own,
  so it goes on when the request that started it stops waiting."
  [holder]
  (let [p (promise)
        started (System/nanoTime)
        [old] (swap-vals! holder #(if (:running %) % (assoc % :running p)))]
    (or (:running old)
        (do (future
              (let [r (try (let [scope (dc/request-scope)]
                             (binding [dc/*warm* scope]
                               (dc/warm-records (core/the-store) (core/now)))
                             {:look {:started started :scope scope}})
                           (catch Throwable e {:error e}))]
                (swap! holder #(merge (assoc % :running nil) (select-keys r [:look])))
                (deliver p r)))
            p))))

(defn- look-from
  "The first look that started at or after `after`, or nil when there is
  none by `deadline`. Throws when a look it waited for did."
  [holder after deadline]
  (loop []
    (let [{:keys [look]} @holder]
      (cond
        (and look (since? (:started look) after)) look
        (since? (System/nanoTime) deadline) nil
        :else (let [{:keys [error]} (wait-until (run-look! holder) deadline)]
                (when error
                  (throw (ex-info (str "the store does not derive: " (or (ex-message error) (class error)))
                                  {:reason :hold/look-failed} error)))
                (recur))))))

(defn await-look
  "A look at the store of `holder`, or nil when there is none by the
  nanoTime reading `deadline`. Bind tik.derivation-cache/*warm* to its
  :scope to read it. Without `previous`, one that is at most `interval-ms`
  old and has seen everything this server stored; with the look
  `previous`, the next one, once it is due."
  [holder previous deadline]
  (if (nil? previous)
    (look-from holder
               (latest (- (System/nanoTime) (long (ns-of interval-ms))) (:changed @holder))
               deadline)
    (loop []
      (let [{:keys [look changed signal]} @holder
            seen (:started previous)
            early? (and changed (not (since? seen changed)))
            after (if early? changed (inc (long seen)))
            due (+ (long (latest seen (:started look))) (long (ns-of (if early? early-ms interval-ms))))]
        (cond
          (since? (:started look) after) look
          (since? (System/nanoTime) deadline) nil
          (since? (System/nanoTime) due) (look-from holder after deadline)
          :else (do (wait-until signal (if (since? due deadline) deadline due))
                    (recur)))))))
