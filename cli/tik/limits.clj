;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.limits
  "The limits of ADR 0050 part 5 that tik-server enforces before the work
  they protect:

    :address/requests   a token bucket per source address, checked before
                        a request is routed or authenticated
    :actor/requests     a token bucket per actor of a store, checked once
                        the connection assertion proved the actor
    :actor/bytes        a token bucket of request-body bytes per actor
    :submit/events      the most events, and the most sidecars, one submit
                        may carry
    :store/blob-bytes   the most bytes of blobs one store may hold
    :changes/wait-seconds
                        the longest a v1/changes request may wait for a
                        change; a longer wait is cut to it
    :actor/waits        the most v1/changes requests one actor may have
                        waiting at once

  A rate is {:per-minute n :burst m}: m requests (or bytes) at once, and
  n more per minute. A request the bucket cannot pay for now is refused
  with 429 and a Retry-After in seconds; one it could never pay for (a
  body larger than the burst), and a submit or blob over its limit, with
  413. Every refusal is logged on stderr and counted per limit.

  Limits are data, resolved per store through the Policy protocol, so a
  policy other than the server config (one the cloud-portal keeps per
  tenant) supplies them without touching the handlers. Bucket state and
  blob usage live in this process only: they are derived, disposable
  counters, and a restart refills every bucket. A table of buckets is a
  sharded LRU, so concurrent requests contend only within one shard and a
  flood of source addresses evicts old buckets instead of growing memory."
  (:require [clojure.math :as math]
            [clojure.string :as str]
            [tik.sync-wire :as wire])
  (:import (java.io ByteArrayInputStream)
           (java.net InetAddress)))

(set! *warn-on-reflection* true)

(def defaults
  "The limits of a store, and of a listener, that a config does not name."
  {:address/requests {:per-minute 600 :burst 120}
   :actor/requests {:per-minute 600 :burst 120}
   ;; the burst holds the largest request body the sync API reads
   ;; (tik.sync-server/max-request-bytes), so no single request is
   ;; refused for good
   :actor/bytes {:per-minute (* 64 1024 1024) :burst (* 128 1024 1024)}
   :submit/events 2000
   :store/blob-bytes (* 1024 1024 1024)
   :changes/wait-seconds 60
   :actor/waits 4})

(def ^:private rate-keys #{:address/requests :actor/requests :actor/bytes})
(def ^:private count-keys #{:submit/events :store/blob-bytes :changes/wait-seconds :actor/waits})

(defprotocol Policy
  (limits-for [policy store]
    "The limits of store `store` (its name), every key of `defaults`
    present."))

(extend-protocol Policy
  nil
  (limits-for [_ _] defaults)
  clojure.lang.IPersistentMap
  (limits-for [m _] (merge-with (fn [d v] (if (map? d) (merge d v) v)) defaults m)))

(defn problems
  "What is wrong with the limits map `m` of a config, as sentences; empty
  when nothing is."
  [m]
  (let [pos-int? #(and (int? %) (pos? (long %)))]
    (if-not (map? m)
      ["must be a map of limits"]
      (vec (concat
            (for [k (sort-by str (keys m)) :when (not (or (rate-keys k) (count-keys k)))]
              (str "unknown limit " (pr-str k) "; known are "
                   (str/join ", " (map pr-str (sort-by str (concat rate-keys count-keys))))))
            (for [k (sort-by str rate-keys)
                  :let [v (get m k)]
                  :when (and (contains? m k)
                             (not (and (map? v) (= #{:per-minute :burst} (set (keys v)))
                                       (pos-int? (:per-minute v)) (pos-int? (:burst v)))))]
              (str (pr-str k) " must be {:per-minute n :burst m} with positive integers"))
            (for [k (sort-by str count-keys)
                  :when (and (contains? m k) (not (pos-int? (get m k))))]
              (str (pr-str k) " must be a positive integer")))))))

;; ------------------------------------------------------------ buckets

(defn now-nanos
  "The monotonic clock buckets refill by, in nanoseconds."
  []
  (System/nanoTime))

(def ^:private shard-count 64)

(defn table
  "A table of at most about `capacity` buckets in `shard-count` shards,
  each behind its own monitor and holding its share of the capacity. A
  shard keeps its buckets by key, {k [tokens at tick]}, and by recency,
  {tick k}, so the least recently used bucket is the first of `:by-tick`."
  [capacity]
  (let [per (max 1 (long (math/ceil (/ (double capacity) shard-count))))]
    {:per per
     :shards (vec (repeatedly shard-count
                              #(volatile! {:tick 0 :by-key {} :by-tick (sorted-map)})))}))

(defn size
  "How many buckets `t` holds."
  [t]
  (reduce + (for [shard (:shards t)] (locking shard (count (:by-key @shard))))))

(defn- touch
  "`shard` with the bucket of `k` set to `tokens` at `at`, most recently
  used, and its least recently used buckets beyond `per` dropped."
  [{:keys [tick by-key by-tick]} k tokens at per]
  (let [tick (inc (long tick))
        old (nth (get by-key k) 2 nil)
        by-key (assoc by-key k [tokens at tick])
        by-tick (assoc (if old (dissoc by-tick old) by-tick) tick k)]
    (loop [by-key by-key by-tick by-tick]
      (if (> (count by-key) (long per))
        (let [[t' k'] (first by-tick)]
          (recur (dissoc by-key k') (dissoc by-tick t')))
        {:tick tick :by-key by-key :by-tick by-tick}))))

(defn take!
  "Pay `cost` from the bucket of `k` in table `t` at rate
  {:per-minute :burst}: nil when paid, else {:retry-after seconds}, or
  {:never true} when the cost exceeds the burst and no wait would do."
  [t k {:keys [per-minute burst]} cost]
  (let [per (long (:per t))
        cost (double cost)
        burst (double burst)
        per-nano (/ (double per-minute) 6.0e10)]
    (if (> cost burst)
      {:never true}
      (let [shard (nth (:shards t) (mod (hash k) shard-count))
            now (long (now-nanos))]
        (locking shard
          (let [[tokens at] (or (get-in @shard [:by-key k]) [burst now])
                tokens (min burst (+ (double tokens) (* per-nano (double (- now (long at))))))]
            (vswap! shard touch k (if (>= tokens cost) (- tokens cost) tokens) now per)
            (when (< tokens cost)
              {:retry-after (long (math/ceil (/ (- cost tokens) per-nano 1.0e9)))})))))))

;; ------------------------------------------------------------ source addresses

(defn- parse-address
  "The InetAddress of the literal `s`, or nil. Only literals are parsed,
  so nothing here resolves a name."
  ^InetAddress [s]
  (let [s (str/trim (str s))
        s (if (and (str/starts-with? s "[") (str/ends-with? s "]")) (subs s 1 (dec (count s))) s)]
    (when (and (seq s)
               (or (re-matches #"[0-9]{1,3}(\.[0-9]{1,3}){3}" s)
                   (and (str/includes? s ":") (re-matches #"[0-9A-Fa-f:.]+" s))))
      (try (InetAddress/getByName s) (catch Exception _ nil)))))

(defn address-literal?
  "Whether `s` is an IPv4 or IPv6 address literal."
  [s]
  (and (string? s) (some? (parse-address s))))

(defn- key-of
  "The bucket key of address `a`: an IPv4 address whole (an IPv4-mapped
  IPv6 address as its IPv4 address, which InetAddress already does), an
  IPv6 address by its /64, since one host commonly holds a whole /64."
  [^InetAddress a]
  (let [b (.getAddress a)]
    (if (= 4 (alength b))
      (.getHostAddress a)
      (str (str/join ":" (for [i (range 0 8 2)]
                           (format "%x" (bit-or (bit-shift-left (bit-and (aget b i) 0xff) 8)
                                                (bit-and (aget b (inc i)) 0xff)))))
           "::/64"))))

(defn address-key
  "The bucket key of the source of `request`. X-Forwarded-For is read only
  when the peer is one of `trusted` (literal addresses of reverse
  proxies): then the source is the rightmost address in it that is not a
  trusted proxy. A header any client can send cannot choose its bucket
  otherwise."
  [request trusted]
  (let [peer (parse-address (:remote-addr request))
        trusted (set (keep #(some-> (parse-address %) key-of) trusted))
        hops (when (and peer (contains? trusted (key-of peer)))
               (->> (str/split (str (get-in request [:headers "x-forwarded-for"])) #",")
                    (map parse-address)
                    reverse))]
    (cond
      (and (seq hops) (every? some? hops))
      (or (some #(let [k (key-of %)] (when-not (contains? trusted k) k)) hops)
          (key-of (last hops)))
      peer (key-of peer)
      :else "unknown")))

;; ------------------------------------------------------------ refusals

(def ^:private counts
  "Refusals per limit since this process started."
  (atom {}))

(defn refusal-counts
  "{limit-name n}: how often each limit refused a request."
  []
  @counts)

(def ^:private limit-names
  {:address/requests "limit/address-requests"
   :actor/requests "limit/actor-requests"
   :actor/bytes "limit/actor-bytes"
   :submit/events "limit/submit-events"
   :store/blob-bytes "limit/blob-quota"
   :actor/waits "limit/actor-waits"})

(defn refusal
  "The answer refusing a request for `limit` (a key of `defaults`) of the
  bucket or store `who`: `detail` in a sync-wire message, 429 with
  Retry-After when waiting `retry-after` seconds helps, else 413. Logged
  on stderr and counted."
  [limit who detail & [retry-after]]
  (let [n (limit-names limit)
        status (if retry-after 429 413)
        total (get (swap! counts update n (fnil inc 0)) n)]
    (binding [*out* *err*]
      (println (str "tik-server: refused " n " (" status ") for " who "; " total " so far")))
    (cond-> {:status status
             :headers {"Content-Type" wire/content-type "Cache-Control" "no-store"}
             :body (ByteArrayInputStream. (wire/encode {"error" n "detail" (str detail)}))}
      retry-after (assoc-in [:headers "Retry-After"] (str (max 1 (long retry-after)))))))

(defn bucket-refusal
  "The refusal of `limit` for `who` when taking `cost` at `rate` from the
  bucket of `k` in table `t` fails, else nil."
  [t k limit who rate cost]
  (when-let [{:keys [retry-after]} (take! t k rate cost)]
    (refusal limit who
             (if retry-after
               (str "over " (:per-minute rate) " a minute; retry after " retry-after " s")
               (str cost " is more than the burst of " (:burst rate)))
             retry-after)))

;; ------------------------------------------------------------ the listener

(def table-capacity
  "The most buckets a table keeps."
  65536)

(defn address-guard
  "The guard a listener runs first: a function of a request answering the
  refusal of :address/requests, or nil to let it through. `policy`
  supplies the listener's limits (its :address/requests), `trusted` the
  reverse proxies whose X-Forwarded-For names the source."
  [{:keys [policy trusted-proxies]}]
  (let [t (table table-capacity)]
    (fn [request]
      (let [k (address-key request trusted-proxies)]
        (bucket-refusal t k :address/requests k
                        (:address/requests (limits-for policy nil)) 1)))))

;; ------------------------------------------------------------ a store

(defn store-limiter
  "The per-store state of the limits: a table of request buckets and one
  of byte buckets per actor, and the store's blob usage, counted from the
  store by `blob-usage` (a function of no arguments) when it is first
  needed."
  [policy store-name blob-usage]
  {:policy policy :store store-name
   :requests (table table-capacity) :bytes (table table-capacity)
   :usage (delay (atom (long (blob-usage))))
   :waits (atom {})})

(defn limits
  "The limits of the store `l` limits, as its policy states them now."
  [l]
  (limits-for (:policy l) (:store l)))

(defn who
  "How the log names `actor` of the store `l` limits: an actor name
  means another actor in another store."
  [l actor]
  (cond-> (str actor) (:store l) (str " in store " (:store l))))

(defn actor-request-refusal
  "The refusal of one more request by `actor`, or nil."
  [l actor]
  (bucket-refusal (:requests l) actor :actor/requests (who l actor) (:actor/requests (limits l)) 1))

(defn actor-bytes-refusal
  "The refusal of `n` more body bytes by `actor`, or nil."
  [l actor n]
  (bucket-refusal (:bytes l) actor :actor/bytes (who l actor) (:actor/bytes (limits l)) n))

(defn reserve-blob!
  "Reserve `n` bytes of the store's blob quota: nil when reserved (give
  them back with release-blob! when nothing was stored), else the
  refusal. Concurrent reservations never pass the quota together."
  [l n]
  (let [quota (long (:store/blob-bytes (limits l)))
        usage @(:usage l)
        [old] (swap-vals! usage (fn [u] (if (<= (+ (long u) (long n)) quota) (+ (long u) (long n)) u)))]
    (when (> (+ (long old) (long n)) quota)
      (refusal :store/blob-bytes (:store l)
               (str "the store holds " old " of " quota " blob bytes; this blob has " n)))))

(defn release-blob!
  "Give back `n` reserved bytes of the store's blob quota."
  [l n]
  (swap! @(:usage l) #(max 0 (- (long %) (long n)))))

(defn acquire-wait!
  "Take one of `actor`'s waiting v1/changes requests: nil when taken (give
  it back with release-wait! once the request answers), else the refusal,
  429 with a Retry-After of one second. Concurrent requests never hold
  more than :actor/waits together."
  [l actor]
  (let [most (long (:actor/waits (limits l)))
        [old] (swap-vals! (:waits l) (fn [m] (if (< (long (get m actor 0)) most) (update m actor (fnil inc 0)) m)))]
    (when (>= (long (get old actor 0)) most)
      (refusal :actor/waits (who l actor) (str "at most " most " waiting requests at once") 1))))

(defn release-wait!
  "Give back one of `actor`'s waiting requests."
  [l actor]
  (swap! (:waits l) (fn [m] (let [n (dec (long (get m actor 0)))]
                              (if (pos? n) (assoc m actor n) (dissoc m actor))))))
