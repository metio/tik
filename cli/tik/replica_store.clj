;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.replica-store
  "The store a replica's commands write through (ADR 0050 parts 2 and 6):
  the replica's file store, plus an outbox that names what this replica
  wrote and the server has not yet stored.

  A write lands in the replica's own file store like any other event,
  so every verb, the derivation caches and `tik verify` read it without
  knowing a server exists. Beside it, the outbox records its name:

    .tik-outbox/<ticket>/<event id>        an event to submit
    .tik-outbox/<ticket>/<sidecar name>    a sidecar to submit
    .tik-outbox/<ticket>/blob.<hash>       a blob to upload

  An outbox entry is an empty file whose name is the whole record, so
  writing one is idempotent and two writers never conflict. `tik sync`
  (tik.remote) submits what the outbox names and clears each entry the
  server stored or already held. An event the server refused leaves the
  replica's set for .tik-refused/, with its reason beside it.

  Events pulled from the server are appended to the file store directly
  and never enter the outbox.

  A store named by URL, in TIK_ROOT or in an entry of the host's store
  registry (tik.store-registry), has its replica in a directory of its
  own under $XDG_STATE_HOME (`url-replica-dir`)."
  (:require [briko.fs :as bfs]
            [briko.paths :as paths]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.store.protocol :as p])
  (:import (java.io File)
           (java.security MessageDigest)))

(set! *warn-on-reflection* true)

(defn url-root?
  "Whether `v`, a value of TIK_ROOT, names a remote store by URL instead
  of a directory (ADR 0050 part 1)."
  [v]
  (boolean (and (string? v) (re-find #"^https?://" v))))

(defn normal-url
  "The store `url` names, spelled one way: scheme and host in lower case,
  the port only when it is not the scheme's default, the path as written
  (percent escapes kept) without trailing slashes. Two URLs name the same
  store exactly when their normal forms are equal."
  [url]
  (let [u (java.net.URI. (str url))
        scheme (str/lower-case (str (.getScheme u)))
        port (.getPort u)
        default? (or (neg? port) (= port ({"http" 80 "https" 443} scheme)))]
    (str scheme "://" (str/lower-case (str (.getHost u)))
         (when-not default? (str ":" port))
         (str/replace (str (.getRawPath u)) #"/+$" ""))))

(defn url-replica-dir
  "The replica directory the store at `url` has on this host:
  $XDG_STATE_HOME/tik/remotes/<host>[_<port>]/<store>-<digest>/, the
  store being the name after /s/ in its path, or _ for a server serving
  one store, and the digest the first 16 hex digits of the SHA-256 of
  the URL's `normal-url`. Host and store keep the directory readable; the
  digest keeps apart every pair of URLs that name different stores, even
  ones differing only in scheme or in a path prefix before /s/. Created
  and cloned on first use (tik.remote)."
  [url]
  (let [^String n (normal-url url)
        u (java.net.URI. n)
        host (str (.getHost u) (when (pos? (.getPort u)) (str "_" (.getPort u))))
        store (or (second (re-find #"/s/([^/]+)" (str (.getPath u)))) "_")
        digest (subs (format "%064x" (BigInteger. 1 (.digest (MessageDigest/getInstance "SHA-256")
                                                             (.getBytes n "UTF-8")))) 0 16)
        ;; one path segment each, never . or .., so no URL climbs out
        safe #(let [v (str/replace % #"[^A-Za-z0-9._-]" "_")]
                (if (re-matches #"\.*" v) "_" v))]
    (str (io/file (paths/state-home) "tik" "remotes" (safe host) (str (safe store) "-" digest)))))

(defn outbox-dir
  "The outbox of the replica at `root`."
  ^File [root] (io/file (str root) ".tik-outbox"))

(defn refused-dir
  "Where the replica at `root` keeps what the server refused."
  ^File [root] (io/file (str root) ".tik-refused"))

(defn- entry-name? [n]
  (boolean (or (p/address? n)
               (p/sidecar-target n)
               (and (str/starts-with? n "blob.") (p/address? (subs n 5))))))

(defn mark!
  "Record `name` of ticket `ticket-id` in the outbox of `root`."
  [root ticket-id name]
  (let [d (io/file (outbox-dir root) (str ticket-id))
        f (io/file d name)]
    (when-not (.isFile f)
      (.mkdirs d)
      (bfs/atomic-write! (str f) (byte-array 0) {}))
    nil))

(defn unmark!
  "Remove `name` of ticket `ticket-id` from the outbox of `root`."
  [root ticket-id name]
  (let [d (io/file (outbox-dir root) (str ticket-id))]
    (io/delete-file (io/file d name) true)
    (when (and (.isDirectory d) (empty? (.list d)))
      (io/delete-file d true))
    nil))

(defn pending
  "What the outbox of `root` names: {ticket-uuid #{name …}}, without
  entries that are no outbox name (a staged file a killed write left)."
  [root]
  (let [d (outbox-dir root)]
    (into {}
          (for [^File t (or (.listFiles d) [])
                :let [id (parse-uuid (.getName t))]
                :when (and id (.isDirectory t))
                :let [names (into (sorted-set)
                                  (comp (map #(.getName ^File %))
                                        (remove #(bfs/staged? (str (io/file t %))))
                                        (filter entry-name?))
                                  (or (.listFiles t) []))]
                :when (seq names)]
            [id names]))))

(defn pending-ids
  "The event ids the outbox of `root` names for ticket `ticket-id`."
  [root ticket-id]
  (let [d (io/file (outbox-dir root) (str ticket-id))]
    (into #{} (filter p/address?) (or (.list d) []))))

(defrecord ReplicaStore [root inner]
  p/EventStore
  (append! [_ event]
    (let [t (:event/ticket event)
          id (:event/id event)
          held? (p/has-event? inner t id)]
      (p/append! inner event)
      (when-not held? (mark! root t id))
      event))
  (events [_ ticket-id] (p/events inner ticket-id))
  (ticket-ids [_] (p/ticket-ids inner))
  (has-event? [_ ticket-id event-id] (p/has-event? inner ticket-id event-id))
  (event-bytes [_ ticket-id event-id] (p/event-bytes inner ticket-id event-id))
  (put-sidecar! [_ ticket-id name bytes]
    (let [r (p/put-sidecar! inner ticket-id name bytes)]
      (when (= :stored r) (mark! root ticket-id name))
      r))
  (sidecar-names [_ ticket-id] (p/sidecar-names inner ticket-id))
  (read-sidecar [_ ticket-id name] (p/read-sidecar inner ticket-id name))

  p/TicketLookup
  (ticket-ids-with-prefix [_ prefix] (p/ticket-ids-with-prefix inner prefix))

  p/Backing
  (backing-store [_] inner)

  p/DefinitionStore
  (put-definition! [_ hash bytes] (p/put-definition! inner hash bytes))
  (definition-bytes [_ hash] (p/definition-bytes inner hash))
  (definition-hashes [_] (p/definition-hashes inner))

  p/TrustInputs
  (put-trust-input! [_ name bytes] (p/put-trust-input! inner name bytes))
  (trust-input-bytes [_ name] (p/trust-input-bytes inner name))
  (trust-input-names [_] (p/trust-input-names inner))
  (delete-trust-input! [_ name] (p/delete-trust-input! inner name))

  p/BlobStore
  (put-blob! [_ ticket-id hash bytes]
    (let [r (p/put-blob! inner ticket-id hash bytes)]
      (when (= :stored r) (mark! root ticket-id (str "blob." hash)))
      r))
  (blob-bytes [_ ticket-id hash] (p/blob-bytes inner ticket-id hash))
  (blob-hashes [_ ticket-id] (p/blob-hashes inner ticket-id))
  (delete-blob! [_ ticket-id hash] (p/delete-blob! inner ticket-id hash)))

(defn replica-store
  "The store of the replica at `root` over its file store `inner`."
  [root inner]
  (->ReplicaStore (str root) inner))
