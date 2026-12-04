;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.bridge-pimdir
  "`tik bridge pimdir`: mail from a local pimdir store (the one neverest
  fills), read as pimdir's reader profile allows (STORAGE.md
  storage-v1.0.0 §8, §14.1, §17) and ingested one message at a time
  through `tik.bridge/ingest-isolated!`, so it takes exactly the routing,
  DKIM gate, sender block, MIME decoding and loop guards of `bridge
  email`, `imap` and `pop3`.

  A sweep follows the store's change feed (§4.5) from a cursor kept
  outside both stores, under $XDG_STATE_HOME/tik/bridge-pimdir. The
  cursor only decides what is read again: ingest is idempotent, so a
  lost cursor costs one full read of the configured collections since
  `:since`, writes nothing for mail already on record, and so triggers
  no derivation and no effect. ADR 0051 records the design."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [read-edn-file]]
            [tik.bridge :as bridge]
            [tik.bridge-cursor :as cursor]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [cache-flush! die exit! root the-store]]
            [tik.pimdir :as pimdir]
            [tik.pimdir-store :as pstore])
  (:import (java.io File)
           (java.nio.charset StandardCharsets)
           (java.sql Connection)))

(def ^:dynamic *watch-cycles*
  "How many times `--watch` asks the store whether it changed before it
  returns; nil watches until the process ends. Tests bind a number."
  nil)

(defn cursor-file
  "Where the cursor of this config's scope lies for the tik store at
  `store-root`: under the `:state-dir` of the `:pimdir` block when it
  names one, else under $XDG_STATE_HOME/tik/bridge-pimdir. The name
  hashes the canonical pimdir root, the account and the collections, so
  two configs reading different collections never share a cursor."
  ^File [store-root {:keys [root account collections state-dir]}]
  (let [canon (str (.getCanonicalFile (io/file root)))
        source (str "sweep-" (subs (canonical/sha256-hex
                                    (pr-str [canon account (vec (sort collections))]))
                                   0 16))]
    (if state-dir
      (io/file state-dir (str source "-" (subs (canonical/sha256-hex
                                                (str (.getCanonicalFile (io/file (str store-root)))))
                                               0 16) ".edn"))
      (cursor/cursor-file store-root "pimdir" source))))

(defn- err!
  "Print `parts` as one line on stderr."
  [& parts]
  (binding [*out* *err*] (println (str/join parts))))

(defn- ingest-item!
  "Read one item's body, verified against its name, and hand the raw
  message to `ingest-isolated!`. Returns its outcome; a body that may
  not be read is skipped and reported, counted in `tally` as
  :body-<problem>, and never parsed."
  [s cfg opts {:keys [hash size] :as item} pd tally]
  (let [label (pimdir/item-label item)
        r (try (pstore/read-body (:root pd) hash size (:max-bytes pd))
               (catch Exception e {:problem :error :message (ex-message e)}))]
    (if-let [problem (:problem r)]
      (do (swap! tally update (keyword (str "body-" (name problem))) (fnil inc 0))
          (err! "skip " label ": " (:message r))
          (if (= :error problem) :error :skip))
      ;; ISO-8859-1 maps every byte to one char, as the IMAP and POP3
      ;; readers do, so the bytes reach the RFC 822 parser unchanged
      (bridge/ingest-isolated! s cfg opts label
                               (String. ^bytes (:bytes r) StandardCharsets/ISO_8859_1)
                               tally))))

(defn sweep!
  "One pass over the store behind `conn`: judge `store_meta`, plan the
  part of the feed to read from the cursor in `cursor-f`, ingest each
  item in isolation and record the cursor the pass reached. Returns
  {:ok? … :plan … :read n} and prints what it found; a refused store or
  a wrong collection returns {:ok? false :message …} and moves no
  cursor."
  [^Connection conn s cfg opts tally ^File cursor-f]
  (let [pd (pimdir/settings cfg)
        scope (pimdir/scope pd)
        prior (cursor/read-cursor cursor-f "reading the collections in full")
        snap (pstore/snapshot conn pd pimdir/judge-meta pimdir/resolve-collections
                              #(pimdir/plan prior (pimdir/feed-position %1) scope %2))]
    (cond
      (:refusal snap)
      {:ok? false :message (str "refusing the pimdir store at " (:root pd) ": "
                                (:message (:refusal snap)))}

      (seq (:problems snap))
      {:ok? false :message (str "the pimdir store at " (:root pd) ": "
                                (str/join "; " (:problems snap)))}

      :else
      (let [{:keys [plan items meta unmatched]} snap
            position (pimdir/feed-position meta)
            _ (doseq [pat unmatched]
                (err! "pimdir: " (pr-str pat) " matches no mail collection of account "
                      (pr-str (:account pd)) " yet"))
            _ (when (and (= :delta (:mode plan)) (seq (:new plan)))
                (println (str "pimdir: reading " (str/join ", " (:new plan)) " from :since, new to this cursor")))
            failed (vec (for [item items
                              :when (= :error (ingest-item! s cfg opts item pd tally))]
                          (select-keys item [:collection :changed])))
            next-c (pimdir/next-cursor plan position scope failed)]
        (cache-flush!)
        (cursor/write-cursor! cursor-f next-c)
        (println (str "pimdir: " (name (:mode plan)) " sweep"
                      (when-let [r (:reason plan)] (str " (" r ")"))
                      ", " (count items) " item(s) up to stamp " (:stamp position)
                      (when-let [n (:purged plan)]
                        (str "; " n " purge(s) or collection rename(s) since the last sweep, tickets kept"))
                      (when (seq failed)
                        (str "; " (count failed) " error(s), read again next sweep"))))
        {:ok? true :plan plan :read (count items) :failed (count failed) :unmatched unmatched}))))

(defn- open!
  "A read-only connection to the configured store, or the process ends
  with the store's problem."
  ^Connection [pd]
  (try (pstore/open (:root pd))
       (catch clojure.lang.ExceptionInfo e (die (ex-message e)))))

(defn watch!
  "Sweep, then ask the store every `:poll-ms` whether another connection
  committed (`PRAGMA data_version`, §14.1) and sweep again when one did.
  A `pimdir.db` replaced under the open connection (a restore) is
  noticed by its file identity and opened again, and a connection that
  fails is opened again at the next poll; a failed sweep is reported and
  tried again at the next change. Runs `*watch-cycles*` polls, or
  forever."
  [s cfg opts tally cursor-f]
  (let [pd (pimdir/settings cfg)
        remaining (atom *watch-cycles*)
        again? (fn []
                 (let [left (some-> @remaining dec)]
                   (reset! remaining left)
                   (or (nil? left) (not (neg? (long left))))))
        reopen (fn [^Connection old]
                 (when old
                   (try (.close old) (catch Exception _ nil))
                   (err! "pimdir: " (:root pd) " changed under the connection; opening it again"))
                 (try (pstore/open (:root pd))
                      (catch clojure.lang.ExceptionInfo e (err! "pimdir: " (ex-message e)) nil)))]
    (println (str "pimdir: watching " (:root pd) " (" (str/join ", " (:collections pd)) ")"))
    (loop [^Connection conn (open! pd)
           db-key (pstore/db-key (:root pd))
           seen nil]
      (let [key-now (pstore/db-key (:root pd))
            same? (and conn (= db-key key-now))
            ^Connection conn (if same? conn (reopen conn))
            seen (when same? seen)
            dv (when conn (try (pstore/data-version conn) (catch Exception _ nil)))
            swept (cond
                    (nil? dv) nil
                    (= dv seen) seen
                    :else (let [r (try (sweep! conn s cfg opts tally cursor-f)
                                       (catch Exception e {:ok? false :message (ex-message e)}))]
                            (when-not (:ok? r) (err! (:message r)))
                            dv))
            conn (if (and conn (nil? dv))
                   (do (try (.close conn) (catch Exception _ nil)) nil)
                   conn)]
        (if (again?)
          (do (Thread/sleep (long (:poll-ms pd)))
              (recur conn key-now swept))
          (when conn (.close conn)))))))

(defn cmd-bridge-pimdir
  "bridge pimdir [--config pimdir.edn] [--watch]
  Ingest new mail from a local pimdir store as its reader: the store is
  opened read-only and no lock is taken. Config at the store root:

    {:pimdir {:root \"/home/me/.local/share/pimdir\"
              :account \"work\"                ; leave out for a store without accounts
              :collections [\"work/INBOX\"]     ; collection ids, not display names
              :since \"2026-12-01T00:00:00Z\"}  ; mail dated before it is never read
     :process :support :default-actor \"inbound\"
     :dkim {:require true :authserv-id \"mx.example.org\"}}

  plus the other keys of `bridge email` (:from->actor, :reporter,
  :block). `:max-bytes` (25 MiB) bounds a body, `:poll-ms` (2000) the
  watch's poll, `:state-dir` moves the cursor. Without --watch it sweeps
  once and exits; with it, it sweeps again whenever the store changes."
  [{:keys [opts runner]}]
  (let [cfg-file (or (:config opts) (str (io/file (root) "pimdir.edn")))
        _ (when-not (.isFile (io/file cfg-file))
            (die (str "no pimdir config at " cfg-file
                      " (need {:pimdir {:root … :collections [ … ] :since …} :process … :default-actor …})")))
        cfg (read-edn-file (io/file cfg-file))
        _ (when-let [ps (seq (pimdir/problems cfg false))]
            (die (str "refusing " cfg-file ":\n  " (str/join "\n  " ps))))
        cfg (try (bridge/prepare-reporter cfg (root) (atom {}) runner)
                 (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        pd (pimdir/settings cfg)
        s (the-store)
        tally (atom {})
        cursor-f (cursor-file (root) pd)]
    (if (:watch opts)
      (watch! s cfg opts tally cursor-f)
      (let [conn (open! pd)
            r (try (sweep! conn s cfg opts tally cursor-f)
                   (finally (.close conn)))]
        (when-not (:ok? r) (die (:message r)))))
    (println (str "ingest complete: " (into (sorted-map) @tally)))
    (exit! 0)))
