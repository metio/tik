;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.bridge-pimdir-test
  "`tik bridge pimdir` end to end against synthetic pimdir stores: the
  change feed followed from a cursor, a full read on every reset the
  spec names, idempotent and effect-free re-reads, the shared ingest's
  routing, DKIM gate and loop guards, and every body problem skipped
  with the sweep going on."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.bridge]
            [tik.bridge-pimdir :as bp]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.harness :as h]
            [tik.pimdir-fixture :as fx]
            [tik.pimdir-store :as ps]
            [tik.store.protocol :as store])
  (:import (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)))

(def ^:private ar "mx.example; dkim=pass header.d=customer.example")

(defn- mail
  "A raw message from named parts; nil parts are left out."
  [{:keys [from subject id xtik auth headers body] :or {from "alice@customer.example"}}]
  (str/join "\r\n"
            (concat
             (when auth [(str "Authentication-Results: " ar)])
             [(str "From: " from)]
             (when subject [(str "Subject: " subject)])
             (when id [(str "Message-ID: <" id ">")])
             (when xtik [(str "X-Tik-Ticket: " xtik)])
             headers
             ["Date: Wed, 02 Dec 2026 10:00:00 +0000" "" (or body "Please help.")])))

(defn- env
  "A tik store, a pimdir store with the mail collection work/INBOX, a
  state directory and a written config; `cfg` merges over the config."
  ([] (env {}))
  ([cfg]
   (let [{:keys [root store]} (h/temp-store!)
         pdir (fx/create-store!)
         state (h/temp-dir! "pimdir-state")
         config (merge-with merge
                            {:pimdir {:root (str pdir) :account "work" :collections ["work/INBOX"]
                                      :since "2026-12-01T00:00:00Z" :state-dir (str state)}}
                            (merge {:process :track :default-actor "inbound"} cfg))
         cfile (io/file root "pimdir.edn")]
     (fx/add-collection! pdir "work/INBOX" {:account "work"})
     (spit cfile (pr-str config))
     {:root root :store store :pdir pdir :state state :cfile cfile :config config})))

(defn- file!
  "File the mail `m` in work/INBOX of the env's pimdir store, dated in scope."
  [{:keys [pdir]} link-id m & [opts]]
  (fx/add-mail! pdir "work/INBOX" link-id (mail m) (merge {:date "2026-12-02T10:00:00Z"} opts)))

(defn- sweep
  "Run `tik bridge pimdir` on the env's config with `args`."
  [{:keys [root cfile]} & args]
  (h/with-cli-root root #(cli/run-argv (into ["bridge" "pimdir" "--config" (str cfile)] args))))

(defn- event-count
  "Every event the tik store holds."
  [store]
  (reduce + 0 (map #(count (store/events store %)) (store/ticket-ids store))))

(defn- cursor-of
  "The cursor the env's config left, or nil."
  [{:keys [root config]}]
  (let [f (bp/cursor-file root (:pimdir config))]
    (when (.isFile f) (read-string (slurp f)))))

(deftest a_first_sweep_ingests_and_a_second_reads_only_whats_new
  (let [e (env)]
    (file! e "one@x" {:subject "one" :id "one@x"})
    (file! e "two@x" {:subject "two" :id "two@x"})
    (let [r (sweep e)]
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:out r) "full sweep (no cursor), 2 item(s)"))
      (is (= 2 (count (store/ticket-ids (:store e))))))
    (is (= (fx/last-stamp (:pdir e)) (:stamp (cursor-of e))) "the cursor holds the last stamp drawn")
    (let [n (event-count (:store e))
          r (sweep e)]
      (is (str/includes? (:out r) "delta sweep, 0 item(s)"))
      (is (= n (event-count (:store e))) "an unchanged store writes nothing"))
    (file! e "three@x" {:subject "three" :id "three@x"})
    (let [r (sweep e)]
      (is (str/includes? (:out r) "delta sweep, 1 item(s)"))
      (is (= 3 (count (store/ticket-ids (:store e))))))))

(deftest a_lost_cursor_reads_in_full_and_writes_nothing_twice
  (let [e (env)]
    (file! e "one@x" {:subject "one" :id "one@x" :body "please\ntik> sev=high"})
    (sweep e)
    (let [n (event-count (:store e))]
      (.delete (bp/cursor-file (:root e) (:pimdir (:config e))))
      (let [r (sweep e)]
        (is (str/includes? (:out r) "full sweep (no cursor), 1 item(s)"))
        (is (str/includes? (:out r) ":dup 1"))
        (is (= n (event-count (:store e)))
            "nothing is written again, so no derivation moves and no effect fires")))))

(deftest a_flag_change_reads_the_item_again_as_a_duplicate
  (let [e (env)
        {:keys [seq]} (file! e "one@x" {:subject "one" :id "one@x"})]
    (sweep e)
    (let [n (event-count (:store e))]
      (fx/exec! (:pdir e) "UPDATE items SET flags_known = 1, marks = 1 WHERE seq = ?" seq)
      (let [r (sweep e)]
        (is (str/includes? (:out r) "delta sweep, 1 item(s)"))
        (is (= n (event-count (:store e))))))))

(deftest every_reset_of_the_feed_reads_in_full
  (testing "another incarnation (a restore)"
    (let [e (env)]
      (file! e "one@x" {:subject "one" :id "one@x"})
      (sweep e)
      ;; an owner restoring a backup raises the incarnation (§8)
      (fx/exec! (:pdir e) "UPDATE store_meta SET incarnation = incarnation + 7 WHERE id = 1")
      (is (str/includes? (:out (sweep e)) "full sweep (another incarnation"))))
  (testing "another store_id (the store was replaced)"
    (let [e (env)]
      (file! e "one@x" {:subject "one" :id "one@x"})
      (sweep e)
      (doseq [^java.io.File f (.listFiles (io/file (:pdir e))) :when (str/starts-with? (.getName f) "pimdir.db")]
        (.delete f))
      (fx/create-store! (:pdir e) {:store-id "fedcba9876543210fedcba9876543210"})
      (fx/add-collection! (:pdir e) "work/INBOX" {:account "work"})
      (file! e "one@x" {:subject "one" :id "one@x"})
      (let [r (sweep e)]
        (is (str/includes? (:out r) "full sweep (another store_id)"))
        (is (str/includes? (:out r) ":dup 1") "the same mail in the new store is already on record"))))
  (testing "a cursor stamp above the store's"
    (let [e (env)]
      (file! e "one@x" {:subject "one" :id "one@x"})
      (sweep e)
      (let [f (bp/cursor-file (:root e) (:pimdir (:config e)))]
        (spit f (pr-str (update (read-string (slurp f)) :stamp + 1000))))
      (is (str/includes? (:out (sweep e)) "full sweep (the cursor's stamp is above the store's)"))))
  (testing "another scope"
    (let [e (env)]
      (file! e "one@x" {:subject "one" :id "one@x"})
      (sweep e)
      (spit (:cfile e) (pr-str (assoc-in (:config e) [:pimdir :since] "2026-11-01T00:00:00Z")))
      (is (str/includes? (:out (sweep e)) "full sweep (the config's scope changed)")))))

(deftest a_purge_is_reported_and_its_ticket_kept
  (let [e (env)]
    (file! e "one@x" {:subject "one" :id "one@x"})
    (file! e "two@x" {:subject "two" :id "two@x"})
    (sweep e)
    (fx/exec! (:pdir e) "DELETE FROM items WHERE link_id = 'one@x'")
    (let [r (sweep e)]
      (is (str/includes? (:out r) "delta sweep, 0 item(s)"))
      (is (str/includes? (:out r) "1 purge(s)"))
      (is (= 2 (count (store/ticket-ids (:store e)))) "ingested mail stays on its ticket"))
    (is (not (str/includes? (:out (sweep e)) "purge")) "a purge is reported once")))

(deftest mail_before_since_is_never_read
  (let [e (env)]
    (file! e "old@x" {:subject "old" :id "old@x"} {:date "2026-11-30T23:59:59Z"})
    (file! e "new@x" {:subject "new" :id "new@x"} {:date "2026-12-01T00:00:00Z"})
    (file! e "undated@x" {:subject "undated" :id "undated@x"} {:date nil})
    (sweep e)
    (is (= 2 (count (store/ticket-ids (:store e)))) "the floor is inclusive and undated mail is in scope")))

(deftest a_tombstone_or_a_body_not_yet_fetched_waits
  (let [e (env)
        {:keys [hash]} (file! e "meta@x" {:subject "meta" :id "meta@x"} {:meta-only true})]
    (file! e "gone@x" {:subject "gone" :id "gone@x"})
    (fx/exec! (:pdir e) "UPDATE items SET deleted = 1 WHERE link_id = 'gone@x'")
    (sweep e)
    (is (zero? (count (store/ticket-ids (:store e)))))
    (fx/hydrate! (:pdir e) "work/INBOX" "meta@x" hash)
    (is (str/includes? (:out (sweep e)) "delta sweep, 1 item(s)") "the body arriving stamps the item")
    (is (= 1 (count (store/ticket-ids (:store e)))))))

(deftest a_reply_reaches_its_ticket_by_x_tik_ticket
  (let [e (env)]
    (file! e "one@x" {:subject "help" :id "one@x"})
    (sweep e)
    (let [[id] (store/ticket-ids (:store e))]
      (file! e "two@x" {:subject "more" :id "two@x" :xtik (str id) :body "update\ntik> sev=low"})
      (let [r (sweep e)]
        (is (str/includes? (:out r) (str "comment -> " (subs (str id) 0 8))) (:out r))
        (is (= [id] (vec (store/ticket-ids (:store e)))) "no second ticket")))))

(deftest the_dkim_gate_applies
  (testing "on: an unauthenticated sender is skipped, an authenticated one ingested"
    (let [e (env {:dkim {:require true :authserv-id "mx.example"}})]
      (file! e "forged@x" {:subject "forged" :id "forged@x"})
      (file! e "real@x" {:subject "real" :id "real@x" :auth true})
      (let [r (sweep e)]
        (is (zero? (:exit r)))
        (is (str/includes? (:err r) "skip uid work/INBOX#1"))
        (is (= 1 (count (store/ticket-ids (:store e)))))
        (is (= (fx/last-stamp (:pdir e)) (:stamp (cursor-of e)))
            "a refusal is final and moves the cursor past it"))))
  (testing "off: both are ingested"
    (let [e (env)]
      (file! e "forged@x" {:subject "forged" :id "forged@x"})
      (file! e "real@x" {:subject "real" :id "real@x" :auth true})
      (sweep e)
      (is (= 2 (count (store/ticket-ids (:store e))))))))

(deftest auto_replies_and_our_own_mail_start_nothing
  (let [e (env)]
    (file! e "auto@x" {:subject "Out of office" :id "auto@x"
                       :headers ["Auto-Submitted: auto-replied"] :body "away\ntik> sev=high"})
    (file! e "own@x" {:subject "ours" :id "tik.12af5062-fe68-44e2-9727-da6e33cbee52.received@tik.local"})
    (let [r (sweep e)]
      (is (str/includes? (:out r) "recorded auto-reply"))
      (is (str/includes? (:out r) "dropped our own mail (loop guard)"))
      (is (str/includes? (:out r) ":auto 1"))
      (is (str/includes? (:out r) ":own 1"))
      (is (= 1 (count (store/ticket-ids (:store e)))) "only the auto-reply is recorded, for a human")
      (let [[id] (store/ticket-ids (:store e))
            facts (h/with-cli-root (:root e) #(:facts (:state (core/ticket-ctx (:store e) id))))]
        (is (not (contains? facts :sev)) "an auto-reply's tik> lines set no fact")))))

(deftest a_bad_body_is_skipped_and_the_sweep_goes_on
  (testing "a digest mismatch"
    (let [e (env)
          {:keys [hash]} (file! e "bad@x" {:subject "bad" :id "bad@x"})]
      (file! e "good@x" {:subject "good" :id "good@x"})
      (spit (ps/body-file (:pdir e) hash) "tampered")
      (let [r (sweep e)]
        (is (zero? (:exit r)))
        (is (str/includes? (:err r) "does not hash to its name"))
        (is (str/includes? (:out r) ":body-mismatch 1"))
        (is (= 1 (count (store/ticket-ids (:store e)))))
        (is (= (fx/last-stamp (:pdir e)) (:stamp (cursor-of e)))
            "a missing body waits for the owner to fetch it again, which stamps the item"))))
  (testing "a body that is a link"
    (let [e (env)
          {:keys [hash]} (file! e "link@x" {:subject "link" :id "link@x"})
          f (.toPath (ps/body-file (:pdir e) hash))
          target (h/temp-file! "elsewhere" ".eml")]
      (spit target (mail {:subject "link" :id "link@x"}))
      (Files/delete f)
      (Files/createSymbolicLink f (.toPath target) (make-array FileAttribute 0))
      (let [r (sweep e)]
        (is (str/includes? (:out r) ":body-refused 1"))
        (is (zero? (count (store/ticket-ids (:store e))))))))
  (testing "a body above :max-bytes"
    (let [e (env {:pimdir {:max-bytes 200}})]
      (file! e "big@x" {:subject "big" :id "big@x" :body (str/join (repeat 400 "x"))})
      (file! e "small@x" {:subject "s" :id "s@x" :from "a@b.c" :body "."})
      (let [r (sweep e)]
        (is (str/includes? (:out r) ":body-too-large 1"))
        (is (str/includes? (:err r) "above :max-bytes 200"))
        (is (= 1 (count (store/ticket-ids (:store e)))) "the small mail is ingested"))))
  (testing "a missing body"
    (let [e (env)
          {:keys [hash]} (file! e "gone@x" {:subject "gone" :id "gone@x"})]
      (.delete (ps/body-file (:pdir e) hash))
      (is (str/includes? (:out (sweep e)) ":body-missing 1")))))

(deftest an_ingest_error_is_read_again_next_sweep
  (let [e (env)
        ingest tik.bridge/ingest-message!
        fail? (atom true)]
    (file! e "one@x" {:subject "one" :id "one@x"})
    (sweep e)
    (let [{:keys [changed]} (file! e "two@x" {:subject "two" :id "two@x"})]
      (file! e "three@x" {:subject "three" :id "three@x"})
      (with-redefs [tik.bridge/ingest-message!
                    (fn [s cfg raw opts]
                      (if (and @fail? (str/includes? raw "Subject: two"))
                        (throw (RuntimeException. "disk full"))
                        (ingest s cfg raw opts)))]
        (let [r (sweep e)]
          (is (str/includes? (:err r) "error uid work/INBOX#2: disk full"))
          (is (str/includes? (:out r) "1 error(s), read again next sweep"))
          (is (= (dec (long changed)) (:stamp (cursor-of e))) "the cursor stays below the failed item"))
        (reset! fail? false)
        (let [r (sweep e)]
          (is (str/includes? (:out r) "delta sweep, 2 item(s)") "the failed item and the one after it")
          (is (= 3 (count (store/ticket-ids (:store e)))))
          (is (= (fx/last-stamp (:pdir e)) (:stamp (cursor-of e)))))))))

(deftest a_refused_store_is_named_and_moves_no_cursor
  (doseq [[why meta re] [["a draft" {:format-version "storage-draft-19"} #"names a draft"]
                         ["a later read_version" {:format-version "storage-v2" :version 2 :user-version 2 :read-version 2}
                          #"needs a later tik"]]]
    (let [{:keys [root cfile] :as e} (env)
          pdir (:pdir e)]
      (doseq [^java.io.File f (.listFiles (io/file pdir)) :when (str/starts-with? (.getName f) "pimdir.db")] (.delete f))
      (fx/create-store! pdir meta)
      (fx/add-collection! pdir "work/INBOX" {:account "work"})
      (let [r (h/with-cli-root root #(cli/run-argv ["bridge" "pimdir" "--config" (str cfile)]))]
        (is (= 1 (:exit r)) why)
        (is (re-find re (:err r)) why)
        (is (nil? (cursor-of e)) why)))))

(deftest a_wrong_collection_stops_the_sweep
  (let [e (env)]
    (spit (:cfile e) (pr-str (assoc-in (:config e) [:pimdir :collections] ["work/Gone"])))
    (let [r (sweep e)]
      (is (= 1 (:exit r)))
      (is (str/includes? (:err r) "\"work/Gone\" is not in the store")))))

(deftest a_bad_config_is_refused_before_the_store_is_opened
  (let [e (env)]
    (spit (:cfile e) (pr-str (update (:config e) :pimdir dissoc :since)))
    (let [r (sweep e)]
      (is (= 1 (:exit r)))
      (is (str/includes? (:err r) ":since")))))

(deftest a_shared_store_is_refused
  (let [e (env)]
    (fx/chmod! (io/file (:pdir e) "pimdir.db") "rw-rw-r--")
    (let [r (sweep e)]
      (is (= 1 (:exit r)))
      (is (str/includes? (:err r) "readable or writable by other users")))))

(deftest the_sweep_never_writes_into_the_pimdir_store
  (let [e (env)
        _ (file! e "one@x" {:subject "one" :id "one@x"})
        snapshot (fn [] (into (sorted-map)
                              (for [^java.io.File f (file-seq (io/file (:pdir e)))
                                    :when (and (.isFile f) (not (str/starts-with? (.getName f) "pimdir.db")))]
                                [(str f) (.lastModified f)])))
        before (snapshot)
        meta-before (fx/query (:pdir e) "SELECT next_change || '/' || purges || '/' || incarnation FROM store_meta")]
    (sweep e)
    (sweep e)
    (is (= before (snapshot)) "no blob, lock or file of ours appears or changes")
    (is (= meta-before (fx/query (:pdir e) "SELECT next_change || '/' || purges || '/' || incarnation FROM store_meta")))))

(deftest watch_sweeps_again_when_the_store_changes
  (let [e (env {:pimdir {:poll-ms 250}})]
    (file! e "one@x" {:subject "one" :id "one@x"})
    (let [done (future
                 (binding [bp/*watch-cycles* 60]
                   (sweep e "--watch")))]
      (loop [i 0]
        (when (and (< i 80) (< (count (store/ticket-ids (:store e))) 1))
          (Thread/sleep 100) (recur (inc i))))
      (is (= 1 (count (store/ticket-ids (:store e)))) "the first sweep ran")
      (file! e "two@x" {:subject "two" :id "two@x"})
      (loop [i 0]
        (when (and (< i 100) (< (count (store/ticket-ids (:store e))) 2))
          (Thread/sleep 100) (recur (inc i))))
      (is (= 2 (count (store/ticket-ids (:store e)))) "a commit by another connection woke the watch")
      (let [r (deref done 30000 nil)]
        (is (some? r) "the watch returns after its cycles")
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) "watching"))))))

(defn- supplier-env
  "An env whose config reads the folders of account suppliers under the
  pattern suppliers/*, with suppliers/INBOX present."
  []
  (let [e (env {:pimdir {:account "suppliers" :collections ["suppliers/*"]}})]
    (fx/add-collection! (:pdir e) "suppliers/INBOX" {:account "suppliers"})
    e))

(defn- file-in!
  "File the mail `m` in `collection` of the env's pimdir store, dated in scope."
  [{:keys [pdir]} collection link-id m & [opts]]
  (fx/add-mail! pdir collection link-id (mail m) (merge {:date "2026-12-02T10:00:00Z"} opts)))

(deftest a_folder_appearing_between_sweeps_is_read_from_since
  (let [e (supplier-env)]
    (file-in! e "suppliers/INBOX" "i@x" {:subject "inbox" :id "i@x"})
    (let [r (sweep e)]
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:out r) "full sweep (no cursor), 1 item(s)")))
    (is (= ["suppliers/INBOX"] (:read (cursor-of e))))
    ;; the mail server files suppliers+acme@ into a folder it creates;
    ;; mail older than the folder's arrival in the store is still in scope
    (fx/add-collection! (:pdir e) "suppliers/acme" {:account "suppliers"})
    (file-in! e "suppliers/acme" "a@x" {:subject "acme" :id "a@x"} {:date "2026-12-01T00:00:00Z"})
    (file-in! e "suppliers/INBOX" "j@x" {:subject "inbox two" :id "j@x"})
    (let [r (sweep e)]
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:out r) "reading suppliers/acme from :since"))
      (is (str/includes? (:out r) "delta sweep, 2 item(s)") "the known folder reads only what is new")
      (is (= 3 (count (store/ticket-ids (:store e))))))
    (is (= ["suppliers/INBOX" "suppliers/acme"] (:read (cursor-of e))))
    (let [n (event-count (:store e))
          r (sweep e)]
      (is (str/includes? (:out r) "delta sweep, 0 item(s)"))
      (is (not (str/includes? (:out r) "from :since")))
      (is (= n (event-count (:store e)))))))

(deftest a_pattern_never_reads_another_accounts_folder_or_a_non_mail_one
  (let [e (supplier-env)]
    (fx/add-collection! (:pdir e) "suppliers/rogue" {:account "other"})
    (fx/add-collection! (:pdir e) "suppliers/cards" {:account "suppliers" :kind "text/vcard"})
    (file-in! e "suppliers/rogue" "r@x" {:subject "rogue" :id "r@x"})
    (fx/add-mail! (:pdir e) "suppliers/cards" "c@x" "BEGIN:VCARD\r\nEND:VCARD\r\n" {})
    (file-in! e "suppliers/INBOX" "i@x" {:subject "inbox" :id "i@x"})
    (let [r (sweep e)]
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:out r) "1 item(s)"))
      (is (= 1 (count (store/ticket-ids (:store e))))))
    (is (= ["suppliers/INBOX"] (:read (cursor-of e))))))

(deftest a_pattern_matching_nothing_is_reported_and_the_sweep_goes_on
  (let [e (env {:pimdir {:collections ["work/INBOX" "work/suppliers-*"]}})]
    (file! e "one@x" {:subject "one" :id "one@x"})
    (let [r (sweep e)]
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:err r) "\"work/suppliers-*\" matches no mail collection of account \"work\""))
      (is (= 1 (count (store/ticket-ids (:store e))))))
    (testing "an explicit id that does not exist stays an error"
      (spit (:cfile e) (pr-str (assoc-in (:config e) [:pimdir :collections] ["work/Gone" "work/*"])))
      (let [r (sweep e)]
        (is (not (zero? (:exit r))))
        (is (str/includes? (str (:out r) (:err r)) "\"work/Gone\" is not in the store"))))))

(deftest an_error_in_a_new_folder_reads_that_folder_again
  (let [e (supplier-env)]
    (sweep e)
    (fx/add-collection! (:pdir e) "suppliers/acme" {:account "suppliers"})
    (file-in! e "suppliers/acme" "a@x" {:subject "acme" :id "a@x"})
    (with-redefs [tik.bridge/ingest-message! (fn [& _] (throw (RuntimeException. "disk full")))]
      (let [r (sweep e)]
        (is (str/includes? (:out r) "1 error(s), read again next sweep"))))
    (is (= ["suppliers/INBOX"] (:read (cursor-of e))) "the failed folder is left out of the cursor")
    (let [r (sweep e)]
      (is (str/includes? (:out r) "reading suppliers/acme from :since"))
      (is (= 1 (count (store/ticket-ids (:store e))))))))
