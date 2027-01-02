;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pimdir-test
  "The pure judgements of `bridge pimdir`: body names, the version order
  of pimdir STORAGE.md §4.2 against its own vectors, the refusal of a
  store from its store_meta row, the change-feed plan and cursor, and
  the config's rules."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.pimdir :as p]))

(def ^:private good-name "v4jutopv7gq2nicajxvdnxgjjgn4wjojvxarfn6mtkj4vza7gjra")

(deftest a_body_name_is_52_lowercase_base32_characters
  (is (p/object-name? good-name))
  (is (= ["objects" "v4" good-name] (p/object-segments good-name)))
  (testing "anything else never becomes a path"
    (doseq [bad [nil "" (subs good-name 1) (str good-name "a") (str/upper-case good-name)
                 (str (subs good-name 0 51) "1") (str (subs good-name 0 51) "8")
                 (str (subs good-name 0 51) "=") (str "../" (subs good-name 3))
                 (str (subs good-name 0 50) "/a") (str (subs good-name 0 51) "\n")
                 42 :keyword]]
      (is (not (p/object-name? bad)) (pr-str bad))
      (is (nil? (p/object-segments bad)) (pr-str bad)))))

(deftest the_version_order_matches_the_spec_vectors
  (let [v (json/parse-string (slurp (io/resource "pimdir/versions.json")) true)]
    (is (= 1 (:v v)) "a vector file of a version we do not know is not read as one we do")
    (doseq [{:keys [found own order]} (:cases v)]
      (is (= (keyword order) (p/version-order found own)) (pr-str [found own])))))

(def ^:private meta-v1
  {:id 1 :format "pimdir" :format_version "storage-v1" :version 1 :read_version 1
   :produce_version 1 :store_id "0123456789abcdef0123456789abcdef" :incarnation 1
   :hash_algo "blake3" :next_change 10 :purges 0})

(deftest a_storage_v1_store_is_opened
  (is (nil? (p/judge-meta meta-v1 1))))

(deftest a_store_is_refused_for_what_its_store_meta_says
  (doseq [[why m uv reason re]
          [["another format" (assoc meta-v1 :format "maildir") 1 :pimdir/not-a-store #"not a pimdir store"]
           ["no format_version" (dissoc meta-v1 :format_version) 1 :pimdir/draft #"no format_version.*earlier"]
           ["a draft" (assoc meta-v1 :format_version "storage-draft-19") 1 :pimdir/draft #"draft.*earlier.*move its directory aside"]
           ["an unreadable marker" (assoc meta-v1 :format_version "storage-v01") 1 :pimdir/unknown-version #"storage-v01"]
           ["version against format_version" (assoc meta-v1 :version 2) 1 :pimdir/corrupt #"corrupt"]
           ["version against user_version" meta-v1 2 :pimdir/corrupt #"user_version"]
           ["a later read_version" (assoc meta-v1 :format_version "storage-v2" :version 2 :read_version 2) 2
            :pimdir/later-version #"later than this reader's storage-v1"]
           ["an unknown digest" (assoc meta-v1 :hash_algo "sha256") 1 :pimdir/unknown-hash #"sha256"]
           ["a malformed store_id" (assoc meta-v1 :store_id "xyz") 1 :pimdir/corrupt #"store_id"]
           ["no incarnation" (assoc meta-v1 :incarnation 0) 1 :pimdir/corrupt #"incarnation"]]]
    (let [r (p/judge-meta m uv)]
      (is (= reason (:reason r)) why)
      (is (re-find re (str (:message r))) why))))

(deftest a_later_store_whose_read_version_we_know_is_opened
  ;; §4.2: a released reader MUST NOT refuse a store above its version
  ;; for its user_version alone when read_version is at most its own
  (is (nil? (p/judge-meta (assoc meta-v1 :format_version "storage-v2" :version 2 :read_version 1) 2)))
  (testing "but not one whose markers disagree"
    (is (= :pimdir/corrupt (:reason (p/judge-meta (assoc meta-v1 :format_version "storage-v2" :version 3 :read_version 1) 3))))))

(def ^:private scope {:root "/s" :account "work" :collections ["work/INBOX"] :since "2026-12-01T00:00:00Z"})
(def ^:private position {:store-id "a" :incarnation 1 :stamp 40 :purges 3})
(def ^:private cursor (assoc position :scope scope :stamp 30 :read ["work/INBOX"]))

(deftest the_plan_reads_the_feed_from_the_cursor
  (is (= {:mode :delta :after 30 :known ["work/INBOX"] :new []}
         (p/plan cursor position scope ["work/INBOX"]))))

(deftest the_plan_reads_in_full_when_the_cursor_cannot_be_trusted
  (doseq [[why c] [["no cursor" nil]
                   ["not a map" [1 2]]
                   ["another scope" (assoc-in cursor [:scope :collections] ["work/Other"])]
                   ["another since" (assoc-in cursor [:scope :since] "2026-01-01T00:00:00Z")]
                   ["another store" (assoc cursor :store-id "b")]
                   ["a restore" (assoc cursor :incarnation 2)]
                   ["a stamp above the store's" (assoc cursor :stamp 41)]
                   ["no stamp" (dissoc cursor :stamp)]
                   ["no collections read" (dissoc cursor :read)]]]
    (let [pl (p/plan c position scope ["work/INBOX"])]
      (is (= :full (:mode pl)) why)
      (is (= ["work/INBOX"] (:new pl)) why))))

(deftest a_collection_new_to_the_cursor_is_read_from_since
  (let [s (assoc scope :collections ["s/*"])
        c (assoc cursor :scope s :read ["s/acme" "s/beta"])
        pl (p/plan c position s ["s/acme" "s/beta" "s/zed"])]
    (is (= :delta (:mode pl)))
    (is (= ["s/acme" "s/beta"] (:known pl)) "folders the cursor read keep their stamp")
    (is (= ["s/zed"] (:new pl)) "a folder the pattern matched for the first time starts over"))
  (testing "a folder that stopped resolving is neither known nor new"
    (let [pl (p/plan (assoc cursor :read ["work/INBOX" "work/Gone"]) position scope ["work/INBOX"])]
      (is (= ["work/INBOX"] (:known pl)))
      (is (= [] (:new pl))))))

(deftest purges_are_reported_and_ask_for_no_full_read
  (is (= 2 (:purged (p/plan (assoc cursor :purges 1) position scope ["work/INBOX"]))))
  (is (not (contains? (p/plan cursor position scope ["work/INBOX"]) :purged)) "unchanged purges report nothing"))

(deftest the_cursor_moves_to_the_sweeps_position
  (is (= (assoc position :scope scope :read ["work/INBOX"])
         (p/next-cursor {:mode :delta :after 30 :known ["work/INBOX"] :new []} position scope [])))
  (is (= (assoc position :scope scope :read ["a" "b"])
         (p/next-cursor {:mode :full :known [] :new ["b" "a"]} position scope []))))

(deftest an_error_holds_the_cursor_below_the_first_failed_item
  (is (= 32 (:stamp (p/next-cursor {:mode :delta :after 30 :known ["k"] :new []} position scope
                                   [{:collection "k" :changed 35} {:collection "k" :changed 33}]))))
  (testing "an error in a new collection leaves it unread and the stamp where it is"
    (let [c (p/next-cursor {:mode :delta :after 30 :known ["k"] :new ["n" "m"]} position scope
                           [{:collection "n" :changed 12}])]
      (is (= 40 (:stamp c)))
      (is (= ["k" "m"] (:read c)))))
  (testing "a full read that failed reads the failed collection in full again"
    (let [c (p/next-cursor {:mode :full :known [] :new ["a" "b"]} position scope [{:collection "a" :changed 33}])]
      (is (= ["b"] (:read c)))
      (is (= 40 (:stamp c))))))

(deftest a_pattern_resolves_to_the_accounts_mail_folders_under_its_prefix
  (let [rows [{:id "s/acme" :kind "message/rfc822"}
              {:id "s/beta" :kind "message/rfc822"}
              {:id "s/contacts" :kind "text/vcard"}
              {:id "sx/other" :kind "message/rfc822"}
              {:id "work/INBOX" :kind "message/rfc822"}]]
    (is (= {:ids ["s/acme" "s/beta"] :unmatched []} (p/resolve-collections ["s/*"] rows))
        "a non-mail folder under the prefix is left out, and the prefix is literal")
    (is (= {:ids ["s/acme" "s/beta" "work/INBOX"] :unmatched []}
           (p/resolve-collections ["work/INBOX" "s/*"] rows)))
    (is (= {:ids ["work/INBOX"] :unmatched ["none/*"]}
           (p/resolve-collections ["work/INBOX" "none/*"] rows))
        "a pattern matching nothing is reported, not refused")
    (is (= {:ids ["s/acme"] :unmatched []} (p/resolve-collections ["s/*" "s/acme"] [{:id "s/acme" :kind "message/rfc822"}]))
        "an id named twice, once by a pattern, is read once")
    (is (= {:ids [] :unmatched ["s/*"]} (p/resolve-collections ["s/*"] [])))
    (is (= ["work/INBOX"] (p/explicit-ids ["s/*" "work/INBOX"])))))

(def ^:private config
  {:pimdir {:root "/home/me/.local/share/pimdir" :account "work"
            :collections ["work/INBOX"] :since "2026-12-01T00:00:00Z"}
   :process :support :default-actor "inbound"})

(deftest a_complete_config_has_no_problems
  (is (= [] (p/problems config false)))
  (is (= [] (p/problems (assoc config :max-date-age "PT2H") false)))
  (is (= [] (p/problems (assoc-in config [:pimdir :collections] ["work/INBOX" "suppliers/*" "*"]) false)))
  (is (= [] (p/problems (assoc config :dkim {:require true :authserv-id "mx.example.org"}) true))))

(deftest a_config_is_refused_for_each_rule
  (doseq [[why cfg strict? re]
          [["no :pimdir" (dissoc config :pimdir) false #":pimdir must be a map"]
           ["an unknown top key" (assoc config :imap {}) false #"unknown key.*:imap"]
           ["an unknown :pimdir key" (assoc-in config [:pimdir :lock] true) false #":pimdir has unknown key.*:lock"]
           ["a relative root" (assoc-in config [:pimdir :root] "pimdir") false #"absolute path"]
           ["a blank account" (assoc-in config [:pimdir :account] "") false #":account"]
           ["no collections" (assoc-in config [:pimdir :collections] []) false #":collections"]
           ["a collection list" (assoc-in config [:pimdir :collections] '("x")) false #":collections"]
           ["a collection named twice" (assoc-in config [:pimdir :collections] ["a" "a"]) false #"twice"]
           ["a star inside an entry" (assoc-in config [:pimdir :collections] ["s/*/x"]) false #"only as their last"]
           ["two stars" (assoc-in config [:pimdir :collections] ["s/**"]) false #"only as their last"]
           ["no since" (update config :pimdir dissoc :since) false #":since"]
           ["a zoned since" (assoc-in config [:pimdir :since] "2026-12-01T00:00:00+01:00") false #":since"]
           ["an impossible since" (assoc-in config [:pimdir :since] "2026-13-01T00:00:00Z") false #":since"]
           ["a huge max-bytes" (assoc-in config [:pimdir :max-bytes] (* 512 1024 1024)) false #":max-bytes"]
           ["a zero max-bytes" (assoc-in config [:pimdir :max-bytes] 0) false #":max-bytes"]
           ["a frantic poll" (assoc-in config [:pimdir :poll-ms] 10) false #":poll-ms"]
           ["no process" (dissoc config :process) false #":process"]
           ["strict without dkim" config true #":dkim"]
           ["strict without a default actor" (-> config (dissoc :default-actor)
                                                 (assoc :dkim {:require true :authserv-id "mx.example.org"})) true #":default-actor"]]]
    (is (some #(re-find re %) (p/problems cfg strict?)) why)))

(deftest since_must_be_utc_at_seconds
  (is (some? (p/since-instant "2026-12-01T00:00:00Z")))
  (doseq [bad ["2026-12-01" "2026-12-01T00:00:00.000Z" "2026-12-01T00:00:00+00:00" nil 7]]
    (is (nil? (p/since-instant bad)) (pr-str bad))))
