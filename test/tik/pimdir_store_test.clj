;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pimdir-store-test
  "The pimdir reader's I/O against synthetic stores: BLAKE3 names
  against the spec's vectors, a body read only after its name, its path
  and its digest check out, the store refused for its modes, the
  connection unable to write, and no lock file or file of ours created
  under the store."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.pimdir :as p]
            [tik.pimdir-fixture :as fx]
            [tik.pimdir-store :as ps])
  (:import (java.nio.file Files LinkOption)
           (java.nio.file.attribute FileAttribute)))

(defn- hex->bytes
  "The bytes the hex string `h` spells."
  ^bytes [^String h]
  (byte-array (map #(unchecked-byte (Integer/parseInt (str/join %) 16)) (partition 2 h))))

(defn- body-of
  "A vector object's body: its hex, or its pattern `byte i is (i mod 251)`."
  ^bytes [{:keys [body_hex body_len body_pattern]}]
  (if body_pattern
    (do (is (= "byte i is (i mod 251)" body_pattern))
        (byte-array (map #(unchecked-byte (mod % 251)) (range body_len))))
    (hex->bytes body_hex)))

(deftest the_vendored_spec_files_are_the_tagged_ones
  ;; storage-v1.0.0 of github.com/pimalaya/pimdir (§16 asks a vendor to
  ;; record the digests and check them)
  (doseq [[f digest] {"pimdir/0001_init.sql" "701f941c1aa8ae93848cadae236866207a307336e07852c5c0a0dfedfbb45ef8"
                      "pimdir/objects.json" "b901f40b9612c0e3244a72cc8aaaae1ae10e506c5e48a108d8dc2638ff6efcdd"
                      "pimdir/versions.json" "a931b8b8cacc7665a211ef644e07956531ac85ff26b6e6e2d09dcf9d722c3376"}]
    (with-open [in (io/input-stream (io/resource f))]
      (is (= digest (format "%064x" (BigInteger. 1 (.digest (java.security.MessageDigest/getInstance "SHA-256") (.readAllBytes in))))) f))))

(deftest blake3_names_match_the_spec_vectors
  (let [v (json/parse-string (slurp (io/resource "pimdir/objects.json")) true)]
    (is (= 2 (:v v)))
    (doseq [o (:objects v)
            :let [body (body-of o)]]
      (is (= (:body_len o) (alength body)) (:label o))
      (is (= (get-in o [:blake3 :name]) (ps/blake3-name body)) (:label o))
      (is (= (get-in o [:blake3 :path]) (str (apply io/file (p/object-segments (ps/blake3-name body)))))
          (:label o)))))

(defn- store-with-body
  "A store holding `body` under its name; returns [dir name]."
  [^String body]
  (let [dir (fx/create-store!)]
    [dir (fx/write-blob! dir (fx/bytes-of body))]))

(deftest a_body_is_read_when_it_hashes_to_its_name
  (let [[dir name] (store-with-body "Subject: hi\r\n\r\nbody")]
    (is (= "Subject: hi\r\n\r\nbody" (String. ^bytes (:bytes (ps/read-body dir name 20 1000)) "ISO-8859-1")))))

(deftest a_body_that_fails_its_name_is_missing_and_left_in_place
  (let [[dir name] (store-with-body "original")
        f (ps/body-file dir name)]
    (spit f "tampered")
    (is (= :mismatch (:problem (ps/read-body dir name 8 1000))))
    (is (= "tampered" (slurp f)) "a reader moves nothing into quarantine")
    (is (not (.exists (io/file dir "quarantine"))))))

(deftest a_missing_body_is_reported
  (let [dir (fx/create-store!)]
    (is (= :missing (:problem (ps/read-body dir (ps/blake3-name (byte-array 1)) 1 1000))))))

(deftest a_malformed_name_never_becomes_a_path
  (let [dir (fx/create-store!)]
    (doseq [bad ["../../../../etc/passwd" "v4" (str/join (repeat 52 "A")) nil
                 (str (str/join (repeat 51 "a")) "/")]]
      (is (= :refused (:problem (ps/read-body dir bad 1 1000))) (pr-str bad)))))

(deftest a_linked_body_shard_or_objects_dir_is_refused
  (testing "the body is a link"
    (let [[dir name] (store-with-body "real")
          f (.toPath (ps/body-file dir name))
          elsewhere (fx/write-blob! (fx/create-store!) (fx/bytes-of "real"))]
      (Files/delete f)
      (Files/createSymbolicLink f (.toPath (ps/body-file (fx/create-store!) elsewhere)) (make-array FileAttribute 0))
      (is (= :refused (:problem (ps/read-body dir name 4 1000))))))
  (testing "the shard directory is a link"
    (let [[dir name] (store-with-body "real")
          shard (.toPath (.getParentFile (ps/body-file dir name)))
          other (fx/create-store!)
          _ (fx/write-blob! other (fx/bytes-of "real"))
          target (.toPath (.getParentFile (ps/body-file other name)))]
      (doseq [^java.io.File c (.listFiles (.toFile shard))] (.delete c))
      (Files/delete shard)
      (Files/createSymbolicLink shard target (make-array FileAttribute 0))
      (is (= :refused (:problem (ps/read-body dir name 4 1000))))))
  (testing "objects/ is a link"
    (let [[dir name] (store-with-body "real")
          other (fx/create-store!)
          _ (fx/write-blob! other (fx/bytes-of "real"))
          objects (.toPath (io/file dir "objects"))]
      (fx/exec! dir "SELECT 1")
      (doseq [^java.io.File d (.listFiles (.toFile objects))]
        (doseq [^java.io.File c (.listFiles d)] (.delete c))
        (.delete d))
      (Files/delete objects)
      (Files/createSymbolicLink objects (.toPath (io/file other "objects")) (make-array FileAttribute 0))
      (is (= :refused (:problem (ps/read-body dir name 4 1000)))))))

(deftest a_body_above_the_bound_is_never_read
  (let [[dir name] (store-with-body "0123456789")]
    (is (= :too-large (:problem (ps/read-body dir name 10 9))) "the file is larger")
    (is (= :too-large (:problem (ps/read-body dir name 99 50))) "the row states more than the bound, the file less")
    (is (some? (:bytes (ps/read-body dir name 10 10))) "exactly the bound is read")))

(deftest a_store_others_can_read_is_refused
  (testing "pimdir.db"
    (let [dir (fx/create-store!)]
      (fx/chmod! (io/file dir "pimdir.db") "rw-r--r--")
      (is (re-find #"pimdir.db is readable" (str (ps/open-problem dir))))))
  (testing "the directory"
    (let [dir (fx/create-store!)]
      (fx/chmod! dir "rwxr-x---")
      (is (re-find #"directory is readable" (str (ps/open-problem dir))))))
  (testing "no store at all"
    (is (re-find #"pimdir.db is missing" (str (ps/open-problem (fx/temp-store-dir)))))
    (is (re-find #"not a directory" (str (ps/open-problem "/nonexistent/pimdir")))))
  (testing "a private store opens"
    (is (nil? (ps/open-problem (fx/create-store!))))))

(deftest the_connection_cannot_write
  (let [dir (fx/create-store!)]
    (with-open [c (ps/open dir)
                st (.createStatement c)]
      (is (thrown? java.sql.SQLException (.executeUpdate st "UPDATE store_meta SET purges = 99"))))
    (is (zero? (fx/query dir "SELECT purges FROM store_meta")))))

(defn- full-plan
  "A plan reading every resolved collection from the start."
  [_meta ids]
  {:mode :full :known [] :new ids})

(defn- delta-plan
  "A plan reading every resolved collection above `after`."
  [after]
  (fn [_meta ids] {:mode :delta :after after :known ids :new []}))

(deftest reading_takes_no_lock_and_writes_no_file_of_ours
  (let [dir (fx/create-store!)
        _ (fx/add-collection! dir "INBOX")
        _ (fx/add-mail! dir "INBOX" "a@x" "Subject: a\r\n\r\nx" {:date "2026-12-02T00:00:00Z"})
        names #(set (.list (io/file dir)))
        before (names)]
    (with-open [c (ps/open dir)]
      (let [snap (ps/snapshot c {:collections ["INBOX"] :since "2026-01-01T00:00:00Z"}
                              p/judge-meta p/resolve-collections full-plan)]
        (is (= 1 (count (:items snap))))))
    (is (not (Files/exists (.toPath (io/file dir "owner.lock")) (make-array LinkOption 0))))
    (is (not (Files/exists (.toPath (io/file dir "objects.lock")) (make-array LinkOption 0))))
    (is (empty? (remove #{"pimdir.db-wal" "pimdir.db-shm"} (remove before (names))))
        "nothing but SQLite's own WAL files appears beside the database")))

(deftest the_snapshot_lists_live_mail_with_a_body_since_the_floor
  (let [dir (fx/create-store!)]
    (fx/add-collection! dir "work/INBOX" {:account "work"})
    (fx/add-collection! dir "work/Other" {:account "work"})
    (let [old (fx/add-mail! dir "work/INBOX" "old@x" "Subject: old\r\n\r\n" {:date "2026-01-01T00:00:00Z"})
          new (fx/add-mail! dir "work/INBOX" "new@x" "Subject: new\r\n\r\n" {:date "2026-12-02T00:00:00Z"})
          undated (fx/add-mail! dir "work/INBOX" "nodate@x" "Subject: u\r\n\r\n" {})
          meta (fx/add-mail! dir "work/INBOX" "meta@x" "Subject: m\r\n\r\n" {:date "2026-12-02T00:00:00Z" :meta-only true})
          gone (fx/add-mail! dir "work/INBOX" "gone@x" "Subject: g\r\n\r\n" {:date "2026-12-02T00:00:00Z"})
          _ (fx/add-mail! dir "work/Other" "other@x" "Subject: o\r\n\r\n" {:date "2026-12-02T00:00:00Z"})
          _ (fx/exec! dir "UPDATE items SET deleted = 1 WHERE link_id = 'gone@x'")
          pd {:account "work" :collections ["work/INBOX"] :since "2026-12-01T00:00:00Z"}
          seqs (fn [plan-of] (with-open [c (ps/open dir)]
                               (set (map :seq (:items (ps/snapshot c pd p/judge-meta p/resolve-collections plan-of))))))]
      (is (= #{(:seq new) (:seq undated)} (seqs full-plan))
          "old mail, a body not yet fetched, a tombstone and other collections are left out")
      (is (not (contains? (seqs full-plan) (:seq meta))))
      (is (not (contains? (seqs full-plan) (:seq old))))
      (is (not (contains? (seqs full-plan) (:seq gone))))
      (is (= #{(:seq undated)} (seqs (delta-plan (:changed new)))) "a delta reads above its stamp"))))

(deftest a_wrong_collection_is_named
  (let [dir (fx/create-store!)]
    (fx/add-collection! dir "work/INBOX" {:account "work"})
    (fx/add-collection! dir "work/Contacts" {:account "work" :kind "text/vcard"})
    (with-open [c (ps/open dir)]
      (doseq [[pd re] [[{:account "work" :collections ["work/Gone"]} #"not in the store"]
                       [{:account "work" :collections ["work/Contacts"]} #"text/vcard.*not mail"]
                       [{:account "home" :collections ["work/INBOX"]} #"belongs to account \"work\""]
                       [{:collections ["work/INBOX"]} #"belongs to account \"work\", not nil"]]]
        (let [snap (ps/snapshot c (assoc pd :since "2026-01-01T00:00:00Z") p/judge-meta p/resolve-collections full-plan)]
          (is (re-find re (first (:problems snap))) (pr-str pd))
          (is (nil? (:items snap))))))))

(deftest a_refused_store_is_read_no_further_than_store_meta
  (let [dir (fx/create-store! (fx/temp-store-dir) {:format-version "storage-draft-19"})]
    (with-open [c (ps/open dir)]
      (let [snap (ps/snapshot c {:collections ["INBOX"] :since "2026-01-01T00:00:00Z"} p/judge-meta
                              p/resolve-collections
                              (fn [_ _] (throw (ex-info "planned a refused store" {}))))]
        (is (= :pimdir/draft (:reason (:refusal snap))))
        (is (nil? (:items snap)))))))

(deftest a_pattern_reads_only_the_accounts_mail_folders_under_its_prefix
  (let [dir (fx/create-store!)]
    (fx/add-collection! dir "suppliers/INBOX" {:account "suppliers"})
    (fx/add-collection! dir "suppliers/acme" {:account "suppliers"})
    (fx/add-collection! dir "suppliers/cards" {:account "suppliers" :kind "text/vcard"})
    ;; another account whose ids happen to start with the same prefix
    (fx/add-collection! dir "suppliers/rogue" {:account "other"})
    (fx/add-mail! dir "suppliers/INBOX" "i@x" "Subject: i\r\n\r\n" {:date "2026-12-02T00:00:00Z"})
    (fx/add-mail! dir "suppliers/acme" "a@x" "Subject: a\r\n\r\n" {:date "2026-12-02T00:00:00Z"})
    (fx/add-mail! dir "suppliers/rogue" "r@x" "Subject: r\r\n\r\n" {:date "2026-12-02T00:00:00Z"})
    (with-open [c (ps/open dir)]
      (let [pd {:account "suppliers" :collections ["suppliers/*" "none/*"] :since "2026-01-01T00:00:00Z"}
            snap (ps/snapshot c pd p/judge-meta p/resolve-collections full-plan)]
        (is (= ["suppliers/INBOX" "suppliers/acme"] (:new (:plan snap)))
            "the vcard folder and the other account's folder are not resolved")
        (is (= #{"suppliers/INBOX" "suppliers/acme"} (set (map :collection (:items snap)))))
        (is (= ["none/*"] (:unmatched snap)))
        (is (nil? (:problems snap)) "a pattern matching nothing is no problem")))))

(deftest a_delta_reads_known_folders_above_the_stamp_and_new_ones_in_full
  (let [dir (fx/create-store!)]
    (fx/add-collection! dir "s/a" {:account "s"})
    (fx/add-collection! dir "s/b" {:account "s"})
    (let [a1 (fx/add-mail! dir "s/a" "a1@x" "Subject: a1\r\n\r\n" {:date "2026-12-02T00:00:00Z"})
          b1 (fx/add-mail! dir "s/b" "b1@x" "Subject: b1\r\n\r\n" {:date "2026-12-02T00:00:00Z"})
          a2 (fx/add-mail! dir "s/a" "a2@x" "Subject: a2\r\n\r\n" {:date "2026-12-02T00:00:00Z"})
          pd {:account "s" :collections ["s/*"] :since "2026-01-01T00:00:00Z"}]
      (with-open [c (ps/open dir)]
        (let [snap (ps/snapshot c pd p/judge-meta p/resolve-collections
                                (fn [_ _] {:mode :delta :after (:changed b1) :known ["s/a"] :new ["s/b"]}))]
          (is (= [["s/b" (:seq b1)] ["s/a" (:seq a2)]] (mapv (juxt :collection :seq) (:items snap))))
          (is (not (some #{(:seq a1)} (map :seq (filter #(= "s/a" (:collection %)) (:items snap))))))))
      (with-open [c (ps/open dir)]
        (is (= [] (:items (ps/snapshot c pd p/judge-meta p/resolve-collections
                                       (fn [_ _] {:mode :delta :after 99 :known [] :new []}))))
            "a plan with nothing to read reads nothing")))))
