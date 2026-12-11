;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.backend-selection-test
  "A store's backend is DERIVED from its own shape (ADR 0020) — a tik.db
  means SQLite, a tickets/ tree means the file store — chosen at init and
  switched by `tik store migrate`. There is no ambient override, so
  working in one store never reroutes another. (These tests shell out to
  sqlite3, present in the devShell, like the store-contract tests.)"
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli]
            [tik.cli-core]
            [tik.harness :as h]
            [tik.store.protocol]
            [tik.storeops]))

(defn- uuid-in
  "The first UUID in the text `s`."
  [s]
  (first (re-seq #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                 (str s))))

(deftest backend-derived-from-shape-not-env
  (let [{:keys [root]} (h/temp-store!)
        db-path @#'tik.cli-core/db-path]
    (h/with-cli-root root
      (fn []
        (testing "no tik.db -> the file store (db-path nil)"
          (is (nil? (db-path))))
        (testing "a tik.db beside the root -> the SQLite backend"
          (spit (io/file root "tik.db") "x")
          (is (= (str (io/file root "tik.db")) (db-path))))))
    (testing "both a tik.db and a tickets/ -> a clean refusal, not a guess"
      (.mkdirs (io/file root "tickets"))
      (h/with-cli-root root
        (fn []
          (let [r (tik.cli/run-argv ["ls"])]
            (is (= 1 (:exit r)))
            (is (re-find #"ambiguous" (:err r)))))))))

(deftest migrate-round-trips-events-and-verifies
  ;; the derivation must be identical across backends: migrate carries
  ;; every event, removes the source, and `verify` still passes.
  (let [{:keys [root]} (h/temp-store!)]
    (h/with-cli-root root
      (fn []
        (tik.cli/run-argv ["new" "track" "--title" "m"])
        (let [id (uuid-in (:out (tik.cli/run-argv ["ls" "--edn"])))]
          (tik.cli/run-argv ["set" id "note=hi"])
          (let [before (:out (tik.cli/run-argv ["ls" "--edn"]))]
            (testing "file -> sqlite"
              (let [r (tik.cli/run-argv ["store" "migrate" "--to" "sqlite"])]
                (is (zero? (:exit r)) (:err r))
                (is (.isFile (io/file root "tik.db")) "tik.db created")
                (is (not (.isDirectory (io/file root "tickets"))) "tickets/ removed")
                (is (= before (:out (tik.cli/run-argv ["ls" "--edn"])))
                    "the board derives identically from the sqlite store")
                (is (zero? (:exit (tik.cli/run-argv ["verify"]))))))
            (testing "sqlite -> file (already-there is refused)"
              (is (re-find #"already sqlite-backed"
                           (:err (tik.cli/run-argv ["store" "migrate" "--to" "sqlite"]))))
              (let [r (tik.cli/run-argv ["store" "migrate" "--to" "file"])]
                (is (zero? (:exit r)) (:err r))
                (is (.isDirectory (io/file root "tickets")) "tickets/ restored")
                (is (not (.isFile (io/file root "tik.db"))) "tik.db removed")
                (is (= before (:out (tik.cli/run-argv ["ls" "--edn"]))))
                (is (zero? (:exit (tik.cli/run-argv ["verify"]))))))))))))

(deftest export-carries-the-signature-sidecars
  ;; `tik export` is the auditor-grade interchange format — it must carry
  ;; the detached signatures/witnesses, or the exported store cannot verify
  ;; authorship of anything (verify would only note "unsigned").
  (let [{:keys [root]} (h/temp-store!)
        keyf (io/file root "id_ed25519")
        pub (h/keygen! keyf)]
    (spit (io/file root "actors") (str "seb namespaces=\"tik-*\" " pub "\n"))
    (h/signs-no-definitions! root)
    (h/with-cli-root root
      (fn []
        (tik.cli/run-argv ["new" "track" "--title" "e" "--actor" "seb" "--key" (str keyf)])
        (let [id (uuid-in (:out (tik.cli/run-argv ["ls" "--edn"])))
              dst (str (io/file root "exp"))]
          (tik.cli/run-argv ["set" id "note=hi" "--actor" "seb" "--key" (str keyf)])
          (let [r (tik.cli/run-argv ["export" dst])]
            (is (zero? (:exit r)) (:err r))
            (is (re-find #"[1-9]\d* sidecar" (:out r)) "reports carrying sidecars")
            (is (seq (filter #(str/includes? (.getName ^java.io.File %) ".sig.")
                             (file-seq (io/file dst))))
                "the exported store holds the signature sidecar files")))))))

(deftest cache-horizon-set-for-elapsed-since-inside-or
  ;; a stage gated by [:or [:fact …] [:elapsed-since …]] is time-DEPENDENT;
  ;; compute-row must set a valid-until (the due) so the board does not
  ;; cache a stale pre-due row past the gate. The :due sits nested in the
  ;; :or's :options and must still be collected.
  (let [{:keys [root]} (h/temp-store!)]
    (.mkdirs (io/file root "processes"))
    (spit (io/file root "processes" "grace.edn")
          (str "{:process/id :grace :process/version 1 :process/guard-vocab 2"
               " :process/stages [{:stage/id :open :guards []}"
               " {:stage/id :done :after [:open]"
               "  :guards [[:or [:fact [:override]]"
               "                 [:elapsed-since :ticket/create \"PT24H\"]]]}]}"))
    (h/with-cli-root root
      (fn []
        (tik.cli/run-argv ["new" "grace" "--title" "g"])
        (let [id (java.util.UUID/fromString
                  (uuid-in (:out (tik.cli/run-argv ["ls" "--edn"]))))
              compute-row @#'tik.cli-core/compute-row
              the-store @#'tik.cli-core/the-store]
          (is (number? (:valid-until (compute-row (the-store)
                                                  (java.time.Instant/now) id)))
              "a time-gated row expires at its due, not cached forever (nil)"))))))

(deftest signatures-verify-on-either-backend-and-survive-migration
  ;; a signature endorses the stored bytes, not a file — so it must verify
  ;; on the SQLite backend as well as the file store, and migration must
  ;; carry the sidecars losslessly (both directions), verify still green.
  (let [{:keys [root]} (h/temp-store!)
        keyf (io/file root "id_ed25519")
        pub (h/keygen! keyf)]
    (spit (io/file root "actors") (str "seb namespaces=\"tik-*\" " pub "\n"))
    (h/signs-no-definitions! root)
    (h/with-cli-root root
      (fn []
        (tik.cli/run-argv ["new" "track" "--title" "signed"
                           "--actor" "seb" "--key" (str keyf)])
        (let [id (uuid-in (:out (tik.cli/run-argv ["ls" "--edn"])))
              k (str keyf)]
          (tik.cli/run-argv ["set" id "note=hi" "--actor" "seb" "--key" k])
          (testing "file store: the signed events verify as seb"
            (let [r (tik.cli/run-argv ["verify" id])]
              (is (zero? (:exit r)) (:err r))
              (is (re-find #"signed by seb" (:out r)))))
          (testing "migrate to SQLite carries the signatures; verify still green"
            (let [m (tik.cli/run-argv ["store" "migrate" "--to" "sqlite"])]
              (is (zero? (:exit m)) (:err m))
              (is (re-find #"sidecar" (:out m)))
              (is (.isFile (io/file root "tik.db"))))
            (let [r (tik.cli/run-argv ["verify" id])]
              (is (zero? (:exit r)) (:err r))
              (is (re-find #"signed by seb" (:out r)))))
          (testing "and back to the file store, still verifying"
            (is (zero? (:exit (tik.cli/run-argv ["store" "migrate" "--to" "file"]))))
            (let [r (tik.cli/run-argv ["verify" id])]
              (is (zero? (:exit r)) (:err r))
              (is (re-find #"signed by seb" (:out r))))))))))

(defn- blob-files
  "The names of the blob files in `dir`, sorted."
  [dir]
  (sort (map #(.getName ^java.io.File %)
             (filter #(.isFile ^java.io.File %) (file-seq (io/file dir))))))

(deftest a-comment-on-a-sqlite-store-keeps-the-store-usable
  (let [{:keys [root]} (h/temp-store!)]
    (h/with-cli-root root
      (fn []
        (tik.cli/run-argv ["store" "migrate" "--to" "sqlite"])
        (tik.cli/run-argv ["new" "track" "--title" "c"])
        (let [id (uuid-in (:out (tik.cli/run-argv ["ls" "--edn"])))
              r (tik.cli/run-argv ["comment" id "looks" "fine"])]
          (is (zero? (:exit r)) (:err r))
          (is (not (.exists (io/file root "tickets"))) "no tickets/ beside tik.db")
          (is (= 1 (count (blob-files (io/file root "blobs" id)))) "the blob lives under blobs/<id>/")
          (let [ls (tik.cli/run-argv ["ls"])]
            (is (zero? (:exit ls)) (:err ls))))))))

(deftest migrate-carries-blobs-both-ways
  (let [{:keys [root]} (h/temp-store!)]
    (h/with-cli-root root
      (fn []
        (tik.cli/run-argv ["new" "track" "--title" "b"])
        (let [id (uuid-in (:out (tik.cli/run-argv ["ls" "--edn"])))
              _ (tik.cli/run-argv ["comment" id "keep" "me"])
              file-blobs (blob-files (io/file root "tickets" id "blobs"))]
          (is (= 1 (count file-blobs)))
          (testing "file -> sqlite moves the blob beside tik.db"
            (let [r (tik.cli/run-argv ["store" "migrate" "--to" "sqlite"])]
              (is (zero? (:exit r)) (:err r))
              (is (= file-blobs (blob-files (io/file root "blobs" id))))))
          (testing "sqlite -> file moves it back"
            (let [r (tik.cli/run-argv ["store" "migrate" "--to" "file"])]
              (is (zero? (:exit r)) (:err r))
              (is (= file-blobs (blob-files (io/file root "tickets" id "blobs"))))
              (is (not (.exists (io/file root "blobs"))))
              (is (= "keep me" (slurp (io/file root "tickets" id "blobs" (first file-blobs))))))))))))

(deftest a-failed-migration-leaves-only-the-source
  (let [{:keys [root]} (h/temp-store!)
        open tik.storeops/*open-destination*
        failing (fn [dir to]
                  (let [real (open dir to)]
                    (reify tik.store.protocol/EventStore
                      (append! [_ _] (throw (ex-info "disk full" {})))
                      (events [_ id] (tik.store.protocol/events real id))
                      (ticket-ids [_] (tik.store.protocol/ticket-ids real))
                      (has-event? [_ t id] (tik.store.protocol/has-event? real t id))
                      (event-bytes [_ t id] (tik.store.protocol/event-bytes real t id))
                      (put-sidecar! [_ t n b] (tik.store.protocol/put-sidecar! real t n b))
                      (sidecar-names [_ t] (tik.store.protocol/sidecar-names real t))
                      (read-sidecar [_ t n] (tik.store.protocol/read-sidecar real t n)))))
        leftovers #(set (remove #{"tickets" "tik.db" "actors" "processes" "roles.edn"}
                                (.list (io/file root))))]
    (h/with-cli-root root
      (fn []
        (tik.cli/run-argv ["new" "track" "--title" "m"])
        (let [before (:out (tik.cli/run-argv ["ls" "--edn"]))
              names-before (leftovers)]
          (testing "file -> sqlite fails mid-copy"
            (let [r (binding [tik.storeops/*open-destination* failing]
                      (tik.cli/run-argv ["store" "migrate" "--to" "sqlite"]))]
              (is (not (zero? (:exit r))))
              (is (not (.exists (io/file root "tik.db"))) "no half-built destination")
              (is (= names-before (leftovers)) "no staging left behind")
              (is (= before (:out (tik.cli/run-argv ["ls" "--edn"]))) "the store still works")))
          (testing "and the retry the message promises succeeds"
            (is (zero? (:exit (tik.cli/run-argv ["store" "migrate" "--to" "sqlite"])))))
          (testing "sqlite -> file fails mid-copy"
            (let [r (binding [tik.storeops/*open-destination* failing]
                      (tik.cli/run-argv ["store" "migrate" "--to" "file"]))]
              (is (not (zero? (:exit r))))
              (is (not (.exists (io/file root "tickets"))) "no half-built destination")
              (is (= names-before (leftovers)) "no staging left behind")
              (is (= before (:out (tik.cli/run-argv ["ls" "--edn"]))) "the store still works"))))))))

(deftest migrate-removes-a-linked-directory-as-a-link
  ;; A store tree may hold a symbolic link somebody planted; removing the
  ;; source after the copy must remove the link, never what it points at.
  (let [{:keys [root]} (h/temp-store!)
        outside (io/file (str root "-outside"))]
    (try
      (.mkdirs (io/file outside "keep"))
      (spit (io/file outside "keep" "precious") "p")
      (h/with-cli-root root
        (fn []
          (tik.cli/run-argv ["new" "track" "--title" "l"])
          (let [id (uuid-in (:out (tik.cli/run-argv ["ls" "--edn"])))
                link (.toPath (io/file root "tickets" id "planted"))]
            (java.nio.file.Files/createSymbolicLink link (.toPath outside)
                                                    (make-array java.nio.file.attribute.FileAttribute 0))
            (let [r (tik.cli/run-argv ["store" "migrate" "--to" "sqlite"])]
              (is (zero? (:exit r)) (:err r))
              (is (not (.exists (io/file root "tickets"))) "the source tree is gone")
              (is (= "p" (slurp (io/file outside "keep" "precious")))
                  "the linked directory and its content are untouched")))))
      (finally (h/delete-tree! outside)))))
