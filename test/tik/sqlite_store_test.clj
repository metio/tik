;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.sqlite-store-test
  "The SQLite store as a long-running process holds it: reads from a
  bounded pool of kept connections, writes that never create a database,
  change numbers that triggers give and `ensure!` fills, and a database
  replaced under its path never answered with a token of the old file."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.store.protocol :as store]
            [tik.store.sqlite :as sqlite]
            [tik.store.sqlite-jdbc :as jdbc])
  (:import (java.nio.file Files StandardCopyOption)
           (java.sql DriverManager)
           (java.time Instant)))

(use-fixtures :each (fn [f] (jdbc/close-kept!) (f) (jdbc/close-kept!)))

(defn- db-in
  "The path of a tik.db in a fresh directory."
  [name]
  (str (io/file (h/temp-dir! name) "tik.db")))

(defn- create
  "A create event of a new ticket, or of `ticket`."
  ([] (create (random-uuid)))
  ([ticket]
   (event/create-ticket {:ticket ticket :actor "seb" :at (Instant/parse "2026-12-01T00:00:00Z")
                         :title (str "t " ticket) :process :track})))

(defn- note
  "An event of ticket `t` after `parent` that asserts `value`."
  [t parent value]
  (event/assert-fact {:ticket t :actor "seb" :at (Instant/parse "2026-12-02T00:00:00Z")
                      :parents #{(:event/id parent)} :path [:note] :value value}))

(defn- sidecar-name [e]
  (str (:event/id e) ".csig." (str/join (repeat 64 "a"))))

(defn- connects
  "[result n]: f's result and how many connections were opened meanwhile."
  [f]
  (let [n (atom 0)
        connect @#'jdbc/connect]
    (with-redefs [jdbc/connect (fn [& args] (swap! n inc) (apply connect args))]
      [(f) @n])))

(defn- files-beside [db]
  (vec (sort (.list (.getParentFile (io/file db))))))

(defn- heads-parts
  "{name statement} of every part of the change numbers `db` holds."
  [db]
  (into {} (map vec) (jdbc/query db "SELECT name, sql FROM sqlite_master WHERE name LIKE 'ticket_heads_v1%'")))

(defn- table-id [db]
  (ffirst (jdbc/query db "SELECT id FROM ticket_heads_v1_id")))

(defn- numbers
  "{ticket number} of `db`."
  [db]
  (into {} (map (fn [[t n]] [t (parse-long n)])) (jdbc/query db "SELECT ticket, change FROM ticket_heads_v1")))

(defn- follow
  "A view of the tokens of store `s`, kept as a reader keeps it: called,
  it asks what changed since its cursor and answers {:tokens :named
  :whole?}, every token it holds and what the answer named."
  [s]
  (let [view (atom {:cursor nil :tokens {}})]
    (fn []
      (let [{:keys [cursor whole? tokens]} (store/changes-since s (:cursor @view))
            held (reduce-kv (fn [m t tok] (if tok (assoc m t tok) (dissoc m t)))
                            (if whole? {} (:tokens @view))
                            tokens)]
        (reset! view {:cursor cursor :tokens held})
        {:tokens held :named (set (keys tokens)) :whole? whole?}))))

(defn- legacy-db!
  "A database as a release without change numbers wrote it: the four
  tables and two indexes, holding `events`. Written through a connection
  of its own, so nothing of the store under test has touched the file."
  [db events]
  (with-open [c (DriverManager/getConnection (str "jdbc:sqlite:" db))
              st (.createStatement c)]
    (doseq [sql ["CREATE TABLE events (id TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"
                 "CREATE INDEX events_ticket ON events(ticket)"
                 "CREATE TABLE sidecars (name TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"
                 "CREATE INDEX sidecars_ticket ON sidecars(ticket)"
                 "CREATE TABLE quarantine (id TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"
                 "CREATE TABLE quarantine_sidecars (name TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"]]
      (.execute st sql))
    (with-open [ps (.prepareStatement c "INSERT INTO events(id,ticket,bytes) VALUES(?,?,?)")]
      (doseq [e events]
        (.setString ps 1 (:event/id e))
        (.setString ps 2 (str (:event/ticket e)))
        (.setBytes ps 3 (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8"))
        (.executeUpdate ps))))
  db)

(deftest reads-borrow-kept-connections-and-writes-open-the-path
  (let [db (db-in "tik-kept")
        s (sqlite/sqlite-store db)
        es (vec (repeatedly 20 create))]
    (doseq [e es] (store/append! s e))
    (store/ticket-ids s)
    (let [[_ n] (connects (fn []
                            (dotimes [_ 50]
                              (store/ticket-ids (sqlite/existing-store db))
                              (store/events s (:event/ticket (first es)))
                              (store/changes-since s nil)
                              (store/change-token s (:event/ticket (first es))))))]
      (is (zero? n) "a warm store opens no connection for a read or another handle"))
    (let [[_ n] (connects #(store/append! s (create)))]
      (is (= 1 n) "a write opens the path once"))
    (is (= "1" (ffirst (jdbc/query db "PRAGMA query_only"))) "a kept connection cannot write")
    (testing "after close-kept! the next read opens the database again"
      (sqlite/close-kept! db)
      (is (= ["tik.db"] (files-beside db)) "and no file is left beside it")
      (let [[ids n] (connects #(store/ticket-ids s))]
        (is (= 21 (count ids)))
        (is (= 1 n))))))

(deftest readers-share-a-bounded-pool
  (let [db (db-in "tik-pool")
        s (sqlite/sqlite-store db)
        tickets (vec (repeatedly 8 random-uuid))
        _ (doseq [t tickets] (store/append! s (create t)))
        read (fn [i]
               (dotimes [_ 40]
                 (when-not (= 1 (count (store/events s (nth tickets (mod i 8)))))
                   (throw (ex-info "a reader missed an event" {})))
                 (when-not (= 8 (count (store/ticket-ids s)))
                   (throw (ex-info "a reader missed a ticket" {}))))
               :read)
        [results n] (connects #(mapv deref (mapv (fn [i] (future (read i))) (range 32))))]
    (is (= (repeat 32 :read) results))
    (is (<= 1 n (long jdbc/pool-max)) "32 readers open at most the pool's connections")))

(deftest concurrent-writers-and-readers-see-their-own-writes
  (let [db (db-in "tik-concurrent")
        s (sqlite/sqlite-store db)
        tickets (vec (repeatedly 8 random-uuid))
        work (fn [t]
               (let [e (store/append! (sqlite/existing-store db) (create t))]
                 (dotimes [_ 25]
                   (when-not (= [(:event/id e)] (mapv :event/id (store/events s t)))
                     (throw (ex-info "a reader did not see its own write" {:ticket t}))))
                 (store/put-sidecar! s t (sidecar-name e) (.getBytes "sig"))
                 (count (store/sidecar-names s t))))]
    (is (= (repeat 8 1) (mapv deref (mapv (fn [t] (future (work t))) tickets))))
    (is (= (set tickets) (set (store/ticket-ids s))))
    (is (= 16 (apply max (vals (numbers db)))) "every write took a number of its own")))

(deftest a-write-to-a-missing-database-fails-and-creates-nothing
  (let [db (db-in "tik-missing")
        s (sqlite/sqlite-store db)
        dir (.getParentFile (io/file db))]
    (store/append! s (create))
    (sqlite/close-kept! db)
    (io/delete-file db)
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"SQLite error" (store/append! s (create))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"SQLite error" (store/ticket-ids s)))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"SQLite error" (sqlite/existing-store db)))
    (testing "a statement that reaches the driver after the database went away"
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"SQLite error" (jdbc/exec! db "CREATE TABLE late (x)")))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"SQLite error"
                            (jdbc/transact! db #(jdbc/exec! db "CREATE TABLE late (x)")))))
    (is (empty? (.list dir)) "no empty database appears")
    (testing "sqlite-store creates one"
      (is (= [] (store/ticket-ids (sqlite/sqlite-store db))))
      (is (= ["tik.db"] (files-beside db))))))

(deftest a-failed-transaction-leaves-nothing-behind
  (let [db (db-in "tik-tx")
        s (sqlite/sqlite-store db)
        e (create)
        before ((follow s))]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"boom"
                          (jdbc/transact! db (fn []
                                               (store/append! s e)
                                               (is (store/has-event? s (:event/ticket e) (:event/id e))
                                                   "a read inside the transaction sees its write")
                                               (throw (ex-info "boom" {}))))))
    (is (not (store/has-event? s (:event/ticket e) (:event/id e))))
    (is (= {} (numbers db)) "a write that rolled back took no number")
    (is (= (:tokens before) (:tokens ((follow s)))))
    (store/append! s e)
    (is (store/has-event? s (:event/ticket e) (:event/id e)))))

(deftest every-change-of-a-ticket-takes-a-new-number
  (let [db (db-in "tik-numbers")
        s (sqlite/sqlite-store db)
        t (random-uuid)
        a (create t)
        b (note t a "b")
        c (note t a "c")
        other (create)
        changes (follow s)
        seen (atom [])
        token #(get (:tokens (changes)) (str t))
        moved! (fn [what]
                 (let [tok (token)]
                   (is (string? tok) what)
                   (is (= tok (store/change-token s t)) (str what ": the ticket's own read answers the same"))
                   (is (not-any? #{tok} @seen) (str what " gives a token never seen"))
                   (swap! seen conj tok)))
        same! (fn [what]
                (is (= (peek @seen) (token) (store/change-token s t)) (str what " leaves the token")))]
    (store/append! s other)
    (is (nil? (token)))
    (is (nil? (store/change-token s t)) "a ticket without an event has no token")
    (store/append! s a)
    (moved! "an append")
    (store/append! s a)
    (same! "the same event again")
    (store/events s t)
    (same! "a read")
    (store/append! s (create))
    (same! "an event of another ticket")
    (is (= #{} (:named (changes))) "and nothing is named when nothing changed")
    (store/append! s b)
    (moved! "a second event")
    (is (= :stored (store/put-sidecar! s t (sidecar-name b) (.getBytes "sig"))))
    (moved! "a sidecar")
    (is (= :present (store/put-sidecar! s t (sidecar-name b) (.getBytes "sig"))))
    (same! "the same sidecar again")
    (is (= [(:event/id b)] (store/quarantine! s t [(:event/id b)])))
    (moved! "a quarantine")
    (is (= [] (store/quarantine! s t [(:event/id b)])))
    (same! "a quarantine that moves nothing")
    (store/append! s c)
    (moved! "an append after a quarantine")
    (testing "a row written by plain JDBC counts"
      (with-open [conn (DriverManager/getConnection (str "jdbc:sqlite:" db))
                  ps (.prepareStatement conn "INSERT INTO events(id,ticket,bytes) SELECT id,ticket,bytes FROM quarantine WHERE id=?")]
        (.setString ps 1 (:event/id b))
        (is (= 1 (.executeUpdate ps))))
      (moved! "a raw insert"))
    (testing "a ticket that lost every event is named with no token"
      (let [o (:event/ticket other)]
        (store/quarantine! s o [(:event/id other)])
        (let [{:keys [named tokens]} (changes)]
          (is (contains? named (str o)))
          (is (not (contains? tokens (str o))))
          (is (nil? (store/change-token s o))))))
    (testing "a whole answer names every ticket with the token of its own read"
      (let [{:keys [whole? tokens]} ((follow s))]
        (is whole?)
        (is (= (set (map str (store/ticket-ids s))) (set (keys tokens))))
        (doseq [[ticket tok] tokens]
          (is (= tok (store/change-token s ticket))))))))

(deftest a-database-without-change-numbers-is-filled-at-its-first-open
  (let [t (random-uuid)
        e1 (create t)
        e2 (note t e1 "x")
        other (create)
        db (legacy-db! (db-in "tik-legacy") [e1 e2 other])
        bytes-of (fn [s] (into {} (for [e [e1 e2 other]]
                                    [(:event/id e) (vec (store/event-bytes s (:event/ticket e) (:event/id e)))])))
        ro (sqlite/read-only-store db)
        before (bytes-of ro)]
    (testing "a read-only store answers from the inventory and changes nothing"
      (let [{:keys [cursor whole? tokens]} (store/changes-since ro nil)]
        (is (nil? cursor))
        (is whole?)
        (is (= #{(str t) (str (:event/ticket other))} (set (keys tokens))))
        (is (= (get tokens (str t)) (store/change-token ro t)))
        (is (= tokens (:tokens (store/changes-since ro "x"))) "the same names, the same tokens"))
      (is (= {} (heads-parts db)))
      (is (= ["tik.db"] (files-beside db))))
    (testing "a fill that fails leaves no part of it"
      (let [exec! jdbc/exec!]
        (with-redefs [jdbc/exec! (fn [db sql & params]
                                   (if (re-find #"INSERT INTO ticket_heads_v1_id" sql)
                                     (throw (ex-info "killed inside the fill" {}))
                                     (apply exec! db sql params)))]
          (is (thrown-with-msg? clojure.lang.ExceptionInfo #"killed" (sqlite/existing-store db)))))
      (is (= {} (heads-parts db))))
    (testing "the next open fills"
      (let [s (sqlite/existing-store db)
            {:keys [tokens]} (store/changes-since s nil)]
        (is (= 7 (count (heads-parts db))) "two tables, an index and four triggers")
        (is (= #{(str t) (str (:event/ticket other))} (set (keys (numbers db))) (set (keys tokens))))
        (is (= before (bytes-of s)) "and returns the bytes it held")
        (is (= "delete" (ffirst (jdbc/query db "PRAGMA journal_mode"))) "in the journal mode it was in")
        (testing "an open after it writes nothing"
          (let [id (table-id db)]
            (sqlite/close-kept! db)
            (let [[_ n] (connects #(sqlite/existing-store db))]
              (is (= 1 n) "one read of sqlite_master, no write connection"))
            (is (= id (table-id db)))))))))

(deftest a-dropped-or-changed-part-is-filled-again-under-a-new-id
  (let [db (db-in "tik-parts")
        s (sqlite/sqlite-store db)
        a (store/append! s (create))
        t (:event/ticket a)
        raw! (fn [sqls]
               (with-open [c (DriverManager/getConnection (str "jdbc:sqlite:" db))
                           st (.createStatement c)]
                 (doseq [sql sqls] (.execute st sql))))
        expected (heads-parts db)]
    (doseq [[what sqls] {"a dropped trigger" ["DROP TRIGGER ticket_heads_v1_events_delete"]
                         "a trigger of another text" ["DROP TRIGGER ticket_heads_v1_sidecars_insert"
                                                      (str "CREATE TRIGGER ticket_heads_v1_sidecars_insert AFTER INSERT ON sidecars"
                                                           " BEGIN SELECT 1; END")]
                         "a dropped table" ["DROP TABLE ticket_heads_v1"]
                         "a dropped index" ["DROP INDEX ticket_heads_v1_change"]}]
      (testing what
        (let [id (table-id db)
              token (store/change-token s t)]
          (sqlite/close-kept! db)
          (raw! sqls)
          (is (not= expected (heads-parts db)))
          (let [s (sqlite/existing-store db)]
            (is (= expected (heads-parts db)))
            (is (not= id (table-id db)))
            (is (= {(str t) 1} (numbers db)))
            (is (not= token (store/change-token s t)) "no token of the earlier filling is answered")))))
    (testing "a table tik does not know is left alone"
      (sqlite/close-kept! db)
      (raw! ["CREATE TABLE theirs (x)" "CREATE TRIGGER theirs_t AFTER INSERT ON events BEGIN SELECT 1; END"])
      (let [id (table-id db)]
        (sqlite/existing-store db)
        (is (= id (table-id db)))
        (is (= 2 (count (jdbc/query db "SELECT name FROM sqlite_master WHERE name LIKE 'theirs%'"))))))))

(deftest a-table-dropped-under-a-live-reader-answers-whole
  (let [db (db-in "tik-dropped")
        s (sqlite/sqlite-store db)
        a (store/append! s (create))
        changes (follow s)
        before (:tokens (changes))]
    (sqlite/close-kept! db)
    (with-open [c (DriverManager/getConnection (str "jdbc:sqlite:" db))
                st (.createStatement c)]
      (.execute st "DROP TRIGGER ticket_heads_v1_events_insert"))
    (let [{:keys [whole? tokens]} (changes)]
      (is whole?)
      (is (= (set (keys before)) (set (keys tokens))))
      (is (not= before tokens))
      (is (= (get tokens (str (:event/ticket a))) (store/change-token s (:event/ticket a)))))))

(deftest a-table-filled-again-under-a-live-pool-answers-whole
  (let [db (db-in "tik-refilled")
        s (sqlite/sqlite-store db)
        _ (store/append! s (create))
        changes (follow s)
        before (:tokens (changes))
        generation (jdbc/generation db)]
    ;; a transaction runs on a connection of its own, beside the pool
    (jdbc/transact! db #(#'sqlite/fill-heads! db (#'sqlite/found db)))
    (let [{:keys [whole? tokens]} (changes)]
      (is (= generation (jdbc/generation db)) "control: the pool was kept")
      (is whole?)
      (is (= (set (keys before)) (set (keys tokens))))
      (is (not= before tokens)))))

(deftest without-file-keys-a-token-stays-while-its-ticket-does
  (with-redefs [jdbc/file-key (fn [path] (if (.isFile (io/file path)) ::jdbc/keyless ::jdbc/absent))]
    (let [s (sqlite/sqlite-store (db-in "tik-keyless"))
          a (store/append! s (create))
          t (:event/ticket a)
          tokens #(:tokens (store/changes-since s nil))
          before (tokens)]
      (is (= before (tokens) {(str t) (store/change-token s t)}))
      (is (nil? (:cursor (store/changes-since s nil))) "the inventory answers, not numbers a replaced file could repeat")
      (store/append! s (create))
      (is (= (get before (str t)) (get (tokens) (str t))) "a write to another ticket")
      (store/append! s (note t a "b"))
      (is (not= (get before (str t)) (get (tokens) (str t)) nil))
      (is (= {} @@#'jdbc/pools) "nothing is kept"))))

(defn- child-form
  "What a child process runs: open the database at `db` and print the
  id of its filling."
  [db]
  (pr-str `(do (require 'tik.store.sqlite 'tik.store.sqlite-jdbc)
               ((resolve 'tik.store.sqlite/existing-store) ~db)
               (println "id" (ffirst ((resolve 'tik.store.sqlite-jdbc/query) ~db "SELECT id FROM ticket_heads_v1_id")))
               (shutdown-agents))))

(deftest threads-and-processes-that-open-at-once-fill-once
  (let [events (vec (mapcat (fn [_] (let [a (create)] [a (note (:event/ticket a) a "x")])) (range 200)))
        db (legacy-db! (db-in "tik-race") events)
        java (str (io/file (System/getProperty "java.home") "bin" "java"))
        child #(sh/sh java "-cp" (System/getProperty "java.class.path") "clojure.main" "-e" (child-form db))
        children (mapv (fn [_] (future (child))) (range 2))
        threads (mapv (fn [_] (future (sqlite/existing-store db) (table-id db))) (range 8))
        ids (into (mapv deref threads)
                  (map (fn [c] (let [{:keys [exit out err]} @c]
                                 (is (zero? exit) err)
                                 (second (re-find #"id (\S+)" out)))))
                  children)]
    (is (= 10 (count ids)))
    (is (= #{(table-id db)} (set ids)) "every opener read the id of the one filling")
    (is (= 200 (count (numbers db))))
    (is (= (set (range 1 201)) (set (vals (numbers db)))))))

;; What a child process runs to die inside a transaction: with a page
;; cache of ten pages, the rows it inserts and deletes spill into the
;; database file before any commit, and it halts with the journal of the
;; transaction still beside the file.
(def ^:private crashing-writer
  '(fn [db]
     (let [c (java.sql.DriverManager/getConnection (str "jdbc:sqlite:" db))
           exec (fn [sql] (with-open [st (.createStatement c)] (.execute st sql)))]
       (exec "PRAGMA cache_size=10")
       (exec "BEGIN IMMEDIATE")
       (exec "DELETE FROM events WHERE rowid % 2 = 0")
       (exec (str "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 2000)"
                  " INSERT INTO events SELECT 'uncommitted-' || i, 'ticket-' || i, randomblob(2000) FROM n"))
       (.halt (Runtime/getRuntime) 9))))

(deftest a-kept-connection-never-shows-what-a-killed-writer-left
  (let [db (db-in "tik-crashed")
        s (sqlite/sqlite-store db)
        es (vec (repeatedly 100 create))
        _ (doseq [e es] (store/append! s e))
        rows #(set (jdbc/query db "SELECT id, hex(bytes) FROM events"))
        committed (rows)
        numbered (numbers db)
        size (.length (io/file db))
        java (str (io/file (System/getProperty "java.home") "bin" "java"))
        {:keys [exit err]} (sh/sh java "-cp" (System/getProperty "java.class.path") "clojure.main"
                                  "-e" (pr-str (list crashing-writer db)))]
    (is (= 100 (count committed)))
    (is (= 9 exit) err)
    (is (.isFile (io/file (str db "-journal"))) "control: the writer died inside its transaction")
    (is (< (* 10 size) (.length (io/file db))) "control: its rows reached the database file")
    (let [[seen n] (connects rows)]
      (is (zero? n) "a kept connection answers")
      (is (= committed seen) "exactly the committed rows"))
    (is (= numbered (numbers db)) "and the numbers they had")
    (is (= [["ok"]] (jdbc/query db "PRAGMA integrity_check")))
    (let [e (store/append! s (create))]
      (is (store/has-event? s (:event/ticket e) (:event/id e)) "the next write succeeds")
      (is (= 101 (get (numbers db) (str (:event/ticket e))))))))

(deftest an-older-copy-put-in-place-answers-no-token-of-before
  (let [db (db-in "tik-older")
        copy (str db ".copy")
        s (sqlite/sqlite-store db)
        t (random-uuid)
        a (store/append! s (create t))
        changes (follow s)
        seen (atom #{})
        see! #(let [{:keys [tokens]} (changes)]
                (swap! seen conj (get tokens (str t)))
                (get tokens (str t)))]
    (see!)
    (io/copy (io/file db) (io/file copy))
    (let [b (store/append! s (note t a "b"))]
      (store/append! s (note t b "c"))
      (see!))
    (Files/move (.toPath (io/file copy)) (.toPath (io/file db))
                (into-array [StandardCopyOption/REPLACE_EXISTING StandardCopyOption/ATOMIC_MOVE]))
    (testing "the copy, whose numbers start below what the reader holds"
      (let [{:keys [whole? tokens]} (changes)]
        (is whole?)
        (is (= [(:event/id a)] (map :event/id (store/events s t))))
        (is (not (contains? @seen (get tokens (str t)))))
        (swap! seen conj (get tokens (str t)))))
    (testing "written until its numbers repeat those of before"
      (reduce (fn [parent i]
                (let [e (store/append! s (note t parent (str "again " i)))
                      tok (get (:tokens (changes)) (str t))]
                  (is (not (contains? @seen tok)))
                  (is (= tok (store/change-token s t)))
                  (swap! seen conj tok)
                  e))
              a (range 4)))))

(deftest a-database-put-back-under-the-same-file-is-noticed-by-its-cursor
  (let [db (db-in "tik-rewound")
        s (sqlite/sqlite-store db)
        t (random-uuid)
        a (store/append! s (create t))
        saved (Files/readAllBytes (.toPath (io/file db)))
        changes (follow s)]
    (store/append! s (note t a "b"))
    (let [before (get (:tokens (changes)) (str t))]
      ;; the same inode with the bytes of an earlier state: the file key
      ;; cannot tell, the cursor above the highest number does
      (with-open [out (java.io.RandomAccessFile. (io/file db) "rw")]
        (.setLength out 0)
        (.write out ^bytes saved))
      (let [generation (jdbc/generation db)
            {:keys [whole? tokens]} (changes)]
        (is whole?)
        (is (not= before (get tokens (str t))))
        (is (not= generation (jdbc/generation db)) "the pool was opened anew")))))

(deftest store-migrate-there-and-back-gives-new-tokens-to-a-live-handle
  (let [{:keys [root store]} (h/temp-store!)
        a (h/seed-ticket! store {:title "a" :at (Instant/parse "2026-12-01T00:00:00Z")})
        b (h/seed-ticket! store {:title "b" :at (Instant/parse "2026-12-01T00:00:01Z")})
        db (str (io/file root "tik.db"))
        migrate! (fn [to]
                   (let [r (h/with-cli-root root #(cli/run-argv ["store" "migrate" "--to" to]))]
                     (is (zero? (:exit r)) (:err r))
                     (is (= {} @@#'jdbc/pools) "no connection holds the database that moved or the one that went")))]
    (migrate! "sqlite")
    (is (= ["tik.db"] (filterv #(re-find #"^tik\.db" %) (.list (io/file root)))))
    (is (= 7 (count (heads-parts db))) "the migration writes the change numbers")
    (is (= #{(str (:event/ticket a)) (str (:event/ticket b))} (set (keys (numbers db)))))
    (let [s (binding [core/*root* (str root)] (core/the-store))
          changes (follow s)
          before (:tokens (changes))]
      (is (= (set (keys (numbers db))) (set (keys before))))
      (migrate! "file")
      (is (thrown? clojure.lang.ExceptionInfo (changes)) "the database is gone, and no read creates one")
      (is (not (.exists (io/file db))))
      (migrate! "sqlite")
      (let [{:keys [whole? tokens]} (changes)]
        (is whole?)
        (is (= (set (keys before)) (set (keys tokens))))
        (doseq [t (keys before)]
          (is (not= (get before t) (get tokens t)) "a database written anew never repeats a token"))))))

(deftest a-database-this-process-may-not-write-is-read-as-it-is
  (let [e (create)
        db (legacy-db! (db-in "tik-unwritable") [e])
        f (io/file db)]
    (.setWritable f false)
    (try
      (let [s (sqlite/existing-store db)]
        (is (= [(:event/ticket e)] (store/ticket-ids s)))
        (is (= {} (heads-parts db)) "nothing was created")
        (let [{:keys [cursor whole? tokens]} (store/changes-since s nil)]
          (is (nil? cursor))
          (is whole?)
          (is (= (get tokens (str (:event/ticket e))) (store/change-token s (:event/ticket e)))))
        (is (= #{} (store/quarantined-ids s (:event/ticket e)))))
      (finally (.setWritable f true)))))

(deftest ticket-ids-with-prefix-reads-a-range
  (let [db (db-in "tik-prefix")
        s (sqlite/sqlite-store db)
        ids (mapv #(java.util.UUID/fromString %)
                  ["0a000000-0000-4000-8000-000000000001" "0a0fffff-0000-4000-8000-000000000002"
                   "0b000000-0000-4000-8000-000000000003" "ff000000-0000-4000-8000-000000000004"])
        queries (atom [])
        query jdbc/query]
    (doseq [t ids]
      (let [a (store/append! s (create t))]
        (store/append! s (note t a "x"))))
    (with-redefs [jdbc/query (fn [db sql & params] (swap! queries conj sql) (apply query db sql params))]
      (is (= (subvec ids 0 2) (store/ticket-ids-with-prefix s "0a")))
      (is (= [(nth ids 1)] (store/ticket-ids-with-prefix s "0a0f")))
      (is (= [(nth ids 3)] (store/ticket-ids-with-prefix s "ff000000-0000-4000-8000-000000000004")))
      (is (= [] (store/ticket-ids-with-prefix s "0c")))
      (is (= ids (store/ticket-ids-with-prefix s ""))))
    (is (every? #(re-find #"ticket >= \? AND ticket < \?" %) @queries))))
