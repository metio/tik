;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.lookup-count-test
  "Naming one ticket costs work for the tickets its name matches, not for
  every ticket of the store: resolving an id stats only the directories
  whose name starts with it, status resolves each id it shows once, and
  a single-ticket lens reads the derivation cache entries it needs
  instead of the whole cache file. The tests count calls rather than
  time, so they hold on any host, and compare output with and without
  the shortcuts."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cache-row :as cache-row]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.harness :as h]
            [tik.store.file :as file]
            [tik.store.protocol :as store]))

(use-fixtures :each (fn [f] (reset! core/cache-state {}) (f) (reset! core/cache-state {})))

(def ^:private task-process
  "A ticket settles once it records a result."
  {:process/id :task
   :process/version 1
   :process/guard-vocab 1
   :process/facts {[:result] [:string {:min 1}]}
   :process/stages [{:stage/id :open :guards []}
                    {:stage/id :done :after [:open] :stage/sticky? true
                     :guards [[:fact [:result]]]}]})

(defn- counting
  "[result counts]: f's result and how often each of `vars` was entered
  meanwhile, by var, with the arguments of every call under ::args."
  [vars f]
  (let [counts (atom (zipmap vars (repeat 0)))
        args (atom {})]
    (with-redefs-fn
      (into {} (for [v vars
                     :let [real @v]]
                 [v (fn [& xs]
                      (swap! counts update v inc)
                      (swap! args update v (fnil conj []) xs)
                      (apply real xs))]))
      (fn [] [(f) (assoc @counts ::args @args)]))))

(defn- seeded-store!
  "A file store holding a ticket for each id of `ids`, plus entries of
  the tickets directory that are no ticket: a file, a directory whose
  name is no uuid, and a file whose name is one."
  [ids]
  (let [{:keys [root store]} (h/temp-store!)]
    (doseq [id ids]
      (h/seed-ticket! store {:ticket (parse-uuid id) :at (java.time.Instant/now)}))
    (spit (io/file root "tickets" ".gitkeep") "")
    (.mkdirs (io/file root "tickets" "not-a-ticket"))
    (spit (io/file root "tickets" "0b0b0b0b-0000-4000-8000-000000000000") "")
    {:root root :store store}))

(def ^:private ids
  ["aaaa0000-0000-4000-8000-000000000001"
   "aaaa0000-0000-4000-8000-000000000002"
   "aaaa1111-0000-4000-8000-000000000003"
   "b0000000-0000-4000-8000-000000000004"
   "c0000000-0000-4000-8000-000000000005"])

(deftest the-prefix-lookup-answers-like-the-filtered-listing
  (let [{:keys [store]} (seeded-store! ids)
        listed (store/ticket-ids store)]
    (is (= (set ids) (set (map str listed))) "the stray entries are no tickets")
    (doseq [p (concat ["" "a" "aaaa" "aaaa0000" "aaaa1" "b" "0" "0b0b" "z" "AAAA" "aaaa0000-0000-4000-8000-00000000000"]
                      ids)]
      (testing (pr-str p)
        (is (= (filterv #(str/starts-with? (str %) p) listed)
               (store/ticket-ids-with-prefix store p))
            "the same ids in the same order")))))

(deftest a-prefix-lookup-stats-only-the-directories-it-matches
  (let [{:keys [store]} (seeded-store! ids)
        stats (fn [f] (get (second (counting [#'file/ticket-dir?] f)) #'file/ticket-dir?))]
    (is (= 6 (stats #(store/ticket-ids store)))
        "the full listing stats every entry named like a ticket")
    (is (= 1 (stats #(store/ticket-ids-with-prefix store "b0"))))
    (is (= 1 (stats #(store/ticket-ids-with-prefix store (first ids)))) "a full id")
    (is (= 2 (stats #(store/ticket-ids-with-prefix store "aaaa0"))))
    (is (= 1 (stats #(store/ticket-ids-with-prefix store "0b0b"))) "a file named like a ticket")
    (is (zero? (stats #(store/ticket-ids-with-prefix store "zzzz"))))))

(defn- resolve-in
  "{:id :exit :err} of resolve-id over `s` for `ref`, its die trapped."
  [s ref]
  (let [err (java.io.StringWriter.)
        exit (volatile! nil)
        id (binding [*err* err
                     core/*exit-fn* (fn [c] (vreset! exit c) (throw (ex-info "exit" {})))]
             (try (core/resolve-id s ref)
                  (catch clojure.lang.ExceptionInfo _ nil)))]
    {:id (some-> id str) :exit @exit :err (str err)}))

(deftest resolution-refuses-unknown-and-ambiguous-prefixes-as-before
  (let [{:keys [store]} (seeded-store! ids)]
    (is (= {:id (nth ids 3) :exit nil :err ""} (resolve-in store "b")))
    (is (= {:id (nth ids 2) :exit nil :err ""} (resolve-in store (nth ids 2))))
    (is (= {:id nil :exit 1
            :err (str "no ticket starting with 'zzzz' — `tik ls` lists open tickets,"
                      " `tik ls --all` everything\n")}
           (resolve-in store "zzzz")))
    (is (= {:id nil :exit 1
            :err (str "no ticket starting with '0b0b' — `tik ls` lists open tickets,"
                      " `tik ls --all` everything\n")}
           (resolve-in store "0b0b"))
        "a file named like a ticket is no ticket")
    (is (= {:id nil :exit 1
            :err (str "'aaaa' matches 3 tickets — add more characters:\n  "
                      (str/join "\n  " (take 3 ids)) "\n")}
           (resolve-in store "aaaa")))
    (is (nil? (core/resolve-id-soft store "aaaa0")) "two matches resolve softly to nothing")
    (is (= (first ids) (str (core/resolve-id-soft store "aaaa0000-0000-4000-8000-000000000001"))))))

(defn- run [root & args]
  (h/with-cli-root root #(cli/run-argv (mapv str args))))

(defn- tik! [root & args]
  (let [r (apply run root args)]
    (when-not (zero? (:exit r))
      (throw (ex-info (str "tik " (first args) " failed: " (:err r)) r)))
    (:out r)))

(defn- linked-store!
  "A store of `task-process` tickets: :up unsettled, :done settled, and
  :down depending on :up, following :done, relating to :up by a prefix
  and mentioning a ticket no store holds. Returns the ids by key plus :root."
  []
  (let [root (h/temp-dir! "tik-lookup")]
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "task.edn") (pr-str task-process))
    (.mkdirs (io/file root "tickets"))
    (let [new! #(str/trim (first (str/split-lines
                                  (tik! root "new" "task" "--title" % "--actor" "seb"))))
          ids (into {} (for [k [:up :done :down]] [k (new! (name k))]))]
      (tik! root "set" (:done ids) "result=shipped" "--actor" "seb")
      (doseq [link [(str "link.depends-on=" (:up ids))
                    (str "link.follows=" (:done ids))
                    (str "link.relates-to=" (subs (:up ids) 0 8))
                    "link.mentions=deadbeef-0000-0000-0000-000000000000"]]
        (tik! root "set" (:down ids) link "--actor" "seb"))
      (assoc ids :root root))))

(defn- status [root id fmt]
  (reset! core/cache-state {})
  (apply run root "status" (concat fmt ["--" id])))

(deftest status-resolves-each-id-once
  (let [{:keys [root down up done]} (linked-store!)]
    (doseq [fmt [[] ["--format=json"]]]
      (testing (pr-str fmt)
        (let [[r counts] (counting [#'core/matching-ticket-ids] #(status root down fmt))
              refs (map (comp str second) (get-in counts [::args #'core/matching-ticket-ids]))]
          (is (zero? (:exit r)) (:err r))
          (is (str/includes? (:out r) "deadbeef") "the dangling link is shown")
          (is (= (sort [down up done (subs up 0 8) "deadbeef-0000-0000-0000-000000000000"])
                 (sort refs))
              "its own id and each distinct link target, once each"))))))

(deftest status-reads-one-cache-entry-per-link-instead-of-the-cache-file
  (let [{:keys [root down up]} (linked-store!)
        cache (io/file root ".derived-cache.json")
        reads [#'core/read-cache-file #'cache-row/read-entry]]
    (doseq [fmt [[] ["--format=json"]]]
      (testing (pr-str fmt)
        (io/delete-file cache true)
        (let [[cold counts] (counting reads #(status root down fmt))]
          (is (zero? (:exit cold)) (:err cold))
          (is (.isFile cache) "the rows a cold status derived are written back")
          (is (= 1 (get counts #'core/read-cache-file)) "a miss reads the whole cache once")
          (is (zero? (get counts #'cache-row/read-entry)) "there is no file to read an entry of")
          (let [[warm counts] (counting reads #(status root down fmt))]
            (is (= cold warm) "the cached rows show the same status")
            (is (zero? (get counts #'core/read-cache-file)) "every link's entry hits")
            (is (= 3 (get counts #'cache-row/read-entry))
                "one entry read for each link that resolves: :up by id and by prefix, :done")))))
    (testing "an entry outdated by a later event is a miss"
      (status root down [])
      (tik! root "set" up "result=shipped" "--actor" "seb")
      (let [[stale counts] (counting reads #(status root down []))
            fresh (do (io/delete-file cache true) (status root down []))]
        (is (zero? (:exit stale)) (:err stale))
        (is (= 1 (get counts #'core/read-cache-file)) "the miss reads the whole cache")
        (is (str/includes? (:out stale) "(done)") "the upstream shows its new stage")
        (is (= fresh stale) "as a status derived without a cache shows it")))))

(deftest a-cache-entry-reads-like-the-whole-file
  (let [f (h/temp-file! "cache" ".json")]
    (spit f (str "{\"a\":{\"fp\":\"x\",\"row\":{\"title\":\"one\",\"depth\":2,\"n\":[1,2.5,null,true]}},"
                 "\"b\":[{\"c\":\"\\u00e9\\\"\"}],\"a\":{\"fp\":\"y\"}}"))
    (is (= {"fp" "y"} (cache-row/read-entry f "a")) "a repeated key keeps its last value")
    (is (= [{"c" "é\""}] (cache-row/read-entry f "b")))
    (is (nil? (cache-row/read-entry f "z")))
    (spit f "{\"a\":{\"fp\":\"x\",\"row\":{\"title\":\"one\"}},\"b\":")
    (is (thrown? Exception (cache-row/read-entry f "a"))
        "a file the full parse refuses is refused even after the entry")
    (spit f "[[\"a\",1]]")
    (is (thrown? Exception (cache-row/read-entry f "a")))))
