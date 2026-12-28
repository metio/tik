;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.row-lens-test
  "The lenses that read a ticket's settled state, title or links from its
  derivation cache row (unmet dependencies, plan) answer exactly what
  deriving the ticket answers: with a warm
  cache, a missing or unreadable one, a row whose ticket has gained an
  event since, a forged row whose fingerprint does not match, and a row
  whose time-guarded verdict has run out."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.harness :as h]
            [tik.inspect :as inspect]
            [tik.next :as next-lens]
            [tik.query :as query]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.nio.file Files)
           (java.time Duration Instant)))

(defn- forget-rows!
  "Drop every derivation cache row this JVM holds in memory, so the next
  lookup reads the cache file as a fresh command would."
  []
  (reset! core/cache-state {})
  (dc/clear!))

(use-fixtures :each (fn [f] (forget-rows!) (f) (forget-rows!)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- run [root & args]
  (h/with-cli-root root #(cli/run-argv (mapv str args))))

(defn- tik! [root & args]
  (let [r (apply run root args)]
    (when-not (zero? (:exit r))
      (throw (ex-info (str "tik " (first args) " failed: " (:err r)) r)))
    (:out r)))

(defn- new-ticket! [root & args]
  (str/trim (first (str/split-lines (apply tik! root "new" args)))))

(defn- in-store
  "Call f with the store at `root`, bound the way a command binds it."
  [root f]
  (binding [core/*root* (str root)]
    (f (core/the-store))))

(defn- uid
  "A ticket id as the store names it: the uuid of an id the CLI printed."
  [id]
  (if (string? id) (parse-uuid id) id))

(defn- plus ^Instant [^Instant t ^String d] (.plus t (Duration/parse d)))

(defn- created-at [s id]
  (reduce (fn [^Instant a ^Instant b] (if (.isBefore a b) a b))
          (map :event/at (store/events s (uid id)))))

;; ------------------------------------------------------------ reference

(defn- derived-settled?
  "Whether ticket `id` is settled at `t`, derived from its log."
  [s t id]
  (let [{:keys [process events roles]} (core/ticket-ctx s (uid id))]
    (next-lens/settled? process events t roles)))

(defn- derived-unmet-deps
  "unmet-deps with every upstream derived from its log, never read from
  a cached row."
  [s t id]
  (inspect/unmet-links (core/link-facts (:state (core/ticket-ctx s (uid id))))
                       #(core/resolve-id-soft s %)
                       #(derived-settled? s t %)))

(defn- agrees?
  "Does unmet-deps answer for ticket `id` at `t` what deriving answers?"
  [s t id]
  (= (derived-unmet-deps s t id) (inspect/unmet-deps s t (uid id))))

;; ------------------------------------------------------------- fixtures

(def ^:private task-process
  "A ticket settles once [:result] is set."
  {:process/id :task :process/version 1 :process/guard-vocab 2
   :lint {:runbooks :off}
   :process/facts {[:result] [:string {:min 1}]}
   :process/stages [{:stage/id :open}
                    {:stage/id :done :after [:open] :stage/sticky? true
                     :guards [[:fact [:result]]]}]})

(def ^:private window-process
  "A ticket settles only while read between one and two hours after its
  creation, and no event of its own falls into that window, so the
  settled verdict comes from the instant of the read alone."
  {:process/id :window :process/version 1 :process/guard-vocab 2
   :lint {:runbooks :off}
   :process/stages [{:stage/id :open}
                    {:stage/id :done :after [:open] :stage/sticky? true
                     :guards [[:elapsed-since :ticket/create "PT1H"]
                              [:not [:elapsed-since :ticket/create "PT2H"]]]}]})

(defn- store-with!
  "A store holding the definitions `procs`, each in its named file."
  [procs]
  (let [root (h/temp-dir! "tik-rows")]
    (.mkdirs (io/file root "tickets"))
    (doseq [p procs]
      (io/make-parents (io/file root "processes" "x"))
      (spit (io/file root "processes" (str (name (:process/id p)) ".edn")) (pr-str p)))
    root))

(defn- dependency-store!
  "A store with an unsettled upstream `up`, a settled upstream `done`,
  a ticket `down` that depends on `up` and a ticket `free` that depends
  on `done`."
  []
  (let [root (store-with! [task-process])
        up (new-ticket! root "task" "--title" "up" "--actor" "seb")
        done (new-ticket! root "task" "--title" "done" "--actor" "seb")
        down (new-ticket! root "task" "--title" "down" "--actor" "seb")
        free (new-ticket! root "task" "--title" "free" "--actor" "seb")]
    (tik! root "set" done "result=shipped" "--actor" "seb")
    (tik! root "set" down (str "link.depends-on=" up) "--actor" "seb")
    (tik! root "set" free (str "link.depends-on=" done) "--actor" "seb")
    {:root root :up up :done done :down down :free free}))

(defn- write-rows!
  "Write the derivation cache file of the store at `root` as the next
  command would find it: every ticket's row at `t`."
  [root t]
  (in-store root
            (fn [s]
              (doseq [id (store/ticket-ids s)] (core/ticket-row s t id))
              (core/cache-flush!)))
  (forget-rows!))

(defn- cache-file ^File [root]
  (in-store root (fn [_] (core/cache-file))))

(defn- blocking [s t id]
  (set (map (comp str :tid) (inspect/unmet-deps s t (uid id)))))

;; ------------------------------------------------------------ agreement

(defn- fixture-stores
  "The repository's own store and every corpus case that holds tickets,
  each as a copy whose events carry composite signatures derivation
  credits (h/credited-copy!)."
  []
  (map h/credited-copy!
       (concat [(io/file repo)]
               (filter #(.isDirectory (io/file ^File % "tickets"))
                       (.listFiles (io/file repo "corpus"))))))

(deftest unmet-deps-from-rows-are-unmet-deps-derived-on-every-fixture-ticket
  (doseq [root (fixture-stores)]
    (testing (str root)
      (in-store root
                (fn [s]
                  (let [t (core/now)
                        ids (for [id (sort-by str (store/ticket-ids s))
                                  :when (nil? (:error (core/ticket-row s t id)))]
                              id)]
                    (is (seq ids))
                    (doseq [id ids]
                      (is (agrees? s t id) (str id)))))))))

(deftest a-cached-row-answers-as-the-derivation-does
  (let [{:keys [root up down free]} (dependency-store!)]
    (write-rows! root (core/now))
    (is (.isFile (cache-file root)))
    (in-store root
              (fn [s]
                (let [t (core/now)]
                  (is (agrees? s t down))
                  (is (agrees? s t free))
                  (is (= #{up} (blocking s t down)))
                  (is (empty? (blocking s t free))))))))

(deftest a-missing-or-unreadable-cache-derives
  (let [{:keys [root up down]} (dependency-store!)]
    (testing "no cache file"
      (io/delete-file (cache-file root) true)
      (in-store root (fn [s] (let [t (core/now)]
                               (is (agrees? s t down))
                               (is (= #{up} (blocking s t down)))))))
    (testing "a cache file that does not parse"
      (forget-rows!)
      (spit (cache-file root) "{not json")
      (in-store root (fn [s] (let [t (core/now)]
                               (is (agrees? s t down))
                               (is (= #{up} (blocking s t down)))))))))

(deftest a-row-is-not-read-once-its-ticket-gained-an-event
  (let [{:keys [root up down]} (dependency-store!)]
    (write-rows! root (core/now))
    (tik! root "set" up "result=shipped" "--actor" "seb")
    (forget-rows!)
    (in-store root
              (fn [s]
                (let [t (core/now)]
                  (is (agrees? s t down))
                  (is (empty? (blocking s t down))
                      "the upstream settled after its row was written"))))))

(deftest a-forged-row-whose-fingerprint-does-not-match-is-not-read
  (let [{:keys [root up down]} (dependency-store!)
        cheshire-parse (requiring-resolve 'cheshire.core/parse-string)
        cheshire-emit (requiring-resolve 'cheshire.core/generate-string)]
    (write-rows! root (core/now))
    (let [entries (cheshire-parse (slurp (cache-file root)))
          forged (-> entries
                     (assoc-in [up "fp"] "0000")
                     (assoc-in [up "row" "settled?"] true))]
      (spit (cache-file root) (cheshire-emit forged)))
    (in-store root
              (fn [s]
                (let [t (core/now)]
                  (is (agrees? s t down))
                  (is (= #{up} (blocking s t down))
                      "a row claiming settled under another fingerprint is derived again"))))))

(deftest a-row-whose-time-window-closed-is-derived-again
  (let [root (store-with! [task-process window-process])
        up (new-ticket! root "window" "--title" "up" "--actor" "seb")
        down (new-ticket! root "task" "--title" "down" "--actor" "seb")]
    (tik! root "set" down (str "link.depends-on=" up) "--actor" "seb")
    (in-store root
              (fn [s]
                (let [c (created-at s up)]
                  (doseq [[d settled?] [["PT30M" false] ["PT90M" true] ["PT3H" false]]
                          :let [t (plus c d)]]
                    (is (= settled? (derived-settled? s t up)) d)
                    (is (agrees? s t down) d)
                    (is (= (if settled? #{} #{up}) (blocking s t down)) d)))))))

(deftest status-at-an-instant-reads-no-row
  (let [root (store-with! [task-process window-process])
        up (new-ticket! root "window" "--title" "up" "--actor" "seb")
        down (new-ticket! root "task" "--title" "down" "--actor" "seb")
        c (in-store root (fn [s] (created-at s up)))
        status #(tik! root "status" down "--at" (str (plus c %)))]
    (tik! root "set" down (str "link.depends-on=" up) "--actor" "seb")
    (is (not (re-find #"blocked:" (status "PT90M")))
        "inside the window the upstream is settled")
    (is (re-find #"blocked:" (status "PT30M"))
        "before it, the row written at the later instant is not read")
    (is (re-find #"blocked:" (status "PT3H"))
        "and after it")))

;; ----------------------------------------------------------------- plan

(defn- derived-plan-graph
  "plan-graph with every ticket derived from its log, never read from a
  cached row."
  [s t]
  (let [ctx (into {} (map (juxt :id identity)) (core/all-ticket-ctx s))
        ids (vec (keys ctx))]
    {:edges (into {}
                  (for [id ids]
                    [id (->> (core/link-facts (:state (ctx id)))
                             (filter #(= :depends-on (:rel %)))
                             (map #(or (core/resolve-id-soft s (:target %)) (:target %)))
                             set)]))
     :settled (set (for [id ids
                         :let [{:keys [process events roles]} (ctx id)]
                         :when (next-lens/settled? process events t roles)]
                     id))
     :title (fn [n] (if-let [c (ctx n)] (core/display-title (:state c)) (str n)))}))

(defn- plan-view
  "A plan graph as plain data: its edges, settled set and the title of
  every node an edge names, as text, since every view of the plan prints
  a title with `str` and a title fact like `title=renamed` derives to the
  keyword `:renamed`."
  [{:keys [edges settled title]}]
  {:edges edges
   :settled settled
   :titles (into {} (for [n (into (set (keys edges)) cat (vals edges))] [n (str (title n))]))})

(defn- plan-agrees?
  "Does plan-graph at `t` answer what deriving every ticket answers?"
  [s t]
  (= (plan-view (derived-plan-graph s t)) (plan-view (query/plan-graph s t))))

(defn- copy-tree!
  "Copy `src` (a file or directory) to `dest`, skipping symbolic links."
  [^File src ^File dest]
  (cond
    (Files/isSymbolicLink (.toPath src)) nil
    (.isDirectory src) (do (.mkdirs dest)
                           (doseq [^File c (.listFiles src)]
                             (copy-tree! c (io/file dest (.getName c)))))
    (.isFile src) (do (io/make-parents dest) (io/copy src dest))))

(defn- fixture-copies
  "A temp copy of every fixture store, so the cache file plan writes
  stays out of the checkout."
  []
  (for [^File root (fixture-stores)
        :let [dest (h/temp-dir! "tik-rows-copy")]]
    (do (doseq [n ["tickets" "processes" "actors" "roles.edn" "signatures.edn" "pq-signers"]
                :let [src (io/file root n)]
                :when (.exists src)]
          (copy-tree! src (io/file dest n)))
        dest)))

(deftest plan-from-rows-is-plan-derived-on-every-fixture-store
  (doseq [root (fixture-copies)]
    (testing (str root)
      (in-store root (fn [s] (is (plan-agrees? s (core/now)))))
      (forget-rows!)
      (in-store root (fn [s] (is (plan-agrees? s (core/now)))
                       "and again from the rows the first plan wrote")))))

(deftest plan-from-rows-agrees-over-cached-missing-stale-and-forged-rows
  (let [{:keys [root up done down free]} (dependency-store!)
        settled #(in-store root (fn [s] (:settled (query/plan-graph s (core/now)))))]
    (testing "rows written by an earlier command"
      (write-rows! root (core/now))
      (in-store root (fn [s] (is (plan-agrees? s (core/now)))))
      (forget-rows!)
      (is (= #{(uid done)} (settled))))
    (testing "no cache file"
      (forget-rows!)
      (io/delete-file (cache-file root) true)
      (in-store root (fn [s] (is (plan-agrees? s (core/now))))))
    (testing "a cache file that does not parse"
      (forget-rows!)
      (spit (cache-file root) "{not json")
      (in-store root (fn [s] (is (plan-agrees? s (core/now))))))
    (testing "a forged row under another fingerprint"
      (forget-rows!)
      (write-rows! root (core/now))
      (let [parse (requiring-resolve 'cheshire.core/parse-string)
            emit (requiring-resolve 'cheshire.core/generate-string)]
        (spit (cache-file root)
              (emit (-> (parse (slurp (cache-file root)))
                        (assoc-in [up "fp"] "0000")
                        (assoc-in [up "row" "settled?"] true)
                        (assoc-in [up "row" "title"] "forged")))))
      (in-store root (fn [s] (is (plan-agrees? s (core/now)))))
      (forget-rows!)
      (is (= #{(uid done)} (settled))))
    (testing "a ticket that gained events since its row was written"
      (forget-rows!)
      (write-rows! root (core/now))
      (tik! root "set" up "result=shipped" "--actor" "seb")
      (tik! root "set" free (str "link.depends-on=" down) "--actor" "seb")
      (tik! root "set" down "title=renamed" "--actor" "seb")
      (in-store root (fn [s] (is (plan-agrees? s (core/now)))))
      (forget-rows!)
      (is (= #{(uid done) (uid up)} (settled))))))

(deftest plan-from-rows-agrees-across-a-time-window
  (let [root (store-with! [task-process window-process])
        up (new-ticket! root "window" "--title" "up" "--actor" "seb")
        down (new-ticket! root "task" "--title" "down" "--actor" "seb")]
    (tik! root "set" down (str "link.depends-on=" up) "--actor" "seb")
    (in-store root
              (fn [s]
                (let [c (created-at s up)]
                  (doseq [d ["PT30M" "PT90M" "PT3H"]]
                    (is (plan-agrees? s (plus c d)) d)))))))

(deftest plan-from-rows-reads-a-map-target-from-the-log
  (let [{:keys [root up down]} (dependency-store!)]
    (tik! root "set" down (str "link.depends-on={:ticket #uuid \"" up "\" :store \"elsewhere\"}")
          "--actor" "seb")
    (write-rows! root (core/now))
    (in-store root (fn [s] (is (plan-agrees? s (core/now)))))))
