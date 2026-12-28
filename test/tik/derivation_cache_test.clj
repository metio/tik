;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.derivation-cache-test
  "The warm derivation cache of a long-running server answers exactly
  what a fresh derivation would, and re-derives a ticket whenever one of
  its inputs changed: a new event, the role register, the actors file,
  time crossing a guard's window, or the archived definition."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.explain :as explain]
            [tik.harness :as h]
            [tik.inspect :as inspect]
            [tik.lint :as lint]
            [tik.query :as query]
            [tik.serve :as serve]
            [tik.stage :as stage]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.nio.file Files)
           (java.time Duration Instant)
           (java.util.zip GZIPInputStream)))

(use-fixtures :each (fn [f] (dc/clear!) (f) (dc/clear!)))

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
  "Call f with `root` bound as the store root, the way a server's store
  context binds it."
  [root f]
  (binding [core/*root* (str root)]
    (f (core/the-store))))

(defn- derivations
  "[result n]: f's result and how many records it derived rather than
  answered from the warm cache."
  [f]
  (let [n (atom 0)
        real @#'dc/derive-record]
    (with-redefs-fn {#'dc/derive-record (fn [& args] (swap! n inc) (apply real args))}
      (fn [] [(f) @n]))))

(def ^:private timed-process
  "One stage waits an hour after creation, another needs an attestation
  no older than an hour, a third needs a signature from :approver."
  {:process/id :timed
   :process/version 1
   :process/guard-vocab 2
   :process/roles {:approver {:members ["seb"]}}
   :process/facts {[:ok] :boolean}
   :process/stages [{:stage/id :open}
                    {:stage/id :waited :after [:open]
                     :guards [[:elapsed-since :ticket/create "PT1H"]]}
                    {:stage/id :fresh :after [:open]
                     :guards [[:attested-within :ci/green "PT1H"]]}
                    {:stage/id :approved :after [:open]
                     :guards [[:signed-by :approver [:ok]]]}]})

(defn- timed-store!
  "A store holding one ticket of `timed-process`, created by ana."
  []
  (let [root (h/temp-dir! "tik-dc")]
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "timed.edn") (pr-str timed-process))
    (.mkdirs (io/file root "tickets"))
    {:root root
     :id (new-ticket! root "timed" "--title" "warm" "--actor" "ana")}))

(defn- created-at [s id]
  (reduce (fn [^Instant a ^Instant b] (if (.isBefore a b) a b))
          (map :event/at (store/events s id))))

(defn- last-at [s id]
  (reduce (fn [^Instant a ^Instant b] (if (.isAfter a b) a b))
          (map :event/at (store/events s id))))

(defn- plus ^Instant [^Instant t ^String d] (.plus t (Duration/parse d)))

(defn- current [s t id]
  (:current (first (filter #(= id (str (:id %))) (:rows (dc/records s t))))))

;; ------------------------------------------------------------ agreement

(def ^:private compared
  "The keys of a record that a fresh derivation computes independently."
  [:title :current :reached :settled? :links :describe :repo :process-id])

(defn- uncached-record
  "Ticket `id`'s record at `t`, derived by the one-shot path: ticket-ctx,
  the stage fixpoint and explain, with no warm state."
  [s t id]
  (let [{:keys [row]} (core/compute-row s t id)
        {:keys [events process roles]} (core/ticket-ctx s id)
        reached (stage/effective-reached process events t roles)]
    (assoc (select-keys (update row :links vec) compared)
           :current (set (:current row))
           :reached (set (:reached row))
           :blocks (vec (explain/explain process events t roles reached)))))

(deftest cached-and-uncached-records-agree-on-every-fixture-ticket
  (doseq [^File d (concat [(io/file repo)]
                          (filter #(.isDirectory (io/file ^File % "tickets"))
                                  (.listFiles (io/file repo "corpus"))))
          :let [root (h/credited-copy! d)]]
    (testing (str d)
      (in-store
       root
       (fn [s]
         (let [t (core/now)
               cold (:rows (dc/records s t))
               [warm n] (derivations #(:rows (dc/records s t)))]
           (is (seq cold) "the population is not empty")
           (when (= d (io/file repo))
             (is (< 100 (count cold)) "the repository's own store is the large population"))
           (is (= cold warm) "a warm answer is the cold answer")
           (is (= n (count (filter #(or (:error %)
                                        (nil? (#'dc/definition-stamp (:process-hash %))))
                                   warm)))
               "every ticket with an archived pin was answered from the cache")
           (doseq [{:keys [id error] :as r} warm
                   :when (not error)]
             (is (= (uncached-record s t id)
                    (-> (select-keys r (conj compared :blocks))
                        (update :links vec)))
                 (str id)))))))))

(deftest the-warm-inbox-is-the-cold-inbox-on-every-fixture-store
  (doseq [^File d (concat [(io/file repo)]
                          (filter #(.isDirectory (io/file ^File % "tickets"))
                                  (.listFiles (io/file repo "corpus"))))
          :let [root (h/credited-copy! d)]]
    (testing (str d)
      (in-store
       root
       (fn [s]
         (let [t (core/now)]
           (doseq [settled? [false true]]
             (is (= (inspect/inbox-tickets s t settled?)
                    (binding [dc/*warm* (dc/request-scope)]
                      (inspect/inbox-tickets s t settled?)))
                 (str "include-settled? " settled?)))))))))

;; ---------------------------------------------------------- invalidation

(deftest a-warm-record-is-answered-without-deriving
  (let [{:keys [root]} (timed-store!)]
    (in-store root
              (fn [s]
                (let [t (core/now)]
                  (dc/records s t)
                  (is (zero? (second (derivations #(dc/records s t))))))))))

(deftest a-server-warms-its-records-before-the-first-request
  (let [{:keys [root]} (timed-store!)]
    (in-store root
              (fn [s]
                @(dc/warm-in-background!)
                (is (zero? (second (derivations #(dc/records s (core/now))))))))))

(deftest a-new-event-re-derives-its-ticket
  (let [{:keys [root id]} (timed-store!)]
    (in-store root
              (fn [s]
                (dc/records s (core/now))
                (tik! root "set" id "ok=true" "--actor" "seb")
                (let [t (plus (last-at s id) "PT1S")
                      [rows n] (derivations #(dc/records s t))]
                  (is (= 1 n))
                  (is (contains? (current s t id) :approved)
                      "seb is the declared approver")
                  (is (= rows (dc/records s t)) "and is warm again"))))))

(deftest a-role-change-re-derives-every-ticket
  (let [{:keys [root id]} (timed-store!)]
    (tik! root "set" id "ok=true" "--actor" "ana")
    (in-store root
              (fn [s]
                (let [t (plus (last-at s id) "PT1S")]
                  (is (not (contains? (current s t id) :approved))
                      "ana is not in :approver")
                  (spit (io/file root "roles.edn") (pr-str {:approver {:members ["ana"]}}))
                  (is (contains? (current s t id) :approved)
                      "the register now names ana")
                  (spit (io/file root "roles.edn") (pr-str {:approver {:members ["seb"]}}))
                  (is (not (contains? (current s t id) :approved))))))))

(deftest an-actors-change-re-derives-every-ticket
  (let [{:keys [root]} (timed-store!)]
    (in-store root
              (fn [s]
                (let [t (core/now)]
                  (dc/records s t)
                  (spit (io/file root "actors") "# nobody yet\n" :append true)
                  (is (= 1 (second (derivations #(dc/records s t)))))
                  (is (zero? (second (derivations #(dc/records s t))))))))))

(deftest time-crossing-elapsed-since-re-derives
  (let [{:keys [root id]} (timed-store!)]
    (in-store root
              (fn [s]
                (let [c (created-at s id)]
                  (is (not (contains? (current s (plus c "PT30M") id) :waited)))
                  (is (zero? (second (derivations #(dc/records s (plus c "PT59M"))))))
                  (is (contains? (current s (plus c "PT1H") id) :waited)
                      "the record ends where the guard's verdict changes"))))))

(deftest time-crossing-attested-within-re-derives
  (let [{:keys [root id]} (timed-store!)]
    (tik! root "attest" id ":ci/green" "--actor" "ana")
    (in-store root
              (fn [s]
                (let [a (last-at s id)]
                  (is (contains? (current s (plus a "PT10M") id) :fresh))
                  (is (contains? (current s (plus a "PT1H") id) :fresh)
                      "an attestation exactly the window old still counts")
                  (is (not (contains? (current s (plus a "PT1H1S") id) :fresh))
                      "and a moment later it does not"))))))

(deftest a-time-guard-is-not-answered-for-an-earlier-instant
  (let [{:keys [root id]} (timed-store!)]
    (in-store root
              (fn [s]
                (let [c (created-at s id)]
                  (is (contains? (current s (plus c "PT2H") id) :waited))
                  (is (not (contains? (current s (plus c "PT30M") id) :waited))
                      "a record is valid from the instant it was derived on"))))))

(deftest an-archived-definition-rewritten-in-place-re-derives
  (let [{:keys [root id]} (timed-store!)]
    (in-store root
              (fn [s]
                (let [t (core/now)
                      hash (:process-hash (first (:rows (dc/records s t))))
                      f (core/by-hash-file hash)
                      looser (update timed-process :process/stages
                                     (fn [stages] (mapv #(if (= :approved (:stage/id %))
                                                           (assoc % :guards [])
                                                           %)
                                                        stages)))]
                  (is (.isFile f))
                  (is (not (contains? (current s t id) :approved)))
                  (spit f (pr-str looser))
                  (.setLastModified f (+ 2000 (.lastModified f)))
                  (is (contains? (current s t id) :approved)
                      "a definition edited in place is a new input"))))))

(deftest a-pin-outside-the-archive-is-never-cached
  (let [{:keys [root]} (timed-store!)]
    (in-store root
              (fn [s]
                (let [t (core/now)
                      hash (:process-hash (first (:rows (dc/records s t))))]
                  (Files/delete (.toPath (core/by-hash-file hash)))
                  (dc/records s t)
                  (is (= 1 (second (derivations #(dc/records s t))))))))))

(deftest a-ticket-that-left-the-store-leaves-the-cache
  (let [{:keys [root id]} (timed-store!)]
    (in-store root
              (fn [s]
                (dc/records s (core/now))
                (h/delete-tree! (io/file root "tickets" id))
                (is (empty? (:rows (dc/records s (core/now)))))
                (is (empty? (get-in @dc/state [(str (.getCanonicalFile (io/file root))) :entries])))))))

(deftest the-standing-of-a-definition-is-judged-again-only-when-an-input-changed
  (let [{:keys [root]} (timed-store!)
        k (h/composite-key! "standing")
        _ (spit (io/file root "actors") (str (h/composite-actors-line "ana" "standing" ["tik-process"]) "\n"))
        _ (spit (io/file root "processes" "broken.edn")
                (pr-str (assoc-in timed-process [:process/stages 1 :after] [:nowhere])))
        judged (atom [])
        lint lint/lint
        publishers core/definition-publishers
        standing (fn [& args]
                   (reset! judged [])
                   (with-redefs [lint/lint (fn [p] (swap! judged conj :lint) (lint p))
                                 core/definition-publishers (fn [hash] (swap! judged conj :publishers) (publishers hash))]
                     (in-store root (fn [_] (apply dc/definition-standing args)))))
        first-answer (standing)]
    (is (= #{"timed" "broken"} (set (keys first-answer))))
    (is (nil? (get-in first-answer ["timed" :lint-error])))
    (is (str/includes? (str (get-in first-answer ["broken" :lint-error])) "nowhere"))
    (is (empty? (get-in first-answer ["timed" :publishers])))
    (testing "nothing changed, so nothing is linted or verified"
      (is (= first-answer (standing)))
      (is (= [] @judged)))
    (testing "a filter answers the selected definitions alone"
      (is (= #{"timed"} (set (keys (standing #(= "timed" (:process %)))))))
      (is (= first-answer (standing)))
      (is (= [] @judged)))
    (testing "a publication signature changes who published it"
      (in-store root (fn [_] (core/publish-definition! (str (:file k)) (get-in first-answer ["timed" :hash]))))
      (is (= #{"ana"} (set (get-in (standing) ["timed" :publishers]))))
      (is (= [:publishers] @judged) "the content is the same, so it is not linted again"))
    (testing "a key that left actors publishes nothing"
      (spit (io/file root "actors") "")
      (is (empty? (get-in (standing) ["timed" :publishers]))))
    (testing "an edited definition has another hash"
      (spit (io/file root "processes" "timed.edn") (pr-str (assoc timed-process :process/version 22)))
      (is (not= (get-in first-answer ["timed" :hash]) (get-in (standing) ["timed" :hash]))))
    (testing "a definition that left the store is forgotten"
      (io/delete-file (io/file root "processes" "broken.edn"))
      (is (= #{"timed"} (set (keys (standing))))))))

(deftest a-cleared-cache-derives-the-same-records
  (let [{:keys [root]} (timed-store!)]
    (in-store root
              (fn [s]
                (let [t (core/now)
                      warm (dc/records s t)]
                  (dc/clear!)
                  (is (= (:rows warm) (:rows (dc/records s t)))))))))

(deftest horizon-is-the-next-instant-a-time-guard-can-change
  (let [c (Instant/parse "2031-01-01T00:00:00Z")
        events [{:event/at c} {:event/at (plus c "PT10M")}]]
    (is (= (plus c "PT1H") (core/horizon timed-process events (plus c "PT20M"))))
    (is (= (plus c "PT10M") (core/horizon timed-process events (plus c "PT5M")))
        "an event not yet reached is a change point")
    (is (nil? (core/horizon timed-process events (plus c "PT3H"))))
    (is (nil? (core/horizon (dissoc timed-process :process/stages) events (plus c "PT3H"))))
    (is (= c (core/horizon {:process/stages [{:guards [[:elapsed-since :ticket/create "soon"]]}]}
                           events c))
        "a duration that does not parse makes the record uncacheable")
    (is (= c (core/horizon timed-process [{:event/at "2031-01-01T00:00:00Z"}] c))
        "so does an instant that is not an Instant")))

(defn- counting
  "[result counts]: f's result and how often each of `vars` was called
  meanwhile, by var name."
  [vars f]
  (let [counts (atom (zipmap (map #(symbol %) vars) (repeat 0)))]
    (with-redefs-fn (into {} (for [v vars
                                   :let [real @v]]
                               [v (fn [& args] (swap! counts update (symbol v) inc) (apply real args))]))
      (fn [] [(f) @counts]))))

;; ------------------------------------------------------ event listings

(deftest a-directory-time-vouches-only-when-old-and-without-packs
  (let [now 1000000]
    (is (dc/quiet-listing? ["a.edn" "b.edn"] (- now dc/racy-ms 1) now))
    (is (not (dc/quiet-listing? ["a.edn"] (- now dc/racy-ms) now))
        "a time within the racy window may share its tick with a later change")
    (is (not (dc/quiet-listing? ["a.edn"] (- now 10) now)))
    (is (not (dc/quiet-listing? ["a.edn" "events.pack 10@5"] 5 now))
        "a pack is rewritten under its own name")
    (is (not (dc/quiet-listing? ["a.edn"] 0 now)) "no directory, no time")))

(defn- age-events-dir!
  "Set ticket `id`'s event directory time an hour back."
  [root id]
  (let [d (io/file root "tickets" id "events")]
    (.setLastModified d (- (System/currentTimeMillis) 3600000))))

(deftest a-quiet-event-directory-is-not-listed-again
  (let [{:keys [root id]} (timed-store!)]
    (age-events-dir! root id)
    (in-store root
              (fn [s]
                (dc/records s (core/now))
                (let [[_ counts] (counting [#'dc/event-token #'dc/derive-record]
                                           #(dc/records s (core/now)))]
                  (is (= {'tik.derivation-cache/event-token 0 'tik.derivation-cache/derive-record 0}
                         counts)))
                (tik! root "set" id "ok=true" "--actor" "seb")
                (let [t (plus (last-at s id) "PT1S")
                      [_ counts] (counting [#'dc/event-token #'dc/derive-record]
                                           #(dc/records s t))]
                  (is (= {'tik.derivation-cache/event-token 1 'tik.derivation-cache/derive-record 1}
                         counts)
                      "a new event changes the directory's time, so it is listed and derived again")
                  (is (contains? (current s t id) :approved)))))))

(deftest a-recently-changed-event-directory-is-listed-every-time
  (let [{:keys [root]} (timed-store!)]
    (in-store root
              (fn [s]
                (dc/records s (core/now))
                (let [[_ counts] (counting [#'dc/event-token #'dc/derive-record]
                                           #(dc/records s (core/now)))]
                  (is (= {'tik.derivation-cache/event-token 1 'tik.derivation-cache/derive-record 0}
                         counts)
                      "listed, because its time is too young to vouch, and answered warm"))))))

;; ---------------------------------------------------------- dependencies

(def ^:private task-process
  "A ticket settles once it records a result."
  {:process/id :task
   :process/version 1
   :process/guard-vocab 1
   :process/facts {[:result] [:string {:min 1}]}
   :process/stages [{:stage/id :open :guards []}
                    {:stage/id :done :after [:open] :stage/sticky? true
                     :guards [[:fact [:result]]]}]})

(defn- dependency-store!
  "A store of `task-process` tickets: :up unsettled, :done settled, and
  downstream tickets naming :up by full id (:full) and by prefix
  (:prefix), a ticket no store holds (:dangling), and :done (:ready)."
  []
  (let [root (h/temp-dir! "tik-dc-dep")
        mk #(new-ticket! root "task" "--title" % "--actor" "seb")]
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "task.edn") (pr-str task-process))
    (.mkdirs (io/file root "tickets"))
    (let [ids (into {} (for [k [:up :done :full :prefix :dangling :ready]] [k (mk (name k))]))]
      (tik! root "set" (:done ids) "result=shipped" "--actor" "seb")
      (doseq [[k target] {:full (:up ids)
                          :prefix (subs (:up ids) 0 8)
                          :dangling "deadbeef-0000-0000-0000-000000000000"
                          :ready (:done ids)}]
        (tik! root "set" (get ids k) (str "link.depends-on=" target) "--actor" "seb"))
      (assoc ids :root root))))

(defn- blocked-titles
  "The titles of the tickets inbox-tickets holds back on an upstream."
  [{:keys [per-ticket]}]
  (set (keep #(when (seq (:blocked-by %)) (:title %)) per-ticket)))

(defn- with-clock-ahead
  "Call f while our clock (core/now) runs two seconds ahead of the wall
  clock, as it does after a burst of writes faster than one per
  millisecond: every event written meanwhile claims an instant later
  than `Instant/now`."
  [f]
  (let [real @#'core/now]
    (with-redefs-fn {#'core/now #(.plusSeconds ^Instant (real) 2)} f)))

(deftest the-warm-inbox-blocks-on-dependencies-as-the-cold-inbox-does
  (with-clock-ahead
    (fn []
      (let [{:keys [root up]} (dependency-store!)]
        (in-store
         root
         (fn [s]
           (let [t (core/now)
                 warm #(binding [dc/*warm* (dc/request-scope)] (inspect/inbox-tickets s %1 %2))]
             (doseq [settled? [false true]]
               (is (= (inspect/inbox-tickets s t settled?) (warm t settled?))
                   (str "include-settled? " settled?)))
             (is (= #{"full" "prefix" "dangling"} (blocked-titles (warm t false)))
                 "an unsettled, a prefix-named and an unknown upstream all block; a settled one does not")
             (tik! root "set" up "result=shipped" "--actor" "seb")
             (let [t (plus (last-at s up) "PT1S")
                   [inbox n] (derivations #(warm t false))]
               (is (= 1 n) "only the upstream that changed is derived again")
               (is (= #{"dangling"} (blocked-titles inbox))
                   "its downstream tickets read its new record in the same request")
               (is (= (inspect/inbox-tickets s t false) inbox))))))))))

;; ------------------------------------------------------- warm requests

(def ^:private reads
  "What a request costs per ticket when it does not answer from the warm
  records: deriving a record, reading a ticket's log and definition, and
  rendering a data body."
  [#'dc/derive-record #'core/ticket-ctx #'core/load-pinned-process
   #'query/cmd-ls #'query/cmd-board])

(deftest a-warm-request-reads-no-unchanged-ticket
  (let [{:keys [root up]} (dependency-store!)
        h (serve/request-handler {:host "127.0.0.1" :port 7777 :board? true})
        uris ["/" "/inbox.edn" "/board.edn" "/tickets.edn"]
        get-all! #(in-store root
                            (fn [_]
                              (mapv (fn [uri]
                                      [uri (:status (h {:uri uri :request-method :get
                                                        :headers {"host" "127.0.0.1:7777"
                                                                  "accept-encoding" "gzip"}}))])
                                    uris)))]
    (get-all!)
    (testing "an unchanged store"
      (let [[statuses counts] (counting reads get-all!)]
        (is (every? #(= 200 (second %)) statuses) (pr-str statuses))
        (is (= (zipmap (map symbol reads) (repeat 0)) counts)
            "no ticket is derived or read and no data body is rendered again")))
    (testing "one new event"
      (tik! root "set" up "result=shipped" "--actor" "seb")
      (let [[_ counts] (counting reads get-all!)]
        (is (= 1 (get counts 'tik.derivation-cache/derive-record))
            "only the changed ticket is derived")
        (is (= 1 (get counts 'tik.cli-core/ticket-ctx)) "and only its log is read")
        (is (= 1 (get counts 'tik.query/cmd-ls)) "the listing is rendered once for its new tag")))))

(deftest a-memoized-body-is-answered-until-its-tag-changes
  (let [bodies (atom {})
        made (atom 0)
        make (fn [] (swap! made inc) {:status 200 :body (str/join (repeat 9000 "x"))})
        zipped #(serve/gzipped {:headers {"accept-encoding" "gzip"}} %)]
    (is (= (serve/memo-body bodies "/a" "t1" make) (serve/memo-body bodies "/a" "t1" make)))
    (is (= 1 @made))
    (is (= (str/join (repeat 9000 "x"))
           (slurp (GZIPInputStream. (:body (zipped (serve/memo-body bodies "/a" "t1" make)))))))
    (is (not (contains? (zipped (serve/memo-body bodies "/a" "t1" make)) ::serve/gzip))
        "the cached compression stays inside the server")
    (serve/memo-body bodies "/a" "t2" make)
    (is (= 2 @made) "a new tag renders again")
    (serve/memo-body bodies "/b" "t2" make)
    (is (= 3 @made) "each uri keeps its own body")))

;; ------------------------------------------------------------------ HTTP

(defn- handler []
  (serve/request-handler {:host "127.0.0.1" :port 7777 :board? true}))

(defn- get! [root uri headers]
  (in-store root
            (fn [_] ((handler) {:uri uri :request-method :get
                                :headers (merge {"host" "127.0.0.1:7777"} headers)}))))

(defn- body-str [{:keys [body headers]}]
  (cond
    (string? body) body
    (= "gzip" (get headers "Content-Encoding"))
    (slurp (GZIPInputStream. ^java.io.InputStream body) :encoding "UTF-8")
    :else (slurp body)))

(deftest the-data-endpoints-answer-304-until-a-ticket-changes
  (let [{:keys [root id]} (timed-store!)]
    (doseq [uri ["/tickets.edn" "/board.edn"]]
      (testing uri
        (let [first-answer (get! root uri {})
              tag (get-in first-answer [:headers "ETag"])]
          (is (= 200 (:status first-answer)))
          (is (str/starts-with? tag "W/\""))
          (is (= 304 (:status (get! root uri {"if-none-match" tag}))))
          (is (= 304 (:status (get! root uri {"if-none-match" (str "\"x\", " tag)}))))
          (tik! root "set" id "ok=true" "--actor" "seb")
          (let [after (get! root uri {"if-none-match" tag})]
            (is (= 200 (:status after)) "a new event is a new tag")
            (is (not= tag (get-in after [:headers "ETag"])))))))))

(deftest board-edn-carries-every-ticket-record
  (let [{:keys [root id]} (timed-store!)
        rows (edn/read-string (body-str (get! root "/board.edn" {})))]
    (is (= [id] (map (comp str :id) rows)))
    (is (= #{:open} (:current (first rows))))
    (is (every? #(contains? (first rows) %) [:title :process :reached :facts :blocks :acts-next :links :heads]))
    (is (= #{} (set (filter (conj dc/selector-only-keys :registry?) (keys (first rows)))))
        "what only a selector or the trust scan reads stays inside")))

(deftest the-data-bodies-leave-out-what-only-the-single-ticket-lenses-read
  (let [{:keys [root id]} (timed-store!)
        record (in-store root #(dc/record % (Instant/now) (parse-uuid id)))]
    (is (= {:version 1 :facts {} :uncredited []} (:lens record)) "the record holds it")
    (doseq [uri ["/board.edn" "/tickets.edn"]
            :let [body (body-str (get! root uri {}))]]
      (testing uri
        (is (not (str/includes? body ":lens")))
        (is (not (str/includes? body ":uncredited")))))
    (testing "the body of /board.edn is the record without those keys, byte for byte"
      (is (= (str (pr-str [(apply dissoc record :registry? dc/selector-only-keys)]) "\n")
             (body-str (get! root "/board.edn" {})))))))

(deftest an-unsettled-record-holds-its-trail-and-no-listing-prints-it
  (let [{:keys [root id]} (timed-store!)
        t (Instant/now)
        record (in-store root #(dc/record % t (parse-uuid id)))]
    (is (= [#{:open}] (map :current (:trail record))))
    (is (= #{:waited :fresh :approved} (:open (peek (:trail record)))))
    (doseq [uri ["/board.edn" "/tickets.edn"]]
      (is (not (str/includes? (body-str (get! root uri {})) ":trail")) uri))
    (doseq [argv [["next" "--edn"] ["ls" "--edn"] ["status" id "--edn"]]]
      (is (not (str/includes? (apply tik! root argv) ":trail")) (pr-str argv)))))

(deftest open-records-are-the-same-warm-and-cold
  (let [root (h/credited-copy! (io/file repo))]
    (in-store
     root
     (fn [s]
       (let [t (core/now)
             cold (dc/open-records s t)
             warm (binding [dc/*warm* (dc/request-scope)] (dc/open-records s t))]
         (is (= cold warm))
         (is (seq (:settled cold)))
         (is (< 10 (count (:open cold))))
         (is (every? :trail (remove :error (:open cold))))
         (is (not-any? :trail (filter :settled? (:rows (dc/records s t))))))))))

(deftest a-large-answer-is-gzipped-for-a-client-that-accepts-it
  (let [{:keys [root]} (timed-store!)]
    (dotimes [i 40] (new-ticket! root "timed" "--title" (str "ticket number " i) "--actor" "ana"))
    (let [plain (get! root "/" {})
          zipped (get! root "/" {"accept-encoding" "br, gzip;q=0.8"})]
      (is (nil? (get-in plain [:headers "Content-Encoding"])))
      (is (= "gzip" (get-in zipped [:headers "Content-Encoding"])))
      (is (= "Accept-Encoding" (get-in zipped [:headers "Vary"])))
      (is (= (str/replace (body-str plain) #"(?i)derived (?:at )?\S+" "")
             (str/replace (body-str zipped) #"(?i)derived (?:at )?\S+" ""))
          "the same board, apart from the instant it was derived at"))))

(deftest etag-comparison-is-weak-and-takes-a-list
  (is (serve/etag-matches? "W/\"abc\"" "abc"))
  (is (serve/etag-matches? "\"abc\"" "abc"))
  (is (serve/etag-matches? "\"x\", W/\"abc\"" "abc"))
  (is (serve/etag-matches? "*" "abc"))
  (is (not (serve/etag-matches? "\"abcd\"" "abc")))
  (is (not (serve/etag-matches? nil "abc"))))
