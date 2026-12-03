;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.derivation-cache-test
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

(defn- copy-tree!
  "Copy `src` (a file or directory) to `dest`, skipping symbolic links."
  [^File src ^File dest]
  (cond
    (Files/isSymbolicLink (.toPath src)) nil
    (.isDirectory src) (do (.mkdirs dest)
                           (doseq [^File c (.listFiles src)]
                             (copy-tree! c (io/file dest (.getName c)))))
    (.isFile src) (do (io/make-parents dest) (io/copy src dest))))

(defn- copy-store!
  "A temp copy of the store at `root`."
  [^File root]
  (let [dest (h/temp-dir! "tik-dc-copy")]
    (doseq [n ["tickets" "processes" "actors" "roles.edn" "signatures.edn" "pq-signers"]
            :let [src (io/file root n)]
            :when (.exists src)]
      (copy-tree! src (io/file dest n)))
    dest))

(deftest cached-and-uncached-records-agree-on-every-fixture-ticket
  (doseq [^File d (concat [(io/file repo)]
                          (filter #(.isDirectory (io/file ^File % "tickets"))
                                  (.listFiles (io/file repo "corpus"))))
          :let [root (copy-store! d)]]
    (testing (str d)
      (in-store
       root
       (fn [s]
         (let [t (Instant/now)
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
          :let [root (copy-store! d)]]
    (testing (str d)
      (in-store
       root
       (fn [s]
         (let [t (Instant/now)]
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
                (let [t (Instant/now)]
                  (dc/records s t)
                  (is (zero? (second (derivations #(dc/records s t))))))))))

(deftest a-server-warms-its-records-before-the-first-request
  (let [{:keys [root]} (timed-store!)]
    (in-store root
              (fn [s]
                @(dc/warm-in-background!)
                (is (zero? (second (derivations #(dc/records s (Instant/now))))))))))

(deftest a-new-event-re-derives-its-ticket
  (let [{:keys [root id]} (timed-store!)]
    (in-store root
              (fn [s]
                (dc/records s (Instant/now))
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
                (let [t (Instant/now)]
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
                (let [t (Instant/now)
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
                (let [t (Instant/now)
                      hash (:process-hash (first (:rows (dc/records s t))))]
                  (Files/delete (.toPath (core/by-hash-file hash)))
                  (dc/records s t)
                  (is (= 1 (second (derivations #(dc/records s t))))))))))

(deftest a-ticket-that-left-the-store-leaves-the-cache
  (let [{:keys [root id]} (timed-store!)]
    (in-store root
              (fn [s]
                (dc/records s (Instant/now))
                (h/delete-tree! (io/file root "tickets" id))
                (is (empty? (:rows (dc/records s (Instant/now)))))
                (is (empty? (get-in @dc/state [(str (.getCanonicalFile (io/file root))) :entries])))))))

(deftest a-cleared-cache-derives-the-same-records
  (let [{:keys [root]} (timed-store!)]
    (in-store root
              (fn [s]
                (let [t (Instant/now)
                      warm (dc/records s t)]
                  (dc/clear!)
                  (is (= (:rows warm) (:rows (dc/records s t)))))))))

(deftest horizon-is-the-next-instant-a-time-guard-can-change
  (let [c (Instant/parse "2031-01-01T00:00:00Z")
        events [{:event/at c} {:event/at (plus c "PT10M")}]]
    (is (= (plus c "PT1H") (dc/horizon timed-process events (plus c "PT20M"))))
    (is (= (plus c "PT10M") (dc/horizon timed-process events (plus c "PT5M")))
        "an event not yet reached is a change point")
    (is (nil? (dc/horizon timed-process events (plus c "PT3H"))))
    (is (nil? (dc/horizon (dissoc timed-process :process/stages) events (plus c "PT3H"))))
    (is (= c (dc/horizon {:process/stages [{:guards [[:elapsed-since :ticket/create "soon"]]}]}
                         events c))
        "a duration that does not parse makes the record uncacheable")
    (is (= c (dc/horizon timed-process [{:event/at "2031-01-01T00:00:00Z"}] c))
        "so does an instant that is not an Instant")))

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
    (is (every? #(contains? (first rows) %) [:title :process :reached :facts :blocks :links :heads]))
    (is (not (contains? (first rows) :haystack)))))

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
