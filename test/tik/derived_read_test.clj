;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.derived-read-test
  "The derived reads of the sync API (ADR 0062 section 3): each answers
  the EDN text the CLI's lens prints against the same store, with
  receipts naming what it was derived from, and only behind the
  connection assertion."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.walk :as walk]
            [clojure.test :refer [deftest is testing]]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.dag :as dag]
            [tik.derivation-cache :as dc]
            [tik.event :as event]
            [tik.explain :as explain]
            [tik.harness :as h]
            [tik.mcp-auth :as auth]
            [tik.serve :as serve]
            [tik.stage :as stage]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.store.sqlite :as sqlite]
            [tik.store.sqlite-jdbc :as jdbc]
            [tik.sync-wire :as wire]
            [tik.verify :as verify])
  (:import (java.io InputStream)
           (java.sql DriverManager)
           (java.net URLEncoder)
           (java.time Duration Instant)))

(def ^:private url "http://127.0.0.1:7777/s/t")

(defn- server
  "Store t of a multi-store router holding three :track tickets: one only
  created, one with facts, one that depends on the first."
  []
  (let [{:keys [root store]} (h/temp-store!)
        ks (into {} (for [n ["alice" "srv"]] [n (str (:file (h/composite-key! (str "dr-" n))))]))
        [a b c :as tickets] (vec (repeatedly 3 random-uuid))
        at #(Instant/parse (str "2026-12-0" % "T00:00:00Z"))]
    (spit (io/file root "actors")
          (str/join (for [n ["alice" "srv"]] (str (h/composite-actors-line n (str "dr-" n)) "\n"))))
    (h/signs-no-definitions! root)
    (doseq [[i t] (map-indexed vector tickets)]
      (h/seed-ticket! store {:ticket t :at (at (inc i)) :title (str "ticket " i)}))
    (doseq [[t path value] [[b [:owner] "alice"] [b [:note] "a fact"] [c [:link :depends-on] (str a)]]]
      (store/append! store (event/assert-fact {:ticket t :actor "alice" :at (at 5)
                                               :parents (dag/heads (store/events store t))
                                               :path path :value value})))
    {:root (str root) :keys ks :tickets tickets
     :router (serve/store-router {:host "127.0.0.1" :port 7777
                                  :stores {"t" {:ctx {:name "t" :root (str root) :actor "srv"}
                                                :origin url :board? false}}})}))

(defn- ask
  "GET `path` below the store's v1/ as `actor`, or with no assertion when
  `actor` is nil; the status and the decoded body."
  [srv actor path]
  (let [[p q] (str/split path #"\?" 2)
        r ((:router srv) {:request-method :get :uri (str "/s/t/v1/" p) :query-string q
                          :headers (cond-> {"host" "127.0.0.1:7777"}
                                     actor (assoc "authorization"
                                                  (auth/mint {:key (get-in srv [:keys actor]) :actor actor
                                                              :origin url :now (Instant/now)
                                                              :ttl (Duration/ofMinutes 5)})))})
        b (:body r)
        bs (cond (instance? InputStream b) (.readAllBytes ^InputStream b)
                 (string? b) (.getBytes ^String b "UTF-8")
                 :else (byte-array 0))]
    {:status (:status r)
     :body (try (wire/decode bs) (catch clojure.lang.ExceptionInfo _ (String. ^bytes bs "UTF-8")))}))

(defn- cli-out [srv & argv]
  (let [res (binding [core/*root* (:root srv)] (cli/run-argv (vec argv)))]
    (is (zero? (:exit res)) (:err res))
    (:out res)))

(defn- on-sqlite
  "`srv` after its store moved into a SQLite database: the same events,
  sidecars and definitions behind the same router."
  [srv]
  (let [r (binding [core/*root* (:root srv)] (cli/run-argv ["store" "migrate" "--to" "sqlite"]))]
    (is (zero? (:exit r)) (:err r))
    (is (.isFile (io/file (:root srv) "tik.db")))
    (dc/clear!)
    srv))

(defn- store-of
  "The store behind `srv`, whichever backend holds it."
  [srv]
  (binding [core/*root* (:root srv)] (core/the-store)))

(defn- quiet
  "The inbox EDN `text` without :stale-ms, which grows with the clock
  between two reads."
  [text]
  (walk/postwalk #(if (map? %) (dissoc % :stale-ms) %) (edn/read-string {:default (fn [_ v] v)} text)))

(deftest every-derived-read-needs-an-assertion
  (let [srv (server)
        t (str (first (:tickets srv)))]
    (doseq [p [(str "status/" t) (str "explain/" t) (str "log/" t) "tickets" "tickets?all=true" "next"]]
      (is (= 401 (:status (ask srv nil p))) p))))

(defn- status-answers-what-the-cli-prints [srv]
  (doseq [t (:tickets srv)
          :let [{:keys [status body]} (ask srv "alice" (str "status/" t))]]
    (is (= 200 status) (pr-str body))
    (is (= (cli-out srv "status" (str t) "--edn") (get body "edn")) (str t)))
  (testing "a unique prefix names its ticket, as the CLI resolves it"
    (let [t (str (first (:tickets srv)))]
      (is (= (cli-out srv "status" t "--edn")
             (get-in (ask srv "alice" (str "status/" (subs t 0 8))) [:body "edn"]))))))

(deftest status-answers-what-tik-status-edn-prints
  (status-answers-what-the-cli-prints (server)))

(deftest status-answers-what-tik-status-edn-prints-on-a-sqlite-store
  (status-answers-what-the-cli-prints (on-sqlite (server))))

(defn- the-other-lenses-answer-what-the-cli-prints* [srv]
  (let [t (str (second (:tickets srv)))]
    (is (= (cli-out srv "explain" t "--edn") (get-in (ask srv "alice" (str "explain/" t)) [:body "edn"])))
    (is (= (cli-out srv "log" t "--edn") (get-in (ask srv "alice" (str "log/" t)) [:body "edn"])))
    (is (= (cli-out srv "ls" "--edn" "--all") (get-in (ask srv "alice" "tickets?all=true") [:body "edn"])))
    (is (= (cli-out srv "ls" "--edn" "--where" "fact:owner=alice")
           (get-in (ask srv "alice" "tickets?where=fact%3Aowner%3Dalice") [:body "edn"])))
    (doseq [where ["stage=:open" "actor=alice" "~note" "not fact:owner" "waits-on=alice or" "unsigned"]
            :let [{:strs [edn receipts]} (:body (ask srv "alice" (str "tickets?where=" (URLEncoder/encode ^String where "UTF-8"))))]]
      (is (= (cli-out srv "ls" "--edn" "--where" where) edn) where)
      (is (= (sort (map (comp str :id) (edn/read-string {:default (fn [_ v] v)} edn)))
             (map #(get % "ticket") receipts))
          where))
    (is (= (quiet (cli-out srv "next" "--edn" "--actor" "alice")) (quiet (get-in (ask srv "alice" "next") [:body "edn"])))
        "the inbox of the actor the assertion proved")))

(deftest the-other-lenses-answer-what-the-cli-prints
  (the-other-lenses-answer-what-the-cli-prints* (server)))

(deftest the-other-lenses-answer-what-the-cli-prints-on-a-sqlite-store
  (the-other-lenses-answer-what-the-cli-prints* (on-sqlite (server))))

(deftest a-served-listing-names-the-roles-each-ticket-waits-on
  (let [srv (server)
        s (fstore/file-store (:root srv))
        rows (fn [path]
               (into {} (map (juxt :id :waits-on))
                     (edn/read-string {:default (fn [_ v] v)} (get-in (ask srv "alice" path) [:body "edn"]))))
        proc {:process/id :asking :process/version 1 :process/guard-vocab 2
              :process/roles {:verifier {:members ["alice"]}}
              :process/facts {[:done] :any}
              :process/stages [{:stage/id :open :waits-on :verifier}
                               {:stage/id :done :after [:open] :stage/sticky? true :guards [[:fact [:done]]]}]}
        hash (binding [core/*root* (:root srv)] (core/archive-process! proc))
        [open settled] (repeatedly 2 random-uuid)
        at (Instant/parse "2026-12-06T00:00:00Z")]
    (doseq [t [open settled]]
      (h/sign-event! s (store/append! s (event/create-ticket {:ticket t :actor "alice" :at at :title "asks"
                                                              :process :asking :process-hash hash}))))
    (h/sign-event! s (store/append! s (event/assert-fact {:ticket settled :actor "alice" :at at :path [:done] :value true
                                                          :parents (dag/heads (store/events s settled))})))
    (is (= (cli-out srv "ls" "--edn" "--all") (get-in (ask srv "alice" "tickets?all=true") [:body "edn"])))
    (is (= {open [:verifier] settled []} (select-keys (rows "tickets?all=true") [open settled])))
    (is (= {open [:verifier]} (rows "tickets?where=waits-on%3D%3Averifier")))
    (is (= [[]] (distinct (vals (dissoc (rows "tickets") open)))) "a :track ticket waits on nobody")))

(deftest a-served-listing-names-the-tickets-it-left-out
  (let [srv (server)
        [a b _] (:tickets srv)
        real core/ticket-ctx
        evolve stage/evolve
        listing #(:body (ask srv "alice" "tickets?where=stage%3D%3Aopen"))]
    (is (= [] (get (listing) "skipped")) "nothing left out")
    (is (not (contains? (:body (ask srv "alice" "next")) "skipped")) "a field of the listing alone")
    (dc/clear!)
    (with-redefs [core/ticket-ctx (fn [s id & more]
                                    (if (= a id) (throw (ex-info "cannot read" {})) (apply real s id more)))
                  stage/evolve (fn [p events & more]
                                 (if (= b (:event/ticket (first events)))
                                   (throw (ex-info "cannot derive" {}))
                                   (apply evolve p events more)))]
      (let [{:strs [edn skipped]} (listing)]
        (is (= (sort-by #(get % "ticket") [{"ticket" (str a) "reason" "cannot read"}
                                           {"ticket" (str b) "reason" "cannot derive"}])
               skipped))
        (is (not-any? #{a b} (map :id (edn/read-string {:default (fn [_ v] v)} edn))))))))

(deftest the-inbox-gives-no-receipt-for-a-ticket-it-could-not-explain
  (let [srv (server)
        real explain/explain
        [a] (:tickets srv)
        receipts #(set (map (fn [r] (get r "ticket")) (get-in (ask srv "alice" "next") [:body "receipts"])))
        every (receipts)]
    (is (= (set (map str (:tickets srv))) every))
    (dc/clear!)
    (with-redefs [explain/explain (fn [p events & more]
                                    (if (= a (:event/ticket (first events)))
                                      (throw (ex-info "boom" {}))
                                      (apply real p events more)))]
      (is (= (disj every (str a)) (receipts))))))

(deftest a-receipt-names-the-heads-and-definition-it-derived-from
  (let [srv (server)
        s (fstore/file-store (:root srv))
        t (second (:tickets srv))
        body (:body (ask srv "alice" (str "status/" t)))
        data (edn/read-string {:default (fn [_ v] v)} (get body "edn"))]
    (is (= [{"ticket" (str t)
             "heads" (vec (sort (map str (dag/heads (store/events s t)))))
             "definition" (some-> (get-in data [:rules :hash]) str)}]
           (get body "receipts")))
    (is (string? (get body "trust")))
    (is (= (set (map str (:tickets srv)))
           (set (map #(get % "ticket") (get-in (ask srv "alice" "tickets?all=true") [:body "receipts"])))))))

(deftest a-read-that-names-nothing-is-refused-in-words
  (let [srv (server)]
    (is (= 404 (:status (ask srv "alice" "status/ffffffff"))))
    (is (= 404 (:status (ask srv "alice" "status/"))))
    (let [{:keys [status body]} (ask srv "alice" "tickets?where=stage%3D%3Adone%20not")]
      (is (= 400 status) (pr-str body)))))

(def ^:private reviewed
  "A ticket is approved once a member of :approver signed [:ok]."
  {:process/id :reviewed :process/version 1 :process/guard-vocab 2
   :process/roles {:approver {:members ["alice"]}}
   :process/facts {[:ok] :any}
   :process/stages [{:stage/id :open}
                    {:stage/id :approved :after [:open] :stage/sticky? true
                     :guards [[:signed-by :approver [:ok]]]}]})

(defn- lens-tickets!
  "Adds to `srv`'s store one ticket per state a single-ticket lens words
  differently, and returns their ids by that state: a fact that is
  :disputed, :retracted and :conflicted, an :uncredited event beside a
  credited one, an :incomplete log, a :roled ticket whose next step only
  alice may take and which links to all of the others, and an
  :underivable ticket, whose create event nobody signed."
  [srv]
  (let [s (fstore/file-store (:root srv))
        at #(Instant/parse (format "2026-12-10T00:00:%02dZ" %))
        heads #(dag/heads (store/events s %))
        write! #(h/sign-event! s (store/append! s %))
        seed! (fn [title] (:event/ticket (h/seed-ticket! s {:actor "alice" :at (at 0) :title title})))
        owned! (fn [title]
                 (let [t (seed! title)]
                   (write! (event/assert-fact {:ticket t :actor "alice" :at (at 1) :parents (heads t)
                                               :path [:owner] :value "alice"}))
                   t))
        disputed (owned! "disputed")
        retracted (owned! "retracted")
        conflicted (seed! "conflicted")
        uncredited (owned! "uncredited")
        incomplete (seed! "incomplete")
        roled (random-uuid)
        underivable (:event/ticket (h/seed-ticket! s {:actor "alice" :at (at 0) :title "unsigned" :sign? false}))
        hash (binding [core/*root* (:root srv)] (core/archive-process! reviewed))]
    (write! (event/dispute-fact {:ticket disputed :actor "srv" :at (at 2) :parents (heads disputed)
                                 :path [:owner] :reason "not hers"}))
    (write! (event/retract-fact {:ticket retracted :actor "alice" :at (at 2) :parents (heads retracted)
                                 :path [:owner]}))
    (let [base (heads conflicted)]
      (doseq [[actor value] [["alice" "one"] ["srv" "two"]]]
        (write! (event/assert-fact {:ticket conflicted :actor actor :at (at 3) :parents base
                                    :path [:owner] :value value}))))
    (store/append! s (event/assert-fact {:ticket uncredited :actor "alice" :at (at 2) :parents (heads uncredited)
                                         :path [:note] :value "nobody signed this"}))
    (write! (event/assert-fact {:ticket incomplete :actor "alice" :at (at 2)
                                :parents (conj (set (heads incomplete)) (str "sha256-" (str/join (repeat 64 "0"))))
                                :path [:owner] :value "alice"}))
    (write! (event/create-ticket {:ticket roled :actor "alice" :at (at 0) :title "roled"
                                  :process :reviewed :process-hash hash}))
    (doseq [[i target] (map-indexed vector [disputed retracted conflicted uncredited incomplete underivable])]
      (write! (event/assert-fact {:ticket roled :actor "alice" :at (at (+ 10 i)) :parents (heads roled)
                                  :path [:link (keyword (str "rel-" i))] :value (str target)})))
    {:disputed disputed :retracted retracted :conflicted conflicted :uncredited uncredited
     :incomplete incomplete :roled roled :underivable underivable}))

(defn- data-of [text]
  (edn/read-string {:default (fn [_ v] v)} text))

(defn- status-and-explain-answer-what-the-cli-prints
  "The assertions that `srv` answers status and explain of `tickets`
  (`lens-tickets!`) as the CLI prints them."
  [srv {:keys [disputed retracted conflicted uncredited incomplete roled underivable]}]
  (let [status #(get-in (ask srv "alice" (str "status/" %)) [:body "edn"])
        owner #(get-in (data-of (status %)) [:facts [:owner] :status])]
    (testing "the fixture holds each state"
      (is (= :disputed (owner disputed)))
      (is (= :retracted (owner retracted)))
      (is (= :conflicted (owner conflicted)))
      (is (seq (:uncredited (data-of (status uncredited)))))
      (is (seq (:missing-parents (data-of (status incomplete)))))
      (is (= 6 (count (:links (data-of (status roled)))))))
    (doseq [[what t] {"disputed" disputed "retracted" retracted "conflicted" conflicted
                      "uncredited" uncredited "incomplete" incomplete "roled" roled}
            round ["derived for the request" "answered from the warm record"]]
      (testing (str what ", " round)
        (is (= (cli-out srv "status" (str t) "--edn") (status t)))
        (is (= (cli-out srv "explain" (str t) "--edn")
               (get-in (ask srv "alice" (str "explain/" t)) [:body "edn"])))))
    (testing "explain for another registered actor"
      (doseq [who ["alice" "srv"]
              t [roled uncredited]]
        (is (= (cli-out srv "explain" (str t) "--edn" "--actor" who)
               (get-in (ask srv "alice" (str "explain/" t "?actor=" who)) [:body "edn"]))
            (str who " " t)))
      (is (not= (get-in (ask srv "alice" (str "explain/" roled "?actor=alice")) [:body "edn"])
                (get-in (ask srv "alice" (str "explain/" roled "?actor=srv")) [:body "edn"]))
          "only alice may take the next step"))
    (testing "a receipt of each names the heads the store holds"
      (let [s (store-of srv)]
        (doseq [t [disputed conflicted incomplete roled]
                lens ["status" "explain" "log" "actions"]]
          (is (= [(vec (sort (map str (dag/heads (store/events s t)))))]
                 (map #(get % "heads") (get-in (ask srv "alice" (str lens "/" t)) [:body "receipts"])))
              (str lens " " t)))))
    (testing "a ticket that does not derive fails on both, and never answers an empty frontier"
      (doseq [lens ["status" "explain"]
              round [1 2]]
        (let [cli (binding [core/*root* (:root srv)] (cli/run-argv [lens (str underivable) "--edn"]))
              {:keys [status body]} (ask srv "alice" (str lens "/" underivable))]
          (is (not (zero? (:exit cli))) (str lens " " round))
          (is (str/includes? (:err cli) "derives nothing"))
          (is (not= 200 status) (str lens " " round ": " (pr-str body))))))))

(deftest status-and-explain-answer-what-the-cli-prints-whatever-a-ticket-holds
  (let [srv (server)]
    (status-and-explain-answer-what-the-cli-prints srv (lens-tickets! srv))))

(deftest status-and-explain-answer-what-the-cli-prints-on-a-sqlite-store
  (let [srv (server)
        tickets (lens-tickets! srv)]
    (status-and-explain-answer-what-the-cli-prints (on-sqlite srv) tickets)))

(defn- store-reads
  "[result seen]: f's result and what it did to the SQLite layer
  meanwhile: :connections opened, the tickets `sqlite/raw-rows` was
  asked for under :raw-rows, and [sql params] of every statement that
  read under :statements."
  [f]
  (let [seen (atom {:connections 0 :raw-rows [] :statements []})
        connect @#'jdbc/connect
        raw-rows sqlite/raw-rows
        reading (fn [real]
                  (fn [db sql & params]
                    (swap! seen update :statements conj [sql (vec params)])
                    (apply real db sql params)))]
    (with-redefs [jdbc/connect (fn [& args] (swap! seen update :connections inc) (apply connect args))
                  sqlite/raw-rows (fn [& [_ t :as args]] (swap! seen update :raw-rows conj (str t)) (apply raw-rows args))
                  jdbc/query (reading jdbc/query)
                  jdbc/query-generation (reading jdbc/query-generation)
                  jdbc/query-blob (reading jdbc/query-blob)]
      [(f) @seen])))

(defn- event-bytes-read
  "The statements of `seen` that read the bytes of an event, but those
  that read ticket `t` or one of its events, `ids`."
  [{:keys [statements]} t ids]
  (remove (fn [[sql params]]
            (or (not (re-find #"bytes" sql))
                (not (re-find #"FROM events" sql))
                (and (= "SELECT id, hex(bytes) FROM events WHERE ticket=?" sql)
                     (= t (first params)))
                (and (= "SELECT bytes FROM events WHERE id=?" sql)
                     (contains? ids (first params)))))
          statements))

(defn- kept-server
  "`(server)` on a SQLite store that holds `n` tickets and no other, each
  under an archived definition, since a record is kept only under one."
  [n]
  (let [srv (server)
        s (fstore/file-store (:root srv))
        hash (binding [core/*root* (:root srv)] (core/archive-process! reviewed))
        tickets (vec (repeatedly n random-uuid))]
    (doseq [t (:tickets srv)]
      (h/delete-tree! (io/file (:root srv) "tickets" (str t))))
    (doseq [t tickets]
      (h/sign-event! s (store/append! s (event/create-ticket
                                         {:ticket t :actor "alice" :at (Instant/parse "2026-12-06T00:00:00Z")
                                          :title (str "kept " t) :process :reviewed :process-hash hash}))))
    (assoc (on-sqlite srv) :tickets tickets)))

(deftest a-warm-request-on-a-sqlite-store-opens-no-connection-and-reads-no-event
  (doseq [n [10 200]]
    (testing (str n " tickets")
      (let [srv (kept-server n)
            t (str (first (:tickets srv)))
            cursor (get-in (ask srv "alice" "heads") [:body "cursor"])
            paths [(str "status/" t) (str "explain/" t) "tickets" "tickets?all=true"
                   "tickets?where=process%3Dreviewed" "next" "heads" (str "changes?since=" cursor)]
            statements (atom {})]
        (doseq [p paths]
          (is (= 200 (:status (ask srv "alice" p))) p))
        (doseq [p paths]
          (testing p
            (let [[{:keys [status]} seen] (store-reads #(ask srv "alice" p))]
              (is (= 200 status))
              (is (zero? (:connections seen)) "the kept connections answer")
              (is (every? #{t} (:raw-rows seen)) "no ticket but the one asked for is read")
              (is (empty? (event-bytes-read seen t #{})))
              (swap! statements assoc p (count (:statements seen))))))
        (when (= 200 n)
          (is (every? #(< (long %) 20) (vals @statements))
              (str "no statement per ticket: " (pr-str @statements))))
        (testing "an event on one ticket reads that ticket alone"
          (let [s (store-of srv)
                e (event/assert-fact {:ticket (first (:tickets srv)) :actor "alice"
                                      :at (Instant/parse "2026-12-07T00:00:00Z")
                                      :parents (dag/heads (store/events s t)) :path [:ok] :value true})
                _ (h/sign-event! s (store/append! s e))
                ids (into #{} (map :event/id) (store/events s t))]
            (doseq [p [(str "status/" t) "tickets?all=true"]]
              (let [[{:keys [status body]} seen] (store-reads #(ask srv "alice" p))]
                (is (= 200 status))
                (is (zero? (:connections seen)))
                (is (every? #{t} (:raw-rows seen)))
                (is (empty? (event-bytes-read seen t ids)))
                (when (str/starts-with? p "status")
                  (is (seq (:raw-rows seen)) "the changed ticket is derived again")
                  (is (str/includes? (get body "edn") ":approved")))))))
        (testing "control: a cold cache shows in the counts"
          (dc/clear!)
          (jdbc/close-kept!)
          (let [[{:keys [status]} seen] (store-reads #(ask srv "alice" "tickets?all=true"))]
            (is (= 200 status))
            (is (pos? (:connections seen)))
            (is (= (set (map str (:tickets srv))) (set (:raw-rows seen))))))))))

(deftest a-write-to-a-warm-sqlite-store-shows-in-every-answer
  (let [srv (kept-server 3)
        s (store-of srv)
        [a b c] (:tickets srv)
        body #(let [{:keys [status body]} (ask srv "alice" %)]
                (is (= 200 status) (pr-str body))
                body)
        listing #(get (body "tickets?all=true") "edn")
        fact (fn [t] (event/assert-fact {:ticket t :actor "alice" :at (Instant/parse "2026-12-07T00:00:00Z")
                                         :parents (dag/heads (store/events s t)) :path [:ok] :value true}))
        stored (fn [t] {"ticket" (str t)
                        "heads" (vec (sort (dag/heads (store/events s t))))
                        "sidecars" (count (store/sidecar-names s t))})
        shows! (fn [what named write!]
                 (testing what
                   (listing)
                   (let [cursor (get (body "heads") "cursor")]
                     (write!)
                     (let [warm (listing)
                           changed (get (body (str "changes?since=" cursor)) "tickets")
                           held (set (store/ticket-ids s))
                           rows (filter #(held (parse-uuid (get % "ticket"))) (get (body "heads") "tickets"))]
                       (is (= (mapv stored named) changed) "changes names what was written")
                       (is (= (set (map stored held)) (set rows)) "heads answers what the store holds")
                       (is (= held (set (map :id (data-of warm)))) "tickets lists what the store holds")
                       (dc/clear!)
                       (is (= warm (listing)) "as a fresh derivation does")
                       warm))))]
    (is (str/includes? (shows! "a signed approval" [a] #(h/sign-event! s (store/append! s (fact a)))) ":approved"))
    (shows! "a row written by another connection" [b]
            #(let [e (fact b)]
               (with-open [conn (DriverManager/getConnection (str "jdbc:sqlite:" (io/file (:root srv) "tik.db")))
                           ps (.prepareStatement conn "INSERT INTO events(id,ticket,bytes) VALUES(?,?,?)")]
                 (.setString ps 1 (:event/id e))
                 (.setString ps 2 (str b))
                 (.setBytes ps 3 (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8"))
                 (.executeUpdate ps))))
    (shows! "a ticket that lost its last event" []
            #(store/quarantine! s c (mapv :event/id (store/events s c))))))

(deftest an-unchanged-ticket-is-not-read-again-without-file-keys
  (with-redefs [jdbc/file-key (fn [path] (if (.isFile (io/file path)) ::jdbc/keyless ::jdbc/absent))]
    (jdbc/close-kept!)
    (let [srv (kept-server 3)
          cursor (get-in (ask srv "alice" "heads") [:body "cursor"])]
      (ask srv "alice" "tickets?all=true")
      (let [[r seen] (store-reads #(ask srv "alice" "tickets?all=true"))]
        (is (= 200 (:status r)))
        (is (= [] (:raw-rows seen))))
      (is (= [] (get-in (ask srv "alice" (str "changes?since=" cursor)) [:body "tickets"]))))))

(deftest a-row-whose-ticket-is-no-uuid-is-named
  (let [srv (kept-server 1)
        s (store-of srv)]
    (jdbc/exec! (str (io/file (:root srv) "tik.db")) "INSERT INTO events VALUES ('x', 'no-uuid', 'x')")
    (binding [core/*root* (:root srv)]
      (is (= {:reason :store/corrupt :value "no-uuid"}
             (try (dc/listing-pass s nil) (catch clojure.lang.ExceptionInfo e (ex-data e))))))
    (is (not (str/includes? (pr-str (ask srv "alice" "heads")) "unsafe identifier")))))

(defn- on-legacy-sqlite
  "`srv` after its file store became a tik.db as a release without change
  numbers wrote one: the tables and indexes of that schema, every event
  and sidecar a row with its exact bytes. Written through a connection of its own, so
  the store under test meets the file as it would after an upgrade."
  [srv]
  (let [s (fstore/file-store (:root srv))
        tickets (vec (store/ticket-ids s))
        events (vec (for [t tickets, e (store/events s t)]
                      [(:event/id e) (str t) (store/event-bytes s t (:event/id e))]))
        sidecars (vec (for [t tickets, n (store/sidecar-names s t)]
                        [n (str t) (store/read-sidecar s t n)]))]
    (with-open [c (DriverManager/getConnection (str "jdbc:sqlite:" (io/file (:root srv) "tik.db")))
                st (.createStatement c)]
      (doseq [sql ["CREATE TABLE events (id TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"
                   "CREATE INDEX events_ticket ON events(ticket)"
                   "CREATE TABLE sidecars (name TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"
                   "CREATE INDEX sidecars_ticket ON sidecars(ticket)"
                   "CREATE TABLE quarantine (id TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"
                   "CREATE TABLE quarantine_sidecars (name TEXT PRIMARY KEY, ticket TEXT NOT NULL, bytes BLOB NOT NULL)"]]
        (.execute st sql))
      (doseq [[table key rows] [["events" "id" events] ["sidecars" "name" sidecars]]]
        (with-open [ps (.prepareStatement c (str "INSERT INTO " table "(" key ",ticket,bytes) VALUES(?,?,?)"))]
          (doseq [[k t ^bytes bs] rows]
            (.setString ps 1 k)
            (.setString ps 2 t)
            (.setBytes ps 3 bs)
            (.executeUpdate ps)))))
    (h/delete-tree! (io/file (:root srv) "tickets"))
    (dc/clear!)
    srv))

(deftest a-database-of-an-earlier-release-answers-what-the-file-store-answered
  (let [srv (server)
        tickets (lens-tickets! srv)
        ids (concat (:tickets srv) (vals (dissoc tickets :underivable)))
        lenses (fn [] (into {} (for [t ids, lens ["status" "explain"]]
                                 [[lens t] {:cli (cli-out srv lens (str t) "--edn")
                                            :served (get-in (ask srv "alice" (str lens "/" t)) [:body "edn"])}])))
        ;; the rows of a listing come in the backend's ticket order
        listing #(set (data-of (get-in (ask srv "alice" "tickets?all=true") [:body "edn"])))
        from-files (lenses)
        listed (listing)
        db (str (io/file (:root srv) "tik.db"))]
    (on-legacy-sqlite srv)
    (is (empty? (jdbc/query (sqlite/read-only-db db) "SELECT name FROM sqlite_master WHERE name LIKE 'ticket_heads%'")))
    (jdbc/close-kept!)
    (testing "the first answers, which open the database and fill its change numbers"
      (is (= from-files (lenses)))
      (is (= listed (listing))))
    (is (= (count (store/ticket-ids (store-of srv)))
           (count (jdbc/query db "SELECT ticket FROM ticket_heads_v1"))))
    (testing "and the warm ones"
      (is (= from-files (lenses)))
      (is (= listed (listing))))
    (status-and-explain-answer-what-the-cli-prints srv tickets)))

;; ------------------------------------------------------------ registries

(defn- registry-server
  "`server` whose store also holds registry tickets: two plain ones, one
  whose create event nobody signed, so nothing derives, and one with a
  second, later create event that names another process, so the fold
  drops the first. :registries holds their ids, :tickets the others."
  []
  (let [{:keys [root] :as srv} (server)
        s (fstore/file-store root)
        [_ _ _ shadowed :as registries] (vec (repeatedly 4 random-uuid))
        at #(Instant/parse (str "2026-12-0" % "T00:00:00Z"))
        seed! #(h/seed-ticket! s (merge {:at (at 1) :title "keys" :process :identity-registry} %))]
    (io/copy (io/file "processes/identity-registry.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "identity-registry.edn"))
    (doseq [[t sign?] (map vector registries [true true false true])]
      (seed! {:ticket t :sign? sign?}))
    (h/seed-ticket! s {:ticket shadowed :at (at 2) :title "shadow"})
    (assoc srv :registries registries)))

(defn- registries-of [srv]
  (let [{:keys [status body]} (ask srv "alice" "registries")]
    (is (= 200 status) (pr-str body))
    (get body "registries")))

(deftest registries-names-exactly-the-tickets-the-trust-scan-finds
  (let [srv (registry-server)
        s (fstore/file-store (:root srv))
        scanned #(sort (map (comp str first) (verify/registry-tickets s)))]
    (is (= (sort (map str (:registries srv))) (scanned)) "the scan finds every fixture registry")
    (is (= (scanned) (registries-of srv)) "derived now")
    (is (= (scanned) (registries-of srv)) "answered warm")
    (testing "a registry minted after the records were warm"
      (h/seed-ticket! s {:at (Instant/parse "2026-12-07T00:00:00Z") :process :identity-registry})
      (is (= 5 (count (scanned))))
      (is (= (scanned) (registries-of srv))))))

(deftest a-registry-that-does-not-derive-stays-in-the-answer
  (let [srv (registry-server)
        real @#'dc/derive-record
        broken #{(first (:registries srv)) (first (:tickets srv))}]
    (dc/clear!)
    (with-redefs-fn {#'dc/derive-record (fn [s t id opts]
                                          (if (broken id) (throw (RuntimeException. "no")) (real s t id opts)))}
      #(is (= (sort (map str (:registries srv))) (registries-of srv))))))

(deftest registries-of-a-store-without-one-is-empty-and-needs-an-assertion
  (let [srv (server)]
    (is (= [] (registries-of srv)))
    (is (= 401 (:status (ask srv nil "registries"))))))

(deftest next-waiting-on-self-refuses-malformed-parameters
  (let [srv (server)]
    (doseq [q ["paths=foo" "paths=%5B%3Aa%5D" "paths=%5B%5B%5D%5D" "paths=%5B" "filters=%5B%3Aa%5D" "filters=%7B%7D"]
            :let [{:keys [status body]} (ask srv "alice" (str "next?waiting=self&" q))]]
      (is (= 400 status) q)
      (is (= "read/malformed" (get body "error")) q))
    (let [{:keys [status body]} (ask srv "alice" "next?waiting=self")]
      (is (= 200 status))
      (is (= {:waiting :self :actor "alice" :tickets []} (edn/read-string (get body "edn"))))
      (is (= [] (get body "receipts"))))
    (is (= 401 (:status (ask srv nil "next?waiting=self"))))))
