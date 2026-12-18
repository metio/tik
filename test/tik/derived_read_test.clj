;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.derived-read-test
  "The derived reads of the sync API (ADR 0062 section 3): each answers
  the EDN text the CLI's lens prints against the same store, with
  receipts naming what it was derived from, and only behind the
  connection assertion."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.walk :as walk]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.mcp-auth :as auth]
            [tik.serve :as serve]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.sync-wire :as wire])
  (:import (java.io InputStream)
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

(deftest status-answers-what-tik-status-edn-prints
  (let [srv (server)]
    (doseq [t (:tickets srv)
            :let [{:keys [status body]} (ask srv "alice" (str "status/" t))]]
      (is (= 200 status) (pr-str body))
      (is (= (cli-out srv "status" (str t) "--edn") (get body "edn")) (str t)))
    (testing "a unique prefix names its ticket, as the CLI resolves it"
      (let [t (str (first (:tickets srv)))]
        (is (= (cli-out srv "status" t "--edn")
               (get-in (ask srv "alice" (str "status/" (subs t 0 8))) [:body "edn"])))))))

(deftest the-other-lenses-answer-what-the-cli-prints
  (let [srv (server)
        t (str (second (:tickets srv)))]
    (is (= (cli-out srv "explain" t "--edn") (get-in (ask srv "alice" (str "explain/" t)) [:body "edn"])))
    (is (= (cli-out srv "log" t "--edn") (get-in (ask srv "alice" (str "log/" t)) [:body "edn"])))
    (is (= (cli-out srv "ls" "--edn" "--all") (get-in (ask srv "alice" "tickets?all=true") [:body "edn"])))
    (is (= (cli-out srv "ls" "--edn" "--where" "fact:owner=alice")
           (get-in (ask srv "alice" "tickets?where=fact%3Aowner%3Dalice") [:body "edn"])))
    (is (= (quiet (cli-out srv "next" "--edn" "--actor" "alice")) (quiet (get-in (ask srv "alice" "next") [:body "edn"])))
        "the inbox of the actor the assertion proved")))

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
