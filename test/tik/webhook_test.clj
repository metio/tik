;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.webhook-test
  "Webhook sinks post through the briko.http Transport the CLI hands
  `effects run`, so these tests script the endpoints with briko.http.fake
  and see every request a run sent, without a socket."
  (:require [briko.http.fake :as fake]
            [briko.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [tik.cli :as cli]
            [tik.cli-core :as cli-core]
            [tik.harness :as h])
  (:import (java.time Duration Instant)))

(def ^:private hook
  "A webhook URL whose path is its secret, as Slack's and Discord's are."
  "https://hooks.example.org/services/T000/XXXXsecretXXXX")

(defn- run
  "One in-process CLI invocation of `argv` against the store at `root`,
  every webhook sent through `transport`."
  [root transport & argv]
  (h/with-cli-root root #(cli/run-argv (mapv str argv) {:transport transport})))

(defn- store-with-ticket!
  "A store holding one `track` ticket; {:root :id}."
  [prefix]
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! prefix)
        id (re-find #"[0-9a-f]{8}-[0-9a-f-]{27}"
                    (:out (run root nil "new" "track" "--title" "webhook subject")))]
    {:root root :id id}))

(defn- effects!
  "Run `effects run` against the store at `root` with `sinks` configured."
  [root transport sinks]
  (let [cfg (io/file root "effects.edn")]
    (spit cfg (pr-str {:sinks sinks}))
    (run root transport "effects" "run" "--config" (str cfg))))

(deftest a-webhook-posts-the-transition-as-json-with-the-sink-headers
  (let [{:keys [root id]} (store-with-ticket! "tik-webhook")
        transport (fake/transport [[[:post hook] {:status 204}]])
        r (effects! root transport [{:type :webhook :url hook :headers {"X-Token" "t0ken"}}])
        [call & more] (fake/calls transport)]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (empty? more) "one transition, one request")
    (is (= "application/json" (get-in call [:headers "Content-Type"])))
    (is (= "t0ken" (get-in call [:headers "X-Token"])))
    (is (= id (get (json/parse-string (String. ^bytes (:body call) "UTF-8")) "ticket")))
    (is (zero? (:exit (effects! root (fake/transport []) [{:type :webhook :url hook}])))
        "the ledger keeps a sent transition from being sent again")))

(deftest a-refused-post-is-a-failed-delivery-that-is-retried
  (let [{:keys [root]} (store-with-ticket! "tik-webhook-429")
        r (effects! root (fake/transport [[[:post hook] {:status 429}]]) [{:type :webhook :url hook}])]
    (is (= 1 (:exit r)))
    (is (re-find #"POST https://hooks.example.org → HTTP 429" (:err r)))
    (is (not (str/includes? (:err r) "secret")) "the message never carries the URL's path")
    (let [again (fake/transport [[[:post hook] {:status 200}]])]
      (is (zero? (:exit (effects! root again [{:type :webhook :url hook}]))))
      (is (= 1 (count (fake/calls again))) "the failed transition was sent on the next run"))))

(deftest an-unreachable-or-silent-endpoint-is-a-failed-delivery
  (doseq [[response why] [[(fake/connect-failed) "connect-failed"]
                          [(fake/timed-out) "timeout"]]]
    (let [{:keys [root]} (store-with-ticket! "tik-webhook-down")
          r (effects! root (fake/transport [[[:post hook] response]]) [{:type :webhook :url hook}])]
      (is (= 1 (:exit r)))
      (is (str/includes? (:err r) (str "POST https://hooks.example.org failed (" why ")")))
      (is (not (str/includes? (:err r) "secret"))))))

(deftest a-redirect-is-followed-without-the-sink-headers-across-origins
  (let [{:keys [root]} (store-with-ticket! "tik-webhook-redirect")
        moved "https://elsewhere.example.net/hook"
        transport (fake/transport [[[:post hook] {:status 307 :headers {"location" moved}}]
                                   [[:post moved] {:status 200}]])
        r (effects! root transport [{:type :webhook :url hook :headers {"Authorization" "Bearer t0ken"}}])
        [_ second-hop] (fake/calls transport)]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (= moved (:url second-hop)))
    (is (nil? (get-in second-hop [:headers "Authorization"])) "credentials stay with their origin")))

(deftest a-stage-reached-by-time-alone-is-delivered
  ;; support-request escalates 48 h after creation while no category is
  ;; set, with no event of its own to mark the moment
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! "tik-webhook-elapsed")
        _ (io/copy (io/file "processes" "support-request.edn")
                   (io/file (doto (io/file root "processes") (.mkdirs))
                            "support-request.edn"))
        id (re-find #"[0-9a-f]{8}-[0-9a-f-]{27}"
                    (:out (run root nil "new" "support-request" "--title" "printer on fire")))
        stages-sent (fn [transport]
                      (set (for [call (fake/calls transport)]
                             (get (json/parse-string (String. ^bytes (:body call) "UTF-8"))
                                  "stage"))))
        now (fn [] (Instant/now))
        early (fake/transport [[[:post hook] {:status 204}]])
        _ (is (zero? (:exit (effects! root early [{:type :webhook :url hook}]))))
        late (fake/transport [[[:post hook] {:status 204}]])
        r (with-redefs [cli-core/now #(.plus ^Instant (now) (Duration/ofHours 49))]
            (effects! root late [{:type :webhook :url hook}]))]
    (is (some? id))
    (is (= #{":received"} (stages-sent early)) "not yet escalated at creation")
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (= #{":escalated"} (stages-sent late))
        "49 h later the escalation is sent, once, and :received is not sent again")))
