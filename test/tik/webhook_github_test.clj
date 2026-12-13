;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.webhook-github-test
  "tik-server's GitHub webhook: a delivery is authenticated before a byte
  of it is read as JSON, and an authenticated one is handed to the tik
  CLI as a file."
  (:require [briko.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.harness :as h]
            [tik.loopback-http :as lh]
            [tik.store.protocol :as store]
            [tik.webhook-github :as wh])
  (:import (java.io ByteArrayInputStream)
           (java.util.concurrent CountDownLatch TimeUnit)
           (javax.crypto Mac)
           (javax.crypto.spec SecretKeySpec)))

(defn- sign [secret ^String body]
  (let [mac (doto (Mac/getInstance "HmacSHA256")
              (.init (SecretKeySpec. (.getBytes ^String secret "UTF-8") "HmacSHA256")))]
    (str "sha256=" (str/join (map #(format "%02x" (bit-and % 0xff))
                                  (.doFinal mac (.getBytes body "UTF-8")))))))

(deftest webhook_signatures_authenticate_the_body
  (let [body "{\"action\":\"completed\"}"
        bytes (.getBytes body "UTF-8")]
    (is (wh/valid-signature? "s3cret" bytes (sign "s3cret" body)))
    (is (not (wh/valid-signature? "s3cret" bytes (sign "other" body))))
    (is (not (wh/valid-signature? "s3cret" (.getBytes "{}" "UTF-8") (sign "s3cret" body))))
    (is (not (wh/valid-signature? "s3cret" bytes nil)))
    (is (not (wh/valid-signature? "" bytes (sign "x" body))) "an empty secret authenticates nothing")))

(defn- req [sig kind ^String body]
  {:request-method :post
   :headers (cond-> {"x-github-event" kind} sig (assoc "x-hub-signature-256" sig))
   :body (ByteArrayInputStream. (.getBytes body "UTF-8"))})

(deftest only_an_authenticated_delivery_of_a_synced_kind_is_handed_on
  (let [submitted (atom [])
        handler (wh/handler "s3cret" #(swap! submitted conj (String. ^bytes % "UTF-8")))]
    (is (= 401 (:status (handler (req nil "workflow_run" "{}")))))
    (is (= 401 (:status (handler (req (sign "wrong" "{}") "workflow_run" "{}")))))
    (is (= 200 (:status (handler (req (sign "s3cret" "{}") "ping" "{}")))))
    (is (= 204 (:status (handler (req (sign "s3cret" "{}") "push" "{}")))))
    (is (= 405 (:status (handler (assoc (req (sign "s3cret" "{}") "workflow_run" "{}") :request-method :get)))))
    (is (empty? @submitted) "nothing unauthenticated, unsynced or misdirected was handed on")
    (is (= 202 (:status (handler (req (sign "s3cret" "{\"a\":1}") "workflow_run" "{\"a\":1}")))))
    (is (= ["{\"a\":1}"] @submitted) "the positive control: the raw body is handed on")
    (testing "a body past the limit is refused before its signature is computed"
      (let [big (str/join (repeat (inc wh/max-delivery-bytes) "x"))]
        (is (= 413 (:status (handler (req (sign "s3cret" big) "workflow_run" big)))))))))

(deftest a_delivery_reaches_the_cli_as_a_file_that_is_removed_after
  (let [seen (atom nil)
        done (CountDownLatch. 1)
        submit! (wh/syncer "/s/github.edn" nil
                           (fn [argv]
                             (let [f (java.io.File. ^String (nth argv 3))]
                               (reset! seen {:argv argv :body (slurp f) :exists? (.isFile f)}))
                             (.countDown done)
                             0))]
    (submit! (.getBytes "{\"action\":\"completed\"}" "UTF-8"))
    (is (.await done 5 TimeUnit/SECONDS))
    (let [{:keys [argv body exists?]} @seen]
      (is (= ["bridge" "github" "--delivery"] (subvec argv 0 3)))
      (is (= ["--config" "/s/github.edn"] (subvec argv 4)))
      (is exists?)
      (is (= "{\"action\":\"completed\"}" body))
      (Thread/sleep 200)
      (is (not (.exists (java.io.File. ^String (nth argv 3)))) "the file is gone once the run ended"))))

(deftest the_cli_syncs_only_a_delivery_its_config_covers
  (let [{:keys [root]} (h/temp-store!)
        cfg (io/file root "github.edn")
        delivery (io/file root "delivery.json")
        dest (io/file root "processes" "ci-failure.edn")]
    (io/make-parents dest)
    (io/copy (io/file "processes/ci-failure.edn") dest)
    (spit cfg (pr-str {:repos ["metio/tik"] :actions {}}))
    (spit delivery "{\"action\":\"requested\",\"repository\":{\"full_name\":\"metio/tik\",\"default_branch\":\"main\"},\"workflow_run\":{\"head_branch\":\"main\"}}")
    (let [r (h/with-cli-root root #(cli/run-argv ["bridge" "github" "--delivery" (str delivery) "--config" (str cfg)]))]
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:out r) "nothing to sync") "a run that has not completed asks for no sync"))
    (testing "a delivery file past the limit is refused"
      (with-open [o (java.io.RandomAccessFile. delivery "rw")] (.setLength o (inc (* 8 1024 1024))))
      (let [r (h/with-cli-root root #(cli/run-argv ["bridge" "github" "--delivery" (str delivery) "--config" (str cfg)]))]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "larger than"))))))

(defn- failed-run
  "A failed run of workflow 7 on metio/tik main, `minutes` ago."
  [minutes]
  (let [at (str (.minusSeconds (java.time.Instant/now) (* 60 minutes)))]
    {:id 1001 :run_number 1 :run_attempt 1 :conclusion "failure" :workflow_id 7
     :name "verify" :event "push" :head_sha (format "%040d" 1) :head_branch "main"
     :display_title "commit 1" :actor {:login "dev"}
     :repository {:id 42 :full_name "metio/tik"}
     :html_url "https://github.com/metio/tik/actions/runs/1001"
     :created_at at :run_started_at at}))

(deftest a_delivery_is_synced_as_the_actor_the_webhook_runs_as
  (testing "the webhook hands its --actor to the delivery child"
    (is (= ["bridge" "github" "--delivery" "/d.json" "--config" "/s/github.edn" "--actor" "ci"]
           (wh/delivery-argv "/s/github.edn" "/d.json" "ci")))
    (is (= ["bridge" "github" "--delivery" "/d.json" "--config" "/s/github.edn"]
           (wh/delivery-argv "/s/github.edn" "/d.json" nil))
        "without --actor the config's actor stands"))
  (let [{:keys [root] s :store} (h/temp-store!)
        cfg (io/file root "github.edn")
        dest (io/file root "processes" "ci-failure.edn")
        argv (atom nil)
        done (CountDownLatch. 1)
        submit! (wh/syncer (str cfg) "ci" (fn [a] (reset! argv a) (.countDown done) 0))]
    (io/make-parents dest)
    (io/copy (io/file "processes/ci-failure.edn") dest)
    (submit! (.getBytes "{}" "UTF-8"))
    (is (.await done 5 TimeUnit/SECONDS))
    (lh/with-server
      (fn [{:keys [path]}]
        (if (= "/repos/metio/tik/actions/workflows/7/runs" path)
          {:status 200 :headers {"content-type" "application/json"}
           :body (json/write-string {:workflow_runs [(failed-run 30)]})}
          {:status 404 :body "{}"}))
      (fn [base _]
        (spit cfg (pr-str {:repos ["metio/tik"] :actions {} :actor "github"
                           :api base :token "t"}))
        (let [delivery (io/file root "delivery.json")
              _ (spit delivery (json/write-string
                                {:action "completed"
                                 :repository {:full_name "metio/tik" :default_branch "main"}
                                 :workflow_run {:head_branch "main" :workflow_id 7}}))
              a (assoc @argv 3 (str delivery))
              r (h/with-cli-root root #(cli/run-argv a))
              events (mapcat #(store/events s %) (store/ticket-ids s))]
          (is (zero? (:exit r)) (str (:out r) (:err r)))
          (is (seq events) "the failed run minted a ticket")
          (is (= #{"ci"} (set (map :event/actor events)))
              "every event is authored as the webhook's --actor, not the config's"))))))
