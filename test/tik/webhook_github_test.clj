;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.webhook-github-test
  "tik-server's GitHub webhook: a delivery is authenticated before a byte
  of it is read as JSON, and an authenticated one is handed to the tik
  CLI as a file."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.harness :as h]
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
      (let [big (apply str (repeat (inc wh/max-delivery-bytes) "x"))]
        (is (= 413 (:status (handler (req (sign "s3cret" big) "workflow_run" big)))))))))

(deftest a_delivery_reaches_the_cli_as_a_file_that_is_removed_after
  (let [seen (atom nil)
        done (CountDownLatch. 1)
        submit! (wh/syncer "/s/github.edn"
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
