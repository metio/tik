;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.limits-test
  "The limits of ADR 0050 part 5 that tik-server enforces: a request rate
  per source address before authentication, per-actor requests and bytes,
  events per submit and a blob quota per store, each refused with 429 or
  413 before the work it protects."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.admit :as admit]
            [tik.canonical :as canonical]
            [tik.harness :as h]
            [tik.limits :as limits]
            [tik.mcp-auth :as auth]
            [tik.serve :as serve]
            [tik.sync-wire :as wire])
  (:import (java.io ByteArrayInputStream InputStream)
           (java.time Duration Instant)))

(def ^:private url "http://127.0.0.1:7777/s/t")

(def ^:private clock
  "The nanosecond clock the limiter reads in these tests."
  (atom 0))

(defmacro ^:private with-clock [& body]
  `(do (reset! clock 0)
       (with-redefs [limits/now-nanos (fn [] @clock)]
         (let [res# (do ~@body)] res#))))

(defn- advance! [seconds] (swap! clock + (long (* seconds 1e9))))

(defn- server
  "A file store served as store t of a multi-store router with the
  listener limits `listener` and the store limits `store-limits`."
  [& [{:keys [listener store-limits trusted-proxies]}]]
  (let [{:keys [root store]} (h/temp-store!)
        ks (into {} (for [n ["alice" "bob"]] [n (:file (h/composite-key! (str "limits-" n)))]))
        t (random-uuid)]
    (spit (io/file root "actors")
          (str/join (for [n ["alice" "bob"]]
                      (str (h/composite-actors-line n (str "limits-" n)) "\n"))))
    (h/signs-no-definitions! root)
    (h/seed-ticket! store {:ticket t :at (Instant/parse "2026-12-01T00:00:00Z") :title "limited"})
    {:root (str root) :store store :keys ks :ticket t
     :router (serve/store-router {:host "127.0.0.1" :port 7777
                                  :limits listener
                                  :trusted-proxies trusted-proxies
                                  :stores {"t" {:ctx {:name "t" :root (str root) :actor "alice"}
                                                :origin url :board? false
                                                :limits store-limits}}})}))

(defn- assertion [srv actor]
  (auth/mint {:key (get-in srv [:keys actor]) :actor actor :origin url :now (Instant/now)
              :ttl (Duration/ofMinutes 5)}))

(defn- ask
  "The router's answer to a request from `addr`."
  [srv {:keys [method path addr headers body] :or {method :get addr "192.0.2.1"}}]
  ((:router srv) (cond-> {:request-method method :uri (str "/s/t" path)
                          :remote-addr addr
                          :headers (merge {"host" "127.0.0.1:7777"} headers)}
                   body (assoc :body (ByteArrayInputStream. ^bytes body)))))

(defn- message [r]
  (let [b (:body r)]
    (wire/decode (if (instance? InputStream b) (.readAllBytes ^InputStream b) (.getBytes (str b) "UTF-8")))))

(def ^:private tight {:address/requests {:per-minute 60 :burst 3}})

;; ------------------------------------------------------------ the bucket

(deftest a-bucket-gives-its-burst-then-refuses-until-it-refills
  (with-clock
    (let [table (limits/table 16)
          rate {:per-minute 60 :burst 2}]
      (is (nil? (limits/take! table "k" rate 1)))
      (is (nil? (limits/take! table "k" rate 1)))
      (let [refused (limits/take! table "k" rate 1)]
        (is (= 1 (:retry-after refused)) "one token per second, so one second")
        (is (not (:never refused))))
      (advance! 1)
      (is (nil? (limits/take! table "k" rate 1)) "a second refills one token")
      (is (some? (limits/take! table "k" rate 1)))
      (testing "another key has its own bucket"
        (is (nil? (limits/take! table "other" rate 1))))
      (testing "a cost above the burst can never pass"
        (is (:never (limits/take! table "big" rate 3))))
      (testing "a bucket never holds more than its burst"
        (advance! 3600)
        (is (nil? (limits/take! table "k" rate 2)))
        (is (some? (limits/take! table "k" rate 1)))))))

(deftest the-bucket-table-stays-bounded-under-a-flood-of-keys
  (with-clock
    (let [table (limits/table 128)
          rate {:per-minute 60 :burst 1}]
      (dotimes [i 100000]
        (limits/take! table (str "198.51.100." i) rate 1))
      (is (<= (limits/size table) 128))
      (testing "the most recent keys are the ones kept"
        (is (some? (limits/take! table "198.51.100.99999" rate 1)))))))

;; ------------------------------------------------------------ source addresses

(deftest an-ipv6-source-is-one-bucket-per-64-prefix
  (is (= (limits/address-key {:remote-addr "2001:db8:1:2:aaaa::1"} nil)
         (limits/address-key {:remote-addr "2001:db8:1:2:ffff:1:2:3"} nil)))
  (is (not= (limits/address-key {:remote-addr "2001:db8:1:2::1"} nil)
            (limits/address-key {:remote-addr "2001:db8:1:3::1"} nil)))
  (is (= "192.0.2.7" (limits/address-key {:remote-addr "192.0.2.7"} nil)))
  (is (= (limits/address-key {:remote-addr "::ffff:192.0.2.7"} nil)
         (limits/address-key {:remote-addr "192.0.2.7"} nil))
      "an IPv4-mapped address is the IPv4 address"))

(deftest a-forwarded-for-header-counts-only-from-a-trusted-proxy
  (let [req {:remote-addr "10.0.0.5" :headers {"x-forwarded-for" "203.0.113.9, 198.51.100.3"}}]
    (is (= "10.0.0.5" (limits/address-key req nil)) "untrusted by default")
    (is (= "198.51.100.3" (limits/address-key req #{"10.0.0.5"}))
        "the rightmost hop the proxy saw")
    (is (= "203.0.113.9" (limits/address-key req #{"10.0.0.5" "198.51.100.3"}))
        "trusted hops are skipped")
    (is (= "10.0.0.5" (limits/address-key (assoc-in req [:headers "x-forwarded-for"] "not an address")
                                          #{"10.0.0.5"}))
        "a header that names no address leaves the peer")))

;; ------------------------------------------------------------ before authentication

(deftest an-unauthenticated-flood-never-reaches-signature-verification
  (with-clock
    (let [srv (server {:listener tight})
          checks (atom 0)
          real auth/check]
      (with-redefs [auth/check (fn [& args] (swap! checks inc) (apply real args))]
        (let [answers (mapv (fn [_] (ask srv {:path "/v1/heads"})) (range 50))]
          (is (= [401 401 401] (mapv :status (take 3 answers))))
          (is (every? #(= 429 (:status %)) (drop 3 answers)))
          (is (= 3 @checks) "only the burst was authenticated")
          (let [r (nth answers 3)]
            (is (= "1" (get-in r [:headers "Retry-After"])))
            (is (= "limit/address-requests" (get (message r) "error")))))
        (testing "another source address is not held back"
          (is (= 401 (:status (ask srv {:path "/v1/heads" :addr "192.0.2.2"})))))
        (testing "the board and MCP paths share the address bucket"
          (is (= 429 (:status (ask srv {:path "/mcp"})))))))))

(deftest a-trusted-proxy-gives-each-client-its-own-bucket
  (with-clock
    (let [srv (server {:listener tight :trusted-proxies ["127.0.0.1"]})
          via (fn [client] (ask srv {:path "/v1/heads" :addr "127.0.0.1"
                                     :headers {"x-forwarded-for" client}}))]
      (dotimes [_ 3] (via "203.0.113.1"))
      (is (= 429 (:status (via "203.0.113.1"))))
      (is (= 401 (:status (via "203.0.113.2")))))))

;; ------------------------------------------------------------ per actor

(deftest an-actor-over-its-request-rate-gets-429-with-retry-after
  (with-clock
    (let [srv (server {:store-limits {:actor/requests {:per-minute 30 :burst 2}}})
          as (fn [actor] (ask srv {:path "/v1/heads" :headers {"authorization" (assertion srv actor)}}))]
      (is (= [200 200] (mapv (comp :status (fn [_] (as "alice"))) (range 2))))
      (let [r (as "alice")]
        (is (= 429 (:status r)))
        (is (= "2" (get-in r [:headers "Retry-After"])) "30 a minute is one per two seconds")
        (is (= "limit/actor-requests" (get (message r) "error"))))
      (is (= 200 (:status (as "bob"))) "each actor has its own bucket")
      (advance! 2)
      (is (= 200 (:status (as "alice")))))))

(defn- submit-body
  "A submit message carrying `n` events, well-formed but not admissible."
  [srv n]
  (wire/encode {"events" (vec (for [i (range n)]
                                {"ticket" (str (:ticket srv))
                                 "id" (str "sha256-" (format "%064x" i))
                                 "bytes" (.getBytes (str "{:n " i "}") "UTF-8")}))
                "sidecars" []}))

(deftest a-submit-over-its-event-limit-is-refused-before-admission
  (with-clock
    (let [srv (server {:store-limits {:submit/events 5}})
          admitted (atom 0)
          real admit/admit]
      (with-redefs [admit/admit (fn [& args] (swap! admitted inc) (apply real args))]
        (let [r (ask srv {:method :post :path "/v1/submit" :body (submit-body srv 6)
                          :headers {"authorization" (assertion srv "alice")}})]
          (is (= 413 (:status r)))
          (is (= "limit/submit-events" (get (message r) "error")))
          (is (zero? @admitted) "nothing was verified"))
        (is (= 200 (:status (ask srv {:method :post :path "/v1/submit" :body (submit-body srv 5)
                                      :headers {"authorization" (assertion srv "alice")}}))))
        (is (= 1 @admitted))))))

(deftest an-actor-over-its-byte-rate-is-refused-before-decoding
  (with-clock
    (let [srv (server {:store-limits {:actor/bytes {:per-minute 6000 :burst 1000}}})
          body (submit-body srv 1)
          n (alength ^bytes body)
          admitted (atom 0)
          real admit/admit
          post (fn [b] (ask srv {:method :post :path "/v1/submit" :body b
                                 :headers {"authorization" (assertion srv "alice")
                                           "content-length" (str (alength ^bytes b))}}))]
      (with-redefs [admit/admit (fn [& args] (swap! admitted inc) (apply real args))]
        (testing "a body larger than the burst can never pass: 413"
          (let [r (post (byte-array 1001))]
            (is (= 413 (:status r)))
            (is (= "limit/actor-bytes" (get (message r) "error")))
            (is (nil? (get-in r [:headers "Retry-After"])))))
        (let [fits (quot 1000 n)]
          (dotimes [_ fits] (is (= 200 (:status (post body)))))
          (let [r (post body)]
            (is (= 429 (:status r)) "the bucket ran dry")
            (is (= "limit/actor-bytes" (get (message r) "error")))
            (is (some? (get-in r [:headers "Retry-After"]))))
          (is (= fits @admitted)))))))

;; ------------------------------------------------------------ per store

(deftest a-blob-over-the-store-quota-is-refused-and-a-smaller-one-stored
  (with-clock
    (let [srv (server {:store-limits {:store/blob-bytes 100}})
          put (fn [^bytes b]
                (ask srv {:method :put :body b
                          :path (str "/v1/blob/" (:ticket srv) "/" (canonical/address-of-bytes b))
                          :headers {"authorization" (assertion srv "alice")}}))
          a (.getBytes (str/join (repeat 60 "a")) "UTF-8")
          b (.getBytes (str/join (repeat 60 "b")) "UTF-8")
          c (.getBytes (str/join (repeat 40 "c")) "UTF-8")]
      (is (= 200 (:status (put a))))
      (is (= 200 (:status (put a))) "a blob the store holds costs nothing again")
      (let [r (put b)]
        (is (= 413 (:status r)))
        (is (= "limit/blob-quota" (get (message r) "error")))
        (is (nil? (get-in r [:headers "Retry-After"]))))
      (is (= 200 (:status (put c))) "what still fits is stored")
      (testing "the quota counts what the store held before the server started"
        (let [again (serve/store-router {:host "127.0.0.1" :port 7777
                                         :stores {"t" {:ctx {:name "t" :root (:root srv) :actor "alice"}
                                                       :origin url :board? false
                                                       :limits {:store/blob-bytes 100}}}})
              d (.getBytes "d" "UTF-8")]
          (is (= 413 (:status (again {:request-method :put :remote-addr "192.0.2.1"
                                      :uri (str "/s/t/v1/blob/" (:ticket srv) "/" (canonical/address-of-bytes d))
                                      :headers {"host" "127.0.0.1:7777" "authorization" (assertion srv "alice")}
                                      :body (ByteArrayInputStream. d)})))))))))

;; ------------------------------------------------------------ reporting

(deftest every-refusal-names-its-limit-in-the-log-and-a-counter
  (with-clock
    (let [srv (server {:listener tight})
          before (get (limits/refusal-counts) "limit/address-requests" 0)
          err (java.io.StringWriter.)]
      (binding [*err* err]
        (dotimes [_ 5] (ask srv {:path "/v1/heads" :addr "192.0.2.99"})))
      (is (= (+ before 2) (get (limits/refusal-counts) "limit/address-requests")))
      (is (re-find #"refused limit/address-requests \(429\) for 192\.0\.2\.99" (str err))))))

;; ------------------------------------------------------------ configuration

(deftest limits-are-data-a-policy-can-supply
  (is (= limits/defaults (limits/limits-for {} "t")))
  (is (= 7 (:submit/events (limits/limits-for {:submit/events 7} "t"))))
  (is (= (:actor/requests limits/defaults)
         (:actor/requests (limits/limits-for {:submit/events 7} "t")))
      "what a config leaves out keeps its default")
  (testing "a policy per tenant plugs in at the same seam"
    (let [portal (reify limits/Policy
                   (limits-for [_ store] (assoc limits/defaults :store/blob-bytes (if (= store "big") 10 1))))]
      (is (= 10 (:store/blob-bytes (limits/limits-for portal "big"))))))
  (testing "the byte burst covers the largest request the sync API reads"
    (is (>= (get-in limits/defaults [:actor/bytes :burst])
            @(requiring-resolve 'tik.sync-server/max-request-bytes))))
  (is (empty? (limits/problems {:address/requests {:per-minute 1 :burst 1} :submit/events 1})))
  (is (seq (limits/problems {:submit/events 0})))
  (is (seq (limits/problems {:actor/bytes {:per-minute 1}})))
  (is (seq (limits/problems {:actor/held 0})))
  (is (empty? (limits/problems {:actor/held 2})))
  (is (seq (limits/problems {:unknown 1}))))
