;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.waiting-fixture
  "Stores whose tickets wait on roles, and a tik-server on Jetty that
  serves two of them, for tik.waiting-test and tik.hold-test."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.cli-core :as core]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.harness :as h]
            [tik.http-jetty :as jetty]
            [tik.mcp-auth :as auth]
            [tik.prepare :as prepare]
            [tik.serve :as serve]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.sync-wire :as wire])
  (:import (java.net InetAddress ServerSocket URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.time Duration Instant)))

(def asking
  "Vera works :open tickets, mona an :asked one or one an hour old."
  {:process/id :asking :process/version 1 :process/guard-vocab 2
   :process/roles {:verifier {:members []} :maintainer {:members []} :idle {:members []}}
   :process/facts {[:asked] :any [:checked] :any [:done] :any}
   :process/stages [{:stage/id :open :waits-on :verifier}
                    {:stage/id :asked :after [:open] :waits-on :maintainer :guards [[:fact= [:asked] true]]}
                    {:stage/id :late :after [:open] :waits-on :maintainer
                     :guards [[:elapsed-since :ticket/create "PT1H"]]}
                    {:stage/id :done :after [:open] :stage/sticky? true
                     :guards [[:signed-by :verifier [:done]]]}]})

(defn put-roles! [root roles]
  (spit (io/file (str root) "roles.edn") (pr-str (update-vals roles #(hash-map :members %)))))

(defn waiting-store!
  "The root of a store that publishes `asking` and keeps its roles."
  []
  (let [root (str (:root (h/temp-store!)))]
    (doseq [n ["vera" "mona"]] (h/actor-key! root n))
    (binding [core/*root* root] (core/archive-process! asking))
    (put-roles! root {:verifier ["vera"] :maintainer ["mona"]})
    root))

(defn mint!
  "A new :asking ticket in the store at `root`, written past any server."
  [root title & [{:keys [id at] :or {id (random-uuid) at (Instant/now)}}]]
  (let [s (fstore/file-store root)]
    (h/sign-event! s (store/append! s (event/create-ticket
                                       {:ticket id :actor "vera" :at at :title title :process :asking
                                        :process-hash (binding [core/*root* root] (core/archive-process! asking))})))
    id))

(defn fact
  "The event by which `actor` states `value` at `path` of ticket `t` now."
  [root t actor path value]
  (event/assert-fact {:ticket t :actor actor :at (Instant/now) :path path :value value
                      :parents (dag/heads (store/events (fstore/file-store root) t))}))

(defn put!
  "Store `fact`'s event past any server."
  [root t actor path value]
  (let [s (fstore/file-store root)]
    (h/sign-event! s (store/append! s (fact root t actor path value)))))

(defn- free-port []
  (with-open [s (ServerSocket. 0 1 (InetAddress/getLoopbackAddress))] (.getLocalPort s)))

(defn with-server
  "Call `f` with a server on Jetty, stopped afterwards: {:port :stop :url
  :root :other}, serving the stores at :root as t, with the limits
  `limits`, and at :other as u."
  ([f] (with-server nil f))
  ([limits f]
   (let [port (free-port)
         [root other] (repeatedly 2 waiting-store!)
         url #(str "http://127.0.0.1:" port "/s/" %)
         entry (fn [n r] {:ctx {:name n :root r :actor "vera"} :origin (url n) :board? false :limits limits})
         stop (jetty/run-server (serve/store-router {:host "127.0.0.1" :port port
                                                     :stores {"t" (entry "t" root) "u" (entry "u" other)}})
                                {:host "127.0.0.1" :port port})]
     (try (f {:port port :stop stop :url (url "t") :root root :other other})
          (finally (stop))))))

(defn ask
  "One request of the v1 API of store `store` (t unless given) as `actor`:
  {:status :body :retry :data}, :data being the EDN of a derived read. The
  client hangs up after `secs` seconds."
  [{:keys [port root]} actor path & [{:keys [body store secs] :or {store "t" secs 40}}]]
  (let [url (str "http://127.0.0.1:" port "/s/" store)
        req (-> (HttpRequest/newBuilder (URI. (str url "/v1/" path)))
                (.timeout (Duration/ofSeconds secs))
                (.header "authorization" (auth/mint {:key (str (:file (h/actor-key! root actor))) :actor actor
                                                     :origin url :now (Instant/now) :ttl (Duration/ofMinutes 5)})))
        req (.build (if body (.POST req (HttpRequest$BodyPublishers/ofByteArray (wire/encode body))) req))
        r (.send (HttpClient/newHttpClient) req (HttpResponse$BodyHandlers/ofByteArray))
        msg (try (wire/decode (.body r)) (catch clojure.lang.ExceptionInfo _ (String. ^bytes (.body r))))]
    {:status (.statusCode r) :body msg
     :retry (.orElse (.firstValue (.headers r) "retry-after") nil)
     :data (when (map? msg) (some->> (get msg "edn") (edn/read-string {:default (fn [_ v] v)})))}))

(defn submit!
  "Submit what `fact` answers for `args` through the server."
  [{:keys [root] :as srv} t actor path value]
  (let [e (fact root t actor path value)
        bs (prepare/event-bytes e)
        {:keys [name signature]} (event-signature/signed (:file (h/actor-key! root actor)) (:event/id e) bs)]
    (ask srv actor "submit" {:body {"events" [{"ticket" (str t) "id" (:event/id e) "bytes" bs}]
                                    "sidecars" [{"ticket" (str t) "name" name "bytes" signature}]}})))

(defn waiting
  "GET waiting for `role` as vera, with the query `more`."
  [srv role & more]
  (ask srv "vera" (str "waiting?role=" role (when more (str "&" (str/join "&" more))))))

(defn timed
  "[ms result] of `f`."
  [f]
  (let [t (System/nanoTime) r (f)] [(quot (- (System/nanoTime) t) 1000000) r]))
