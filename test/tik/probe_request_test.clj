;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.probe-request-test
  "Asking a server for a probe over the sync API: who may, for which
  tickets, what is refused before anything is queued, and that an answer
  says nothing about the host. The run itself is a stub here;
  tik.probe-runner-test runs real probes."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.context :as context]
            [tik.harness :as h]
            [tik.http-front :as front]
            [tik.mcp-auth :as auth]
            [tik.probe-runner :as probes]
            [tik.serve :as serve]
            [tik.sync-wire :as wire])
  (:import (java.io ByteArrayInputStream InputStream)
           (java.time Duration Instant)))

(def ^:private url "http://127.0.0.1:7777/s/t")

(defn- server
  "Store t with `n` tickets of `picked` and one of `track`, served with a
  pipeline for the former unless `probes?` is false: {:router :keys :ids
  :other :probes :ctx :root}."
  [n & {:keys [limits probes?] :or {probes? true}}]
  (let [{:keys [root]} (h/temp-store!)
        ks (into {} (for [a ["alice" "bob" "mallory"]] [a (str (:file (h/composite-key! (str "ask-" a))))]))
        mint (fn [process]
               (binding [core/*root* (str root)]
                 (parse-uuid (first (str/split-lines
                                     (:out (cli/run-argv ["new" process "--no-repo" "--title" "x"
                                                          "--actor" "alice" "--key" (ks "alice")])))))))]
    (spit (io/file root "actors")
          (str/join (for [a ["alice" "bob"]] (str (h/composite-actors-line a (str "ask-" a)) "\n"))))
    (h/signs-no-definitions! root)
    (.mkdirs (io/file root "processes"))
    (spit (io/file root "processes" "picked.edn")
          (pr-str {:process/id :picked :process/version 1 :process/guard-vocab 1
                   :lint {:runbooks :off} :probe "true"
                   :process/stages [{:stage/id :opened :guards []}]}))
    (let [ids (vec (repeatedly n #(mint "picked")))
          ctx {:name "t" :root (str root) :actor "alice" :key (ks "alice")}
          ps (when probes?
               (probes/open ctx [{:id :p :on-change true :as "alice" :quiet-ms 10000
                                  :run ["probe" "--where" "process=picked"] :tik/store ctx}]))]
      {:root root :keys ks :ids ids :other (mint "track") :probes ps :ctx ctx
       :router (serve/store-router {:host "127.0.0.1" :port 7777
                                    :stores {"t" {:ctx ctx :origin url :board? false
                                                  :limits limits :probes ps}}})})))

(defn- ask
  "The answer to `actor`'s request: [status message headers]."
  [srv actor method id & {:keys [query body]}]
  (let [r (binding [*err* (java.io.StringWriter.)]
            ((:router srv)
             (cond-> {:request-method method :uri (str "/s/t/v1/probe/" id) :remote-addr "192.0.2.1"
                      :query-string query
                      :headers (cond-> {"host" "127.0.0.1:7777"}
                                 actor (assoc "authorization"
                                              (auth/mint {:key (get-in srv [:keys actor]) :actor actor :origin url
                                                          :now (Instant/now) :ttl (Duration/ofMinutes 5)})))}
               body (assoc :body body))))
        b (:body r)]
    [(:status r)
     (wire/decode (if (instance? InputStream b) (.readAllBytes ^InputStream b) (.getBytes (str b) "UTF-8")))
     (:headers r)]))

(defn- run-all!
  "Look at the store until nothing waits, each run answering `answer`."
  [{:keys [probes ctx]} answer]
  (let [env {:self [["tik"] []] :props {} :tick-argv (fn [_ p] (:run p))
             :run-child (fn [& _] {:exit 0 :ms 1 :out (pr-str answer)})}]
    (binding [*out* (java.io.StringWriter.) *err* (java.io.StringWriter.)]
      (context/with-store ctx
        (loop [st (probes/begin! env probes)]
          (let [st (probes/pass! env probes st)]
            (when (:ran? st) (recur st))))))))

(deftest a-request-is-queued-and-its-outcome-told
  (let [{[id] :ids :as srv} (server 1)
        [status {:strs [ticket request state]}] (ask srv "alice" :post (subs (str id) 0 8))
        look #(ask srv "alice" :get id :query (str "request=" request))]
    (is (= [202 (str id) "waiting"] [status ticket state]) "a prefix names the ticket")
    (is (= "waiting" (get (second (look)) "state")))
    (is (= request (get (second (ask srv "bob" :post id)) "request")) "two actors share a run")
    (run-all! srv {:ticket id :outcome :ran :facts [["pr.checks" :success]] :reclaimed [] :gained [:ci/proven]})
    (is (= [200 {"ticket" (str id) "request" request "state" "ended" "outcome" "ran"
                 "facts" [{"key" "pr.checks" "value" ":success"}] "reclaimed" [] "gained" ["ci/proven"]}]
           (take 2 (look))))))

(deftest what-is-refused-and-how
  (let [{[a b c] :ids other :other :as srv} (server 3 :limits {:probe/waiting 2})
        error (fn [[status m]] [status (get m "error")])
        bytes-of #(ByteArrayInputStream. (.getBytes ^String % "UTF-8"))]
    (is (= 401 (first (ask srv nil :post a))))
    (is (= 401 (first (ask srv "mallory" :post a))) "an actor the store does not register")
    (is (= [404 "read/no-ticket"] (error (ask srv "alice" :post "00000000"))))
    (is (= [409 "probe/not-selected"] (error (ask srv "alice" :post other))))
    (is (= [400 "probe/body"] (error (ask srv "alice" :post a :body (bytes-of "{\"command\" \"id\"}")))))
    (testing "a body over the limit is not read"
      (let [n (atom 0)
            endless (proxy [InputStream] []
                      (read ([] (swap! n inc) 32)
                        ([_ _ len] (swap! n + len) len)))]
        (is (= [413 "sync/too-large"] (error (ask srv "alice" :post a :body endless))))
        (is (<= @n 1025))))
    (is (empty? (:waiting @(:queue (:probes srv)))) "none of these queued anything")
    (testing "an actor waits for a bounded number of tickets"
      (is (= [202 202] (mapv #(first (ask srv "alice" :post %)) [a b])))
      (let [[status m headers] (ask srv "alice" :post c)]
        (is (= [429 "limit/probe-waiting"] [status (get m "error")]))
        (is (some? (get headers "Retry-After"))))
      (is (= 202 (first (ask srv "alice" :post a))) "asking again costs nothing")
      (is (= 202 (first (ask srv "bob" :post c)))))
    (testing "a request this process does not know"
      (doseq [q ["request=00000000.1" "request=x" nil
                 (str "request=" (:epoch @(:queue (:probes srv))) ".999")]]
        (is (= [410 "probe/unknown-request"] (error (ask srv "alice" :get a :query q))) (str q)))))
  (testing "a store without an :on-change pipeline"
    (let [{[a] :ids :as srv} (server 1 :probes? false)]
      (doseq [method [:post :get]]
        (is (= [409 "probe/not-configured"]
               ((juxt first #(get (second %) "error")) (ask srv "alice" method a))))))))

(deftest the-listener-is-told-to-read-a-probe-request-no-further
  (let [{[a] :ids :as srv} (server 1)
        allowed (atom nil)
        router (:router srv)
        srv (assoc srv :router #(router (assoc % ::front/allow-body! (fn [n] (reset! allowed n)))))]
    (ask srv "alice" :post a)
    (is (= 1025 @allowed))))

(deftest an-answer-tells-nothing-of-the-host
  (doseq [[answer outcome] [[{:outcome :failed :problem "sesame at /srv/store"} "failed"]
                            [{:outcome :blocked :need :checkout :reason "no such directory: /srv/store/sesame"} "blocked"]
                            [{:outcome :blocked :need :novel :reason "/srv/store/sesame"} "blocked"]
                            [{:outcome :blocked :busy? true :reason "/srv/store/sesame"} "blocked"]
                            [{:outcome :blocked :reason "/srv/store/sesame"} "blocked"]
                            [{:outcome :unprobeable :reason "sesame"} "unprobeable"]]]
    (let [{[id] :ids :as srv} (server 1)
          [_ {:strs [request]}] (ask srv "alice" :post id)
          _ (run-all! srv (assoc answer :ticket id))
          [_ m] (ask srv "alice" :get id :query (str "request=" request))]
      (is (= ["ended" outcome] [(get m "state") (get m "outcome")]))
      (is (str/includes? (get m "reason") " "))
      (is (not (re-find #"sesame|/srv" (pr-str m))) (pr-str m)))))
