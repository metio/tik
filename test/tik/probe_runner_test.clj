;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.probe-runner-test
  "The change-driven probes of a backend over real stores. Each look at
  the store is one call and the clock is set by the test; a run is the CLI
  in this JVM, given the argv a child process would get."
  (:require [briko.paths :as paths]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.backend :as backend]
            [tik.cli-core :as core]
            [tik.context :as context]
            [tik.harness :as h]
            [tik.probe-queue :as queue]
            [tik.probe-record :as record]
            [tik.probe-runner :as probes]
            [tik.reduce :as red]
            [tik.stage :as stage]
            [tik.store.protocol :as store]))

(defn- definition [id probe & {:as more}]
  (merge {:process/id id :process/version 1 :process/guard-vocab 1
          :lint {:runbooks :off} :probe probe
          :process/roles {:bridge {:members ["prober"]}}
          :process/stages [{:stage/id :opened :guards []}
                           {:stage/id :seen :after [:opened]
                            :guards [[:signed-by :bridge [:severity]]]}
                           {:stage/id :closed :after [:opened] :stage/sticky? true
                            :guards [[:fact [:closed]]]}]}
         more))

(defn- estate!
  "A store with the processes `light`, whose probe prints severity=low,
  and `other`, whose probe fails while the file `broken` is below the
  store: {:root :state}."
  []
  (let [root (h/temp-dir! "tik-runner")]
    (.mkdirs (io/file root "processes"))
    (.mkdirs (io/file root "widget"))
    (spit (io/file root "processes" "light.edn") (pr-str (definition :light "echo severity=low")))
    (spit (io/file root "processes" "other.edn")
          (pr-str (definition :other (str "test ! -e '" (io/file root "broken") "' || { echo sesame >&2; exit 3; }; echo severity=low"))))
    {:root root :state (h/temp-dir! "tik-runner-state")}))

(defn- mint! [{:keys [root]} process & kvs]
  (let [out (:out (h/tik! {:root root :actor "ann"} "new" process "--title" "a ticket"))
        id (re-find #"[0-9a-f]{8}-[0-9a-f-]{27}" out)]
    (doseq [kv (cons "repo=widget" kvs)] (h/tik! {:root root :actor "ann"} "set" id kv))
    (parse-uuid id)))

(defn- fact! [{:keys [root]} actor id kv]
  (h/tik! {:root root :actor actor} "set" id kv))

(defn- pipeline [id selector & {:as more}]
  (merge {:id id :on-change true :as "prober" :quiet-ms 10000
          :run (into ["probe" "--where" selector] (:args more))}
         (dissoc more :args)))

(defn- host
  "A backend's probes for the store of `e`, with its clock and what it ran."
  [{:keys [root] :as e} & pipelines]
  (let [ctx {:name "s" :root (str root) :actor "prober" :key (:file (h/composite-key! "prober"))}
        runs (atom []) during (atom (fn [_])) clock (atom 1900000000000) reports (atom [])]
    (assoc e
           :ctx ctx :runs runs :during during :clock clock :reports reports :state* (atom nil)
           :probes (probes/open ctx (mapv #(assoc % :tik/store ctx) pipelines))
           :env {:self [["tik"] []] :props {} :tick-argv backend/tick-argv :now-ms (fn [] @clock)
                 :repeat-ms 3600000 :on-failure nil
                 :run-child (fn [_ argv _ _ opts]
                              (swap! runs conj (parse-uuid (nth argv 2)))
                              (is (= {:capture-out (* 1024 1024)} opts))
                              (let [r (apply h/run-tik! {:root root :actor "prober"} (rest argv))]
                                ;; the child has read the log, and has not ended for the host
                                (@during (parse-uuid (nth argv 2)))
                                (assoc r :ms 1)))})))

(defn- look!
  "`n` looks of the host's thread at the store, `ms` apart; the tickets probed."
  [{:keys [env probes ctx clock runs state state*]} & {:keys [n ms] :or {n 1 ms 0}}]
  (reset! runs [])
  (with-redefs [paths/state-home (constantly (str state))]
    (context/with-store ctx
      (dotimes [_ n]
        (swap! clock + ms)
        (swap! state* #(if % (probes/pass! env probes %) (probes/begin! env probes))))))
  @runs)

(defn- settle! "Looks over a minute, 11 s apart." [h] (look! h :n 6 :ms 11000))

(defn- request! [{:keys [probes ctx state]} actor id]
  (with-redefs [paths/state-home (constantly (str state))]
    (context/with-store ctx (probes/request! probes (core/the-store) actor id 20))))

(defn- status [{:keys [probes clock]} id {:keys [request]}]
  (with-redefs [queue/keep-ended-ms Long/MAX_VALUE]
    (is (some? @clock))
    (probes/request-status probes id request)))

(defn- state-of [{:keys [root]} id]
  (h/with-cli-root root #(red/ticket-state (store/events (core/the-store) id))))

(deftest a-ticket-is-probed-after-its-own-event-and-not-after-the-probes
  (let [e (estate!)
        id (mint! e "light")
        h (host e (pipeline :p "process=light"))]
    (is (empty? (settle! h)) "the first start probes nothing")
    (fact! h "ann" id "note=x")
    (is (empty? (look! h)) "it is not quiet yet")
    (is (= [id] (settle! h)) "once, and its own facts do not queue it again")
    (is (= :low (red/fact-value (state-of h id) [:severity])))
    (testing "an event stored while the probe runs does"
      (fact! h "ann" id "note=y")
      (look! h)
      (reset! (:during h) (fn [_] (reset! (:during h) (fn [_])) (fact! h "ann" id "note=z")))
      (is (= [id id] (look! h :n 8 :ms 11000))))))

(deftest only-open-tickets-a-selector-picks-are-probed-and-the-first-pipeline-wins
  (let [e (estate!)
        h (host e (pipeline :first "process=light") (pipeline :second "fact:repo=widget" :as "second"))
        light (mint! e "light") other (mint! e "other")
        gone (mint! e "light" "closed=yes")
        ticks (atom [])]
    (look! h)
    (doseq [id [light other gone]] (fact! h "ann" id "note=x"))
    (let [h (update h :env assoc :tick-argv (fn [at p] (swap! ticks conj (:id p)) (backend/tick-argv at p)))]
      (is (= #{light other} (set (settle! h))) "a settled ticket is left alone")
      (is (= #{:first :second} (set @ticks)))
      (is (= 2 (count @ticks))))
    (let [h (host e (pipeline :p "process=light"))]
      (is (= {:refused :not-selected} (request! h "ann" other)))
      (testing "a request reaches a settled ticket"
        (let [r (request! h "ann" gone)]
          (is (= "waiting" (get (status h gone r) "state")))
          (is (= [gone] (look! h :n 2))))))))

(deftest a-restart-probes-what-changed-while-the-backend-was-down
  (let [e (estate!)
        a (mint! e "light") b (mint! e "light")
        p (pipeline :p "process=light")]
    (look! (host e p))
    (fact! e "ann" a "note=x")
    (let [c (mint! e "light")]
      (is (= #{a c} (set (settle! (host e p)))) "the changed one and the new one, not the other")
      (is (empty? (settle! (host e p))))
      (testing "a settled ticket's record goes"
        (fact! e "ann" b "closed=yes")
        (look! (host e p))
        (with-redefs [paths/state-home (constantly (str (:state e)))]
          (is (nil? (record/probed-digest (:root e) "prober" nil (str b))))
          (is (some? (record/probed-digest (:root e) "prober" nil (str a)))))))))

(deftest two-tickets-of-one-repository-are-probed-one-after-the-other
  (let [e (estate!)
        h (host e (pipeline :p "process=light"))
        ids [(mint! e "light") (mint! e "light")]
        running (atom 0) most (atom 0)]
    (look! h)
    (doseq [id ids] (fact! h "ann" id "note=x"))
    (let [child (get-in h [:env :run-child])
          h (assoc-in h [:env :run-child]
                      (fn [& args]
                        (swap! most max (swap! running inc))
                        (try (apply child args) (finally (swap! running dec)))))]
      (look! h)
      (is (= 1 (count (look! h :ms 11000))) "one look runs one probe")
      (is (= 1 (count (look! h :ms 11000))))
      (is (= 1 @most)))))

(deftest a-failing-ticket-is-reported-at-its-third-failure-and-a-host-need-at-once
  (let [e (estate!)
        h (host e (pipeline :p "process=other"))
        id (mint! e "other")
        err (java.io.StringWriter.)
        failed #(count (re-seq #"FAILED" (str err)))]
    (look! h)
    (spit (io/file (:root e) "broken") "")
    (fact! h "ann" id "note=x")
    (binding [*err* err]
      (is (= [id] (look! h :n 2 :ms 11000)))
      (is (= [id] (look! h :ms 61000)))
      (is (zero? (failed)))
      (is (= [id] (look! h :ms 121000)))
      (is (= 1 (failed)))
      (is (str/includes? (str err) (str "the probe of ticket " (subs (str id) 0 8) " failed 3 times in a row"))))
    (testing "it goes on once the cause is gone"
      (.delete (io/file (:root e) "broken"))
      (let [out (with-out-str (is (= [id] (look! h :ms 241000))))]
        (is (str/includes? out "recovered"))))
    (testing "a checkout that is missing is the host's fault"
      (.delete (io/file (:root e) "widget"))
      (fact! h "ann" id "note=y")
      (binding [*err* err] (settle! h))
      (is (= 2 (failed)))
      (is (str/includes? (str err) "holds no checkout")))))

(deftest an-answer-holds-no-script-text-and-no-path
  (let [e (estate!)
        h (host e (pipeline :p "process=other"))
        id (mint! e "other")]
    (look! h)
    (spit (io/file (:root e) "broken") "")
    (let [r (request! h "ann" id)
          _ (binding [*err* (java.io.StringWriter.)] (look! h))
          failed (status h id r)]
      (is (= ["ended" "failed"] [(get failed "state") (get failed "outcome")]))
      (.delete (io/file (:root e) "broken"))
      (.delete (io/file (:root e) "widget"))
      (let [r (request! h "ben" id)
            _ (binding [*err* (java.io.StringWriter.)] (look! h :ms 11000))
            blocked (status h id r)]
        (is (= "blocked" (get blocked "outcome")))
        (doseq [a [failed blocked]]
          (is (seq (get a "reason")))
          (is (not (str/includes? (pr-str a) "sesame")))
          (is (not (str/includes? (pr-str a) (.getName (io/file (:root e)))))))))
    (is (nil? (probes/request-status (:probes h) id "00000000.1")))
    (is (nil? (probes/request-status (:probes h) id "nonsense")))))

(deftest a-triggered-and-a-requested-probe-write-the-same-events
  (let [e (estate!)
        id (mint! e "light")
        p (pipeline :p "process=light")
        copy (h/temp-dir! "tik-runner-copy")
        a (host e p)
        _ (look! a)
        _ (fact! e "ann" id "note=x")
        _ (h/copy-tree! (:root e) copy)
        b (host {:root copy :state (h/temp-dir! "tik-runner-state")} p)
        ;; 2099, so the slot and not the log's latest event decides the instant
        minute (* 60000 (quot 4070000000000 60000))]
    (reset! (:clock a) (+ minute 5000))
    (look! a)
    (is (= [id] (look! a :ms 11000)) "triggered, 16 s into the minute")
    (reset! (:clock b) (+ minute 52000))
    (look! b)
    (request! b "ann" id)
    (is (= [id] (look! b)) "requested, 52 s into it")
    (is (= (h/sole-ticket-fingerprint (:root a)) (h/sole-ticket-fingerprint (:root b))))))

(deftest the-facts-count-for-the-bridge-also-after-an-outsider-wrote-the-same-value
  (let [e (estate!)
        id (mint! e "light" "severity=low")
        h (host e (pipeline :p "process=light" :args ["--reclaim" "bridge"]))
        reached (fn []
                  (h/with-cli-root (:root e)
                    #(let [{:keys [process events roles]} (core/ticket-ctx (core/the-store) id)]
                       (stage/effective-reached process events (core/now) roles))))]
    (is (not (contains? (reached) :seen)))
    (look! h)
    (request! h "ann" id)
    (is (= [id] (look! h)))
    (is (contains? (reached) :seen))))

(deftest a-record-that-cannot-be-written-costs-one-more-probe
  (let [e (estate!)
        id (mint! e "light")
        h (host e (pipeline :p "process=light"))]
    (look! h)
    (fact! h "ann" id "note=x")
    (with-redefs [record/record! (fn [& _] (throw (java.io.IOException. "read-only")))]
      (is (= [id id] (look! h :n 20 :ms 11000))
          "the second probe follows the facts of the first and adds none"))))

(deftest a-run-that-dies-of-an-error-leaves-the-queue-working
  (let [e (estate!)
        id (mint! e "light")
        h (host e (pipeline :p "process=light"))
        broken (assoc-in h [:env :run-child] (fn [& _] (throw (StackOverflowError.))))]
    (look! h)
    (let [r (request! h "ann" id)]
      (look! broken)
      (is (= ["ended" "failed"] ((juxt #(get % "state") #(get % "outcome")) (status h id r)))))
    (fact! h "ann" id "note=x")
    (is (= [id] (look! h :n 3 :ms 61000)) "the next event is served")))

(deftest the-thread-of-a-store-outlives-an-error
  (let [e (estate!)
        id (mint! e "light")
        {:keys [ctx state] :as h} (host e (pipeline :p "process=light"))
        errors (atom 1)
        ran (promise)
        env (assoc (:env h)
                   :now-ms (fn []
                             (when (<= 0 (swap! errors dec)) (throw (StackOverflowError.)))
                             (System/currentTimeMillis))
                   :run-child (fn [& _] (deliver ran true) {:exit 0 :ms 1 :out (pr-str {:ticket id :outcome :ran})}))]
    (is (some? ctx))
    (with-redefs [paths/state-home (constantly (str state))]
      (let [stop! (probes/start! env (:probes h))]
        (try
          (is (:request (request! h "ann" id)))
          (is (deref ran 20000 false) "the request is served after the thread started over")
          (is (neg? @errors))
          (finally (stop!)))))))
