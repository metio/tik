;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.ranking-test
  "tik next --rank ranks the same board the same way over a local store,
  through the server's route and in direct mode, refuses what it cannot
  read before it ranks, and leaves tik next without the flag alone."
  (:require [briko.http.fake :as fake]
            [briko.json :as json]
            [briko.paths :as paths]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.args :as args]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.harness :as h]
            [tik.inspect :as inspect]
            [tik.ranking :as ranking]
            [tik.remote :as remote]
            [tik.serve :as serve]
            [tik.store-registry :as registry]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.sync-wire :as wire])
  (:import (java.io ByteArrayInputStream InputStream)
           (java.net URI)))

(def ^:private url "http://127.0.0.1:7777/s/t")

(def ^:private flow
  {:process/id :flow :process/version 1 :process/guard-vocab 2
   :process/roles {:worker {:members ["alice"]} :verifier {:members ["alice"]}}
   :process/facts {[:repo] [:or :string :keyword] [:pr :url] :string [:verdict] [:enum :changes :fine] [:merged] :boolean}
   :process/stages [{:stage/id :todo :waits-on :worker :guards []}
                    {:stage/id :proposed :after [:todo] :guards [[:fact [:pr :url]]]}
                    {:stage/id :changes :after [:proposed] :waits-on :worker :guards [[:fact= [:verdict] :changes]]}
                    {:stage/id :done :after [:proposed] :stage/sticky? true
                     :guards [[:fact [:merged]] [:signed-by :verifier [:merged]]]}]})

(defn- on-store [srv & argv]
  (binding [core/*root* (:root srv)] (cli/run-argv (mapv str argv))))

(defn- ok [r]
  (is (zero? (:exit r)) (str (:out r) (:err r)))
  (:out r))

(defn- server
  "Store t of a multi-store router with tickets of `flow`: :new and :other
  in two repositories, :down behind :new, :changes begun and the worker's
  again, :proposed begun and by its next signature the verifier's, and
  :done settled."
  []
  (let [{:keys [root]} (h/temp-store!)
        ks (into {} (for [n ["alice" "bob"]] [n (str (:file (h/composite-key! (str "ranking-" n))))]))
        srv {:root (str root) :keys ks}
        _ (spit (io/file root "actors")
                (str/join (for [n ["alice" "bob"]] (str (h/composite-actors-line n (str "ranking-" n) ["tik-event"]) "\n"))))
        _ (h/signs-no-definitions! root)
        _ (spit (io/file (doto (io/file root "processes") (.mkdirs)) "flow.edn") (pr-str flow))
        as-alice ["--actor" "alice" "--key" (ks "alice")]
        minted (fn [title & facts]
                 (let [id (first (str/split-lines (ok (apply on-store srv "new" "flow" "--no-repo" "--title" title as-alice))))]
                   (doseq [f facts] (ok (apply on-store srv "set" id f as-alice)))
                   id))
        pr "pr.url=\"https://x/1\""
        new (minted "new" "repo=:tik")]
    (assoc srv
           :ids {:new new
                 :down (minted "down" "repo=\"tik\"" (str "link.depends-on=" new))
                 :other (minted "other" "repo=\"docs\"")
                 :changes (minted "changes" "repo=:tik" pr "verdict=:changes")
                 :proposed (minted "proposed" "repo=\"tik\"" pr)
                 :done (minted "done" "repo=\"tik\"" pr "merged=true")}
           :router (serve/store-router {:host "127.0.0.1" :port 7777
                                        :stores {"t" {:ctx {:name "t" :root (str root) :actor "alice"}
                                                      :origin url :board? false}}}))))

(defn- wire-answer [status x]
  {:status status :headers {"content-type" wire/content-type} :body (wire/encode x)})

(defn- network
  "Every hop answered by the router of `srv`, or by `instead`, a function
  of the path below v1/, where it answers one."
  [srv instead]
  (fake/transport
   [[(constantly true)
     (fn [{:keys [method url headers body]}]
       (let [u (URI. url)]
         (or (instead (str/replace (.getRawPath u) #"^/s/t/v1/" ""))
             (let [r ((:router srv)
                      {:request-method method :uri (.getRawPath u) :query-string (.getRawQuery u)
                       :headers (assoc (into {} (for [[k v] headers] [(str/lower-case k) v])) "host" "127.0.0.1:7777")
                       :body (when body (ByteArrayInputStream. ^bytes body))})
                   b (:body r)]
               {:status (:status r)
                :headers (into {} (for [[k v] (:headers r)] [(str/lower-case k) (str v)]))
                :body (if (instance? InputStream b) (.readAllBytes ^InputStream b) (str b))}))))]]))

(defn- direct
  "The CLI of a host that reaches `srv` in direct mode as `actor`."
  ([srv actor] (direct srv actor (constantly nil)))
  ([srv actor instead]
   (let [f (io/file (h/temp-dir! "tik-ranking") "stores.edn")
         state (str (h/temp-dir! "tik-ranking-state"))]
     (spit f (pr-str {:stores {:t {:url url :mode :direct :org "o" :actor actor :key (get-in srv [:keys actor])}}}))
     (fn [& argv]
       (with-redefs [registry/path (constantly (str f))
                     paths/state-home (constantly state)]
         (binding [core/*root* nil]
           (cli/run-argv (into ["--store" "t"] (map str) argv) {:transport (network srv instead)})))))))

(defn- ask
  "POST v1/rank as `actor`: the status and the message."
  [srv actor msg]
  (remote/call {:url url :origin url :actor actor :key (get-in srv [:keys actor]) :transport (network srv (constantly nil))}
               :post "v1/rank" msg {}))

(defn- edn-file [x]
  (let [f (io/file (h/temp-dir! "tik-ranking-file") "f.edn")]
    (spit f (if (string? x) x (pr-str x)))
    (str f)))

(defn- names [srv entries]
  (let [by-id (into {} (map (fn [[k id]] [(parse-uuid id) k])) (:ids srv))]
    (mapv (comp by-id :ticket) entries)))

(defn- events-of [srv]
  (let [s (fstore/file-store (:root srv))]
    (into {} (for [t (store/ticket-ids s)] [t (set (map :event/id (store/events s t)))]))))

(deftest every-surface-ranks-one-board-the-same-way
  (let [srv (server)
        before (events-of srv)
        order {:preset :finish-first :limit 2 :holds-new [:worker] :stage-roles [[:proposed :verifier]]}
        readings {:open {"tik" 2} :slots 2 :running [] :unstartable {(get-in srv [:ids :other]) "archived"}}
        [alice bob] (map #(direct srv %) ["alice" "bob"])]
    (doseq [[role ranked held] [[":worker" [:changes] {:new :limit :down :depends-on :other :unstartable}]
                                [":verifier" [:proposed] {}]]
            readings [readings]
            :let [argv ["next" "--rank" (edn-file order) "--readings" (edn-file readings) "--role" role]
                  here (ok (apply on-store srv (conj argv "--edn")))
                  data (canonical/parse here)
                  [status msg] (ask srv "bob" {"role" role "order" (pr-str order) "readings" (pr-str readings)})]]
      (testing role
        (is (= ranked (names srv (:ranked data))))
        (is (= held (zipmap (names srv (:held data)) (map (comp :reason :because) (:held data)))))
        (is (= [[] [] []] ((juxt :unowned :off :unread) data)))
        (is (= [200 here] [status (get msg "edn")]) "the route prints what the local command prints")
        (is (= (set (map (comp str :ticket) (mapcat data [:ranked :held]))) (set (map #(get % "ticket") (get msg "receipts")))))
        (is (every? #(and (seq (get % "heads")) (get % "definition")) (get msg "receipts")))
        (doseq [tik [alice bob]
                fmt [["--edn"] ["--format" "json"] []]]
          (is (= (ok (apply on-store srv (into argv fmt))) (ok (apply tik (into argv fmt)))) (pr-str fmt)))))
    (is (= before (events-of srv)) "nothing was written")))

(deftest the-first-line-is-the-ticket-to-start-next
  (let [srv (server)
        lines (str/split-lines (ok (on-store srv "next" "--rank" "finish-first" "--role" ":worker")))
        short-of #(subs (get-in srv [:ids %]) 0 8)]
    (is (= (str (short-of :changes) "  changes  [:changes]  begun, the next is new") (first lines)))
    (is (str/starts-with? (second lines) (str (short-of :new) "  new  [:todo]  holds back 1 open ticket(s), the next 0")))
    (is (str/starts-with? (nth lines 2) (str (short-of :other) "  other  [:todo]  last: waits since ")))
    (is (= ["held back: 1 waiting on an unsettled ticket (:depends-on)"
            "not applied: frees-limit, which needs limit and open"
            "not applied: oldest, which needs slots and running"
            "not applied: running, which needs running"
            "not applied: unstartable, which needs unstartable"]
           (drop 3 lines)))
    (let [{:strs [ranked]} (json/parse-string (ok (on-store srv "next" "--rank" "finish-first" "--role" ":worker" "--format" "json")))]
      (is (= {"key" "blocks-others" "this" 1 "next" 0} (get (second ranked) "why"))))))

(deftest a-begun-ticket-nobody-is-responsible-for-is-listed-for-every-role
  (let [srv (server)
        path (io/file (:root srv) "processes" "timed.edn")
        as-alice ["--actor" "alice" "--key" (get-in srv [:keys "alice"])]
        _ (spit path (pr-str (assoc flow :process/id :timed :process/stages
                                    [{:stage/id :sent :guards []}
                                     {:stage/id :over :after [:sent] :stage/sticky? true
                                      :guards [[:elapsed-since :ticket/create "P900D"]]}])))
        id (first (str/split-lines (ok (apply on-store srv "new" "timed" "--no-repo" "--title" "lost" as-alice))))]
    (ok (apply on-store srv "set" id "pr.url=\"https://x/2\"" as-alice))
    (doseq [role [":worker" ":verifier"]
            :let [argv ["next" "--rank" "finish-first" "--role" role]
                  {:keys [unowned]} (canonical/parse (ok (apply on-store srv (conj argv "--edn"))))]]
      (is (= [[(parse-uuid id) {:kind :nobody :waits-for [:time]}]] (map (juxt :ticket :acts-next) unowned)))
      (is (str/includes? (ok (apply on-store srv argv)) (str "no role is responsible:\n  " (subs id 0 8) "  lost"))))))

(deftest what-cannot-be-ranked-is-refused-and-says-why
  (let [srv (server)
        tik (direct srv "alice")
        worker ["--role" ":worker"]]
    (doseq [[argv said] [[["--rank" "finish-first"] "--role :worker"]
                         [["--rank" "finish-first" "--role" "\"worker\""] "--role :worker"]
                         [["--rank" "newest-first" "--role" ":worker"] "finish-first, oldest-first"]
                         [["--rank" "finish-first" "--all" "--role" ":worker"] "--all"]
                         [["--readings" "r.edn"] "--readings belongs to --rank"]
                         [(into ["--rank" "finish-first" "--readings" "/no/such.edn"] worker) "/no/such.edn"]
                         [(into ["--rank" (edn-file "")] worker) "the order is no EDN map"]
                         [(into ["--rank" "finish-first" "--readings" (edn-file "")] worker) "holds no EDN map"]
                         [(into ["--rank" (edn-file "{:keys")] worker) "malformed EDN"]
                         [(into ["--rank" (edn-file {:preset :finish-first :size 1})] worker) ":size"]
                         [(into ["--rank" "finish-first" "--readings" (edn-file {:slots "3"})] worker) ":slots"]]
            f [(partial on-store srv) tik]
            :let [r (apply f "next" argv)]]
      (is (= 1 (:exit r)) (pr-str argv))
      (is (= "" (:out r)) (pr-str argv))
      (is (str/includes? (:err r) said) (pr-str argv (:err r))))
    (testing "a role nobody names"
      (let [argv ["next" "--rank" "finish-first" "--role" ":gardener"]
            here (apply on-store srv argv)
            there (apply tik argv)]
        (is (= [1 3] (map :exit [here there])))
        (is (every? #(str/includes? (:err %) "names the role :gardener; they name :verifier, :worker") [here there]))))
    (testing "a role only the order names has nothing to do, and says so"
      (is (str/starts-with? (ok (on-store srv "next" "--rank" (edn-file {:preset :finish-first :stage-roles [[:x :resolver]]})
                                          "--role" ":resolver"))
                            "Nothing to start for :resolver\n")))))

(deftest the-route-checks-both-maps-again
  (let [srv (server)
        whole {"role" ":worker" "order" "{:preset :finish-first}" "readings" "{}"}]
    (is (= 200 (first (ask srv "alice" whole))))
    (doseq [[change error said] [[{"role" nil} "read/malformed" "EDN text"]
                                 [{"order" 1} "read/malformed" "EDN text"]
                                 [{"role" "worker"} "read/refused" "names the role worker"]
                                 [{"order" "{:preset"} "read/refused" ""]
                                 [{"order" "{:keys [:luck]}"} "read/refused" "the order's :keys"]
                                 [{"readings" "{:slots -1}"} "read/refused" "the readings' :slots"]]
            :let [[status msg] (ask srv "alice" (merge whole change))]]
      (is (= [400 error] [status (get msg "error")]) (pr-str change))
      (is (str/includes? (str (get msg "detail")) said) (pr-str change msg)))))

(deftest a-long-role-is-cut-short
  (let [srv (server)
        role (str ":" (str/join (repeat 100000 "r")))
        [status msg] (ask srv "alice" {"role" role "order" "{:preset :finish-first}" "readings" "{}"})]
    (is (= [400 "read/refused"] [status (get msg "error")]))
    (is (> 400 (count (get msg "detail"))))))

(deftest reasons-of-a-newer-server-print-as-they-are
  (let [entry {:ticket (random-uuid) :title "t" :current [:todo] :since (core/now)}
        text (with-out-str
               (ranking/print-answer {} {:role :worker
                                         :ranked [(assoc entry :why {:key :luck})]
                                         :held [(assoc entry :because {:reason :weather})]
                                         :unowned [] :unread [] :off [{:part :moon}]}))]
    (is (str/includes? text "  by :luck\n"))
    (is (str/includes? text "held back: 1 :weather\n"))
    (is (str/includes? text "not applied: moon\n"))))

(deftest a-server-without-the-route-is-named-too-old
  (let [srv (server)
        argv ["next" "--rank" "finish-first" "--role" ":worker"]
        answering (fn [status x] (direct srv "alice" #(when (= "rank" %) (wire-answer status x))))
        r (apply (answering 404 {"error" "sync/not-found"}) argv)]
    (is (= [3 ""] ((juxt :exit :out) r)))
    (is (str/includes? (:err r) "too old to rank"))
    (doseq [text ["{" "[]" "{}" nil]
            :let [r (apply (answering 200 {"edn" text "receipts" [] "trust" "t"}) argv)]]
      (is (= 69 (:exit r)) (pr-str text))
      (is (str/includes? (:err r) "malformed list") (pr-str text)))))

(deftest a-ticket-that-does-not-derive-is-named-unread
  (let [srv (server)
        id (get-in srv [:ids :other])]
    (doseq [^java.io.File f (.listFiles (io/file (:root srv) "tickets" id "events"))
            :when (str/ends-with? (.getName f) ".edn")]
      (spit f "{"))
    (let [argv ["next" "--rank" "finish-first" "--role" ":worker"]
          here (ok (apply on-store srv (conj argv "--edn")))
          {:keys [ranked unread]} (canonical/parse here)]
      (is (= [:changes :new] (names srv ranked)))
      (is (= [:other] (names srv unread)))
      (is (every? (comp seq :error) unread))
      (is (= here (ok (apply (direct srv "alice") (conj argv "--edn")))))
      (is (str/includes? (ok (apply on-store srv argv)) (str "unread: " (subs id 0 8) ": "))))))

(deftest without-the-flag-tik-next-is-the-inbox
  (let [srv (server)
        still #(str/replace % #":stale-ms \d+" "")]
    (doseq [argv [[] ["--edn"] ["--role" ":worker"] ["--actor" "alice" "--all"]]
            :let [text (still (ok (apply on-store srv "next" argv)))
                  opts (:opts (args/parse-args argv))]]
      (is (= (still (binding [core/*root* (:root srv)] (with-out-str (inspect/cmd-next {:opts opts})))) text))
      (is (not (str/includes? text ":trail"))))))
