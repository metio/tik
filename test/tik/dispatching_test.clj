;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.dispatching-test
  "tik dispatch plan, why and policy over a real store: one signed write
  changes the next answer, a server, another one and a local store give
  the same answer, readings come from the role's members only, and no
  write overwrites a policy it was not read from."
  (:require [briko.http.fake :as fake]
            [briko.json :as json]
            [briko.paths :as paths]
            [briko.process.fake :as process-fake]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.direct :as direct]
            [tik.dispatch-reports :as reports]
            [tik.dispatch :as dispatch]
            [tik.dispatcher :as dispatcher]
            [tik.dispatching :as dispatching]
            [tik.harness :as h]
            [tik.register-fixture :as rf]
            [tik.remote :as remote]
            [tik.serve :as serve]
            [tik.store-registry :as registry]
            [tik.store.protocol :as store]
            [tik.sync-wire :as wire])
  (:import (java.io ByteArrayInputStream InputStream)
           (java.net URI)
           (java.time Duration Instant)))

(def ^:private url "http://127.0.0.1:7777/s/t")
(def ^:private actors ["steers" "alice" "vera" "eve"])

(def ^:private flow
  {:process/id :flow :process/version 1 :process/guard-vocab 2
   :process/roles {:worker {:members ["alice"]} :verifier {:members ["vera"]}}
   :process/facts {[:repo] :string [:pr :url] :string [:verdict] [:enum :changes :fine] [:merged] :boolean}
   :process/stages [{:stage/id :todo :waits-on :worker :guards []}
                    {:stage/id :proposed :after [:todo] :waits-on :verifier :guards [[:fact [:pr :url]]]}
                    {:stage/id :done :after [:proposed] :stage/sticky? true
                     :guards [[:fact [:merged]] [:signed-by :verifier [:merged]]]}]})

(defn- on-store [srv & argv]
  (binding [core/*root* (:root srv)] (cli/run-argv (mapv str argv))))

(defn- ok [r]
  (is (zero? (:exit r)) (str (:out r) (:err r)))
  (:out r))

(defn- as
  "Run tik on the store of `srv` as `actor`."
  [srv actor & argv]
  (apply on-store srv (concat argv ["--actor" actor "--key" (get-in srv [:keys actor])])))

(defn- minted [srv process title & facts]
  (let [id (first (str/split-lines (ok (as srv "alice" "new" process "--no-repo" "--title" title))))]
    (doseq [f facts] (ok (as srv "alice" "set" id f)))
    id))

(defn- router [{:keys [root]}]
  (serve/store-router {:host "127.0.0.1" :port 7777
                       :stores {"t" {:ctx {:name "t" :root root :actor "alice"} :origin url :board? false}}}))

(defn- bare-server
  "A store with the definitions flow and dispatch-policy, three tickets for
  the worker and one for the verifier, and no policy."
  []
  (let [{:keys [root]} (h/temp-store!)
        key-name #(str "dispatching-" %)
        srv {:root (str root)
             :keys (into {} (for [n actors] [n (str (:file (h/composite-key! (key-name n))))]))}
        processes (doto (io/file root "processes") (.mkdirs))]
    (spit (io/file root "actors")
          (str/join (for [n actors] (str (h/composite-actors-line n (key-name n) ["tik-event"]) "\n"))))
    (spit (io/file root "roles.edn")
          (pr-str {:supervisor {:members ["steers"]} :worker {:members ["alice"]} :verifier {:members ["vera"]}}))
    (h/signs-no-definitions! root)
    (spit (io/file processes "flow.edn") (pr-str flow))
    (io/copy (io/file "processes/dispatch-policy.edn") (io/file processes "dispatch-policy.edn"))
    (let [srv (assoc srv :ids {:old (minted srv "flow" "old" "repo=\"tik\"")
                               :docs (minted srv "flow" "docs" "repo=\"docs\"")
                               :new (minted srv "flow" "new" "repo=\"tik\"")
                               :review (minted srv "flow" "review" "repo=\"tik\"" "pr.url=\"https://x/1\"")})]
      (assoc srv :router (router srv)))))

(defn- policy [srv & argv]
  (apply as srv "steers" "dispatch" "policy" argv))

(defn- server
  "`bare-server` with a policy for every role and one for the worker, both
  in force."
  []
  (let [srv (bare-server)
        every (minted srv "dispatch-policy" "every role")
        worker (minted srv "dispatch-policy" "worker")]
    (ok (policy srv "set" "standing" "{:order :oldest-first}" "--role" "every-role" "--ticket" every))
    (ok (policy srv "set" "standing" "{:slots 2}" "--role" "worker" "--ticket" worker))
    (ok (policy srv "set" "standing" "{:own-policies [:worker]}" "--role" "every-role"))
    (assoc srv :every every :worker worker)))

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
   (let [f (io/file (h/temp-dir! "tik-dispatching") "stores.edn")
         state (str (h/temp-dir! "tik-dispatching-state"))]
     (spit f (pr-str {:stores {:t {:url url :mode :direct :org "o" :actor actor :key (get-in srv [:keys actor])}}}))
     (fn [& argv]
       (with-redefs [registry/path (constantly (str f))
                     paths/state-home (constantly state)]
         (binding [core/*root* nil]
           (cli/run-argv (into ["--store" "t"] (map str) argv) {:transport (network srv instead)})))))))

(defn- ask
  "POST v1/`path` as `actor`: the status and the message."
  [srv actor path msg]
  (remote/call {:url url :origin url :actor actor :key (get-in srv [:keys actor]) :transport (network srv (constantly nil))}
               :post (str "v1/" path) msg {}))

(defn- readings-file [x]
  (let [f (io/file (h/temp-dir! "tik-dispatching-file") "r.edn")]
    (spit f (pr-str x))
    (str f)))

(defn- plan [srv role & [readings]]
  (canonical/parse (ok (on-store srv "dispatch" "plan" "--role" role "--edn" "--readings" (readings-file (or readings {:cap 5}))))))

(defn- names [srv entries]
  (let [by-id (into {} (map (fn [[k id]] [(parse-uuid id) k])) (:ids srv))]
    (mapv (comp by-id :ticket) entries)))

(defn- events-of [srv]
  (binding [core/*root* (:root srv)]
    (let [s (core/the-store)]
      (into {} (for [t (store/ticket-ids s)] [t (set (map :event/id (store/events s t)))])))))

(defn- without-time [answer] (dissoc answer :at))

;; ------------------------------------------------------------ one write

(deftest one-write-changes-the-next-answer
  (let [srv (server)
        started #(names srv (:start (plan srv %)))]
    (is (= [:old :docs] (started "worker")))
    (is (= [:review] (started "verifier")))
    (testing "the slots"
      (ok (policy srv "set" "standing" "{:slots 1}" "--role" "worker"))
      (is (= [:old] (started "worker"))))
    (testing "a selector, for a while"
      (ok (policy srv "set" "override" "{:where [\"fact:repo=docs\"] :slots 3}" "--role" "worker" "--for" "PT4H"))
      (is (= [:docs] (started "worker")))
      (let [{:keys [fields]} (:policy (plan srv "worker"))]
        (is (= [[:worker :override] "steers"] ((juxt :from :by) (:where fields))))
        (is (= [:every-role :standing] (:from (:order fields))))))
    (testing "its end shows the standing values again and is named"
      (ok (policy srv "end" "--role" "worker"))
      (is (= [:old] (started "worker")))
      (is (= [[:worker :override]] (map :layer (filter #(= :expired (:note %)) (:notes (:policy (plan srv "worker")))))))
      (is (str/includes? (ok (policy srv "end" "--role" "worker")) "no override")))
    (testing "one write for every role reaches two roles"
      (ok (policy srv "set" "override" "{:slots 0}" "--role" "every-role" "--for" "PT1H"))
      (is (= [[] []] (map started ["worker" "verifier"])))
      (ok (policy srv "end" "--role" "every-role"))
      (is (= [[:old] [:review]] (map started ["worker" "verifier"]))))
    (testing "an order"
      (ok (as srv "alice" "set" (get-in srv [:ids :docs]) (str "link.depends-on=" (get-in srv [:ids :new]))))
      (ok (policy srv "set" "standing" "{:slots 3}" "--role" "worker"))
      (is (= [:old :new] (started "worker")))
      (ok (policy srv "set" "standing" "{:order :finish-first}" "--role" "worker"))
      (is (= [:new :old] (started "worker")) "the one another ticket waits for"))))

(deftest a-request-comes-first-and-keeps-its-note
  (let [srv (server)
        new (get-in srv [:ids :new])
        docs (get-in srv [:ids :docs])
        first! (fn [id & more] (apply policy srv "first" id "--role" "worker" more))
        listed #(:requests (plan srv "worker"))]
    (is (str/includes? (:err (first! new)) "--for and --note"))
    (ok (first! new "--for" "PT8H" "--note" "the release waits"))
    (let [{:keys [start]} (plan srv "worker")]
      (is (= [:new :old] (names srv start)))
      (is (= ["steers" "the release waits"] ((juxt :by :note) (:requested (first start))))))
    (let [at (:at (first (listed)))]
      (ok (first! docs "--for" "PT1H" "--note" "then this one"))
      (is (= [:new :docs] (names srv (listed))))
      (is (= at (:at (first (listed)))) "another entry keeps its time"))
    (ok (first! new "--drop"))
    (is (= [:docs] (names srv (listed))))
    (is (str/includes? (:err (first! new "--drop")) "nobody asked"))
    (is (str/includes? (:err (first! docs "--for" "P9D" "--note" "long")) "more than 7 days"))))

;; ------------------------------------------------------------ one answer

(deftest every-surface-gives-one-answer
  (let [^Instant now (core/now)
        srv (server)
        ids (:ids srv)
        before (events-of srv)
        readings {:cap 3 :open {"tik" 1}
                  :sessions [{:ticket (:old ids) :id "s1" :state "working" :status "idle" :started {:heads ["x"]}}
                             {:ticket (:review ids) :id "s2" :state "done" :started {:heads []}}]
                  :unstartable {(:docs ids) "archived"}}
        other (assoc srv :router (router srv))
        alice (direct srv "alice")
        again (direct other "alice")
        file (readings-file readings)]
    (with-redefs [core/now (constantly (.plus now (Duration/ofMinutes 5)))]
      (doseq [argv [["dispatch" "plan" "--role" "worker" "--readings" file]
                    ["dispatch" "why" (:docs ids) "--role" "worker" "--readings" file]
                    ["dispatch" "policy" "--role" "worker"]]
              fmt [["--edn"] ["--format" "json"] []]
              :let [here (ok (apply on-store srv (into argv fmt)))]]
        (is (= here (ok (apply alice (into argv fmt)))) (pr-str argv fmt))
        (is (= here (ok (apply again (into argv fmt)))) (pr-str argv fmt)))
      (let [answer (plan srv "worker" readings)]
        (is (= [[:old :wake]] (map vector (names srv (:continue answer)) (map :how (:continue answer)))))
        (is (= [:review] (names srv (:end answer))))
        (is (= [:new] (names srv (:start answer))))
        (let [[status msg] (ask srv "alice" "dispatch" {"role" ":worker" "readings" (pr-str readings)})
              rests-on (set (map #(get % "ticket") (get msg "receipts")))]
          (is (= [200 answer] [status (canonical/parse (get msg "edn"))]))
          (is (every? rests-on (conj (vals ids) (:every srv) (:worker srv))) "a receipt for the policy tickets too")))
      (testing "the SQLite store answers the same"
        (let [here (plan srv "worker" readings)]
          (is (= before (events-of srv)) "no answer stored an event")
          (ok (on-store srv "store" "migrate" "--to" "sqlite"))
          (is (= here (plan srv "worker" readings)))
          (is (= here (canonical/parse (ok ((direct (assoc srv :router (router srv)) "alice")
                                            "dispatch" "plan" "--role" "worker" "--readings" file "--edn"))))))))))

(deftest a-dispatcher-starts-what-the-policy-of-a-store-names
  (let [srv (server)
        old (get-in srv [:ids :old])
        sessions (atom [])
        started (atom [])
        clock (atom (inst-ms (core/now)))
        runner (process-fake/runner
                [[["sessions"] (fn [_ _] {:out (json/write-string @sessions)})]
                 [dispatch/processes-argv {:out "1 0 Fri Dec 25 10:00:01 2026 0:00.00"}]
                 [["account"] {:out "{\"cap\":1}"}]
                 [#(= "start" (first %))
                  (fn [[_ ticket] {:keys [in]}]
                    (swap! started conj [ticket in])
                    (swap! sessions conj {"ticket" ticket "id" ticket "state" "working" "status" "busy" "pid" (+ 7 (count @sessions))
                                          "startedAt" @clock "lastOutputAt" @clock "toolPids" []})
                    {})]
                 [(constantly true) (fn [argv _] (select-keys (apply on-store srv argv) [:exit :out :err]))]])
        ctx (dispatcher/context
              (dispatch/check-config {:mode :run :list ["sessions"] :end ["end" "{ticket}"] :start ["start" "{ticket}"]
                                      :readings ["account"] :prompt {:start "{title}: {explain}{status}" :wake "{ticket}"}})
              (str (h/temp-dir! "tik-dispatching-run")) {:actor "alice"}
              {:role "worker" :runner runner :now #(deref clock) :tik-argv identity})
        before (events-of srv)
        look #(binding [*err* (java.io.StringWriter.)] (apply dispatcher/look! ctx %))
        after-one (look [{} {:tik/dispatch 1 :sessions [] :tickets {} :problems []}])]
    (is (= [old] (map first @started)) (pr-str (:problems (second after-one))))
    (is (re-find #"(?s)^old: .*proposed" (second (first @started))))
    (swap! clock + 60000)
    (let [after-two (look after-one)]
      (is (= [old] (map first @started)) "its session holds the one slot")
      (swap! sessions assoc-in [0 "status"] "idle")
      (look after-two)
      (is (= [:old :docs] (names srv (for [[ticket] @started] {:ticket (parse-uuid ticket)})))
          "the idle session is not woken, and its slot goes to the next ticket"))
    (is (= before (events-of srv)) "no event was signed")))

(deftest a-reader-without-readings-gets-the-last-report
  (let [srv (server)
        role {"role" ":worker"}
        readings {:cap 1}
        edn (fn [[status msg]] (is (= 200 status) (pr-str msg)) (canonical/parse (get msg "edn")))
        mine #(without-time (edn (ask srv "alice" "dispatch" (assoc role "readings" (pr-str %)))))]
    (let [{:keys [from start next slots]} (edn (ask srv "eve" "dispatch" role))]
      (is (= {:kind :none} from))
      (is (= [[] [:old :docs :new] nil] [start (names srv next) (:cap slots)])))
    (let [first-answer (mine readings)]
      (is (= {:kind :readings} (:from first-answer)))
      (let [{:keys [from start]} (edn (ask srv "eve" "dispatch" role))]
        (is (= [:report "alice" []] ((juxt :kind :actor :others) from)))
        (is (inst? (:at from)))
        (is (= [:old] (names srv start))))
      (is (str/includes? (ok ((direct srv "eve") "dispatch" "plan" "--role" "worker")) "over the report of alice, 0 min old"))
      (mine {:cap 4})
      (is (= first-answer (mine readings)) "a report changes no dispatcher's answer"))
    (testing "a report is for its role and its time"
      (is (= {:kind :none} (:from (edn (ask srv "eve" "dispatch" {"role" ":verifier"})))))
      (let [later (.plus ^Instant (core/now) (Duration/ofHours 25))]
        (is (nil? (reports/latest (:root srv) :worker later)))
        (is (some? (reports/latest (:root srv) :worker (core/now))))))))

(deftest the-routes-refuse-and-say-why
  (let [srv (server)
        before (events-of srv)]
    (doseq [[actor path msg status error said]
            [["eve" "dispatch" {"role" ":worker" "readings" "{}"} 403 "dispatch/not-a-member" "eve is no member of :worker"]
             ["vera" "dispatch" {"role" ":worker" "readings" "{}"} 403 "dispatch/not-a-member" "vera"]
             ["alice" "dispatch" {"role" ":gardener"} 400 "read/refused" "names the role :gardener"]
             ["alice" "dispatch" {"role" ":every-role"} 400 "read/refused" ":every-role"]
             ["alice" "dispatch" {"role" nil} 400 "read/malformed" "EDN"]
             ["alice" "dispatch" {"role" ":worker" "ticket" "d2b9"} 400 "read/malformed" "full id"]
             ["alice" "dispatch" {"role" ":worker" "readings" "[]"} 400 "read/refused" "no EDN map"]
             ["alice" "dispatch" {"role" ":worker" "readings" "{:cap -1}"} 400 "read/refused" ":cap"]
             ["alice" "dispatch" {"role" ":worker" "readings" "{:open {\"tik\" -1}}"} 400 "read/refused" ":open"]
             ["alice" "dispatch/check" {"role" ":worker" "record" ":role"} 400 "read/refused" "no record :role"]
             ["alice" "dispatch/check" {"role" "{"} 400 "read/refused" ""]
             ["alice" "dispatch/other" {"role" ":worker"} 404 "sync/not-found" ""]]
            :let [[s m] (ask srv actor path msg)]]
      (is (= [status error] [s (get m "error")]) (pr-str path msg))
      (is (str/includes? (str (get m "detail")) said) (pr-str path msg m)))
    (is (= before (events-of srv)))))

(deftest a-client-refuses-a-server-it-does-not-understand
  (let [srv (server)
        argv ["dispatch" "plan" "--role" "worker"]
        answering (fn [status x] (apply (direct srv "alice" #(when (= "dispatch" %) (wire-answer status x))) argv))
        old (answering 404 {"error" "sync/not-found"})
        newer (answering 200 {"edn" "{:format 7}" "receipts" [] "trust" "t"})]
    (is (= 3 (:exit (answering 400 {"error" "read/refused" "detail" "no"}))))
    (testing "a refusal ends the command once, also for a caller that catches the exit"
      (let [codes (atom [])]
        (binding [core/*exit-fn* (fn [code] (swap! codes conj code) (throw (ex-info "exit" {:reason :tik/exit :code code})))
                  *err* (java.io.StringWriter.)]
          (is (thrown? clojure.lang.ExceptionInfo
                       (direct/run {:name "t" :url url :actor "alice" :key (get-in srv [:keys "alice"])} "dispatch"
                                   {:pos ["plan"] :opts {:role "worker"}
                                    :transport (network srv #(when (= "dispatch" %) (wire-answer 400 {"error" "read/refused"})))}))))
        (is (= [3] @codes))))
    (is (= [3 ""] ((juxt :exit :out) old)))
    (is (str/includes? (:err old) "too old"))
    (is (= [69 ""] ((juxt :exit :out) newer)))
    (is (str/includes? (:err newer) "format 7, and this tik knows format 1"))
    (is (= [69 ""] ((juxt :exit :out) (answering 200 {"edn" "{" "receipts" [] "trust" "t"}))))))

;; ------------------------------------------------------------ writing

(deftest what-cannot-be-a-policy-is-not-signed
  (let [srv (server)
        spare (minted srv "dispatch-policy" "spare")
        before (events-of srv)
        steers (direct srv "steers")]
    (doseq [[argv said] [[["set" "standing" "{:where [\"stage=:landed\"]}" "--role" "worker"] "names the stage landed"]
                         [["set" "standing" "{:where [\"fact:repo=tik or fact:repo=docs\"]}" "--role" "worker"] "bare word or"]
                         [["set" "standing" "{:where [\"fact:repo=nowhere\"]}" "--role" "worker"] "--allow-empty"]
                         [["set" "standing" "{:stage-roles [[:todo :verifier]]}" "--role" "worker"] "belongs to the policy for every role"]
                         [["set" "standing" "{:order {:limit 2}}" "--role" "worker"] "which is a field of the policy"]
                         [["set" "standing" "{:size 2}" "--role" "worker"] "is no field"]
                         [["set" "override" "{:slots 1}" "--role" "worker"] ":until is missing"]
                         [["set" "override" "{:slots 1}" "--role" "worker" "--for" "P40D"] "31 days"]
                         [["set" "override" "{:slots 1}" "--role" "worker" "--for" "4h"] "ISO 8601"]
                         [["set" "standing" "{:slots 1}" "--role" "worker" "--for" "PT1H"] "belongs to an override"]
                         [["set" "standing" "{:slots 1}" "--role" "gardener" "--ticket" spare] "names the role :gardener"]
                         [["set" "standing" "{:slots 1}" "--role" "worker" "--ticket" spare] "retire it first"]
                         [["set" "standing" "{:slots 1}" "--role" "verifier" "--ticket" (:worker srv)] "another role"]
                         [["set" "standing" "{:slots 1}" "--role" "verifier"] "no ticket holds the policy"]
                         [["set" "standing" "{:slots 1}"] "which role"]
                         [["retire" "--role" "worker"] ":own-policies"]
                         [["retire" "--role" "every-role"] "--yes"]]
            tik [(partial policy srv) #(apply steers "dispatch" "policy" %&)]
            :let [r (apply tik argv)]]
      (is (not (zero? (:exit r))) (pr-str argv))
      (is (str/includes? (str (:out r) (:err r)) said) (pr-str argv (:out r) (:err r))))
    (is (= before (events-of srv)))
    (testing "an empty selection is signed when told to, and the answer warns"
      (ok (policy srv "set" "standing" "{:where [\"fact:repo=nowhere\"]}" "--role" "worker" "--allow-empty"))
      (let [{:keys [selects notes]} (:policy (plan srv "worker"))]
        (is (zero? selects))
        (is (some #{{:note :selects-none}} notes))))))

(deftest a-damaged-policy-stops-and-its-command-repairs-it
  (let [srv (server)
        idle {:cap 5 :sessions [{:ticket (get-in srv [:ids :old]) :id "s" :state "working" :status "busy"}]}
        state #(let [{:keys [policy start keep]} (plan srv "worker" idle)] [(:state policy) (names srv start) (names srv keep)])
        sound [:in-force [:docs] [:old]]]
    (is (= sound (state)))
    (doseq [via [(partial policy srv) #(apply (direct srv "steers") "dispatch" "policy" %&)]]
      (ok (as srv "eve" "set" (:worker srv) "dispatch.standing={:slots 9}"))
      (is (= [:broken [] [:old]] (state)))
      (let [[broken] (:broken (:policy (plan srv "worker" idle)))]
        (is (= [:foreign "eve" "tik dispatch policy repair --role worker"] ((juxt :cause :by :repair) broken))))
      (is (str/includes? (ok (on-store srv "dispatch" "plan" "--role" "worker")) "nothing starts"))
      (is (str/includes? (ok (via "repair" "--role" "worker")) "[:dispatch :standing] {:slots 2}") "each value is shown")
      (is (= sound (state)))
      (is (str/includes? (ok (via "repair" "--role" "worker")) "needs no repair")))
    (testing "the policy for every role damaged stops the verifier as well"
      (ok (as srv "eve" "set" (:every srv) "dispatch.role=:verifier"))
      (is (= [] (:start (plan srv "verifier"))))
      (ok (policy srv "repair" "--role" "every-role"))
      (is (= [:review] (names srv (:start (plan srv "verifier"))))))
    (testing "a retired policy starts nothing, and a new ticket takes its place"
      (ok (policy srv "retire" "--role" "every-role" "--yes"))
      (is (= :missing (first (state))))
      (let [next-one (minted srv "dispatch-policy" "every role again")
            set-it #(apply policy srv "set" "standing" "{:slots 5}" "--role" "every-role" "--ticket" next-one %&)
            r (set-it)]
        (is (= 1 (:exit r)))
        (is (every? #(str/includes? (str (:out r) (:err r)) %) [":own-policies" ":order" "--yes"]) "what the old one held is named")
        (ok (set-it "--yes"))
        (is (= sound (state)))))))

(deftest a-policy-that-changed-meanwhile-is-not-overwritten
  (let [srv (server)
        check dispatching/check-answer
        meddled (atom false)
        meddle (fn [f]
                 (reset! meddled false)
                 (with-redefs [dispatching/check-answer
                               (fn [s t request]
                                 (let [answer (check s t request)]
                                   (when (and (:record request) (compare-and-set! meddled false true))
                                     ;; a thread of its own shares no binding with the command it interrupts
                                     (let [done (promise)]
                                       (.start (Thread. #(deliver done (as srv "steers" "set" (:worker srv) "dispatch.standing={:slots 0}"))))
                                       (ok @done)))
                                   answer))]
                   (f)))
        argv ["set" "standing" "{:slots 4}" "--role" "worker"]]
    (doseq [f [#(apply policy srv argv)
               #(apply (direct srv "steers") "dispatch" "policy" argv)]]
      (ok (policy srv "set" "standing" "{:slots 2}" "--role" "worker"))
      (let [r (meddle f)]
        (is @meddled)
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "changed since it was read")))
      (is (zero? (get-in (plan srv "worker") [:policy :fields :slots :value]))))))

(deftest only-a-member-of-the-steering-role-signs
  (let [srv (server)
        spare (minted srv "dispatch-policy" "spare")
        before (events-of srv)]
    (doseq [argv [["set" "standing" "{:slots 1}" "--role" "worker"]
                  ["set" "standing" "{:slots 1}" "--role" "verifier" "--ticket" spare]
                  ["set" "override" "{:slots 1}" "--role" "worker" "--for" "PT1H"]
                  ["first" (get-in srv [:ids :new]) "--role" "worker" "--for" "PT1H" "--note" "mine"]
                  ["end" "--role" "worker"]
                  ["repair" "--role" "worker"]
                  ["retire" "--ticket" (:worker srv) "--yes"]]
            tik [(partial as srv "alice") (direct srv "alice")]
            :let [r (apply tik "dispatch" "policy" argv)]]
      (is (= 1 (:exit r)) (pr-str argv))
      (is (str/includes? (:err r) "alice is no member of :supervisor, whose members sign policies: steers") (pr-str argv (:err r))))
    (is (= before (events-of srv)))))

(deftest the-count-is-that-of-the-policy-after-the-write
  (let [srv (server)
        change (fn [& argv] (apply policy srv "set" argv))
        counted #(re-seq #"selects \d+" (ok %))]
    (ok (change "standing" "{:where [\"fact:repo=docs\"]}" "--role" "worker"))
    (is (= ["selects 3"] (counted (change "standing" "{:where nil}" "--role" "worker"))))
    (ok (change "standing" "{:where [\"fact:repo=nowhere\"]}" "--role" "worker" "--allow-empty"))
    (is (= ["selects 3"] (counted (change "standing" "{:where nil}" "--role" "worker"))) "no --allow-empty to leave an empty one")
    (testing "under an override, and once it has ended"
      (ok (change "override" "{:where [\"fact:repo=docs\"]}" "--role" "worker" "--for" "PT1H"))
      (is (= ["selects 1" "selects 2"] (counted (change "standing" "{:where [\"fact:repo=tik\"]}" "--role" "worker"))))
      (is (str/includes? (:err (change "standing" "{:where [\"fact:repo=nowhere\"]}" "--role" "worker")) "--allow-empty")))))

(deftest an-instant-out-of-range-is-refused-and-repaired
  (let [srv (server)
        far "#inst \"+999999999-12-31T23:59:59Z\""
        new (get-in srv [:ids :new])
        record (str "{:slots 1 :until " far "}")]
    (doseq [argv [["set" "override" "{:slots 1}" "--role" "worker"] ["first" new "--role" "worker" "--note" "n"]]]
      (is (str/includes? (:err (apply policy srv (conj argv "--for" "P400000000000D"))) "of at most a year")))
    (let [[status msg] (ask srv "alice" "dispatch/check" {"role" ":worker" "record" ":override" "value" record})]
      (is (= [200 [:until]] [status (map :field (:problems (canonical/parse (get msg "edn"))))])))
    (ok (policy srv "first" new "--role" "worker" "--for" "PT8H" "--note" "n"))
    (is (= [400 "read/refused"]
           (let [[status msg] (ask srv "alice" "dispatch"
                                   {"role" ":worker"
                                    "readings" (str "{:cap 1 :sessions [{:ticket \"" new "\" :id \"s\" :state \"done\" :started {:heads [] :request " far "}}]}")})]
             [status (get msg "error")])))
    (doseq [actor ["steers" "eve"]]
      (ok (as srv actor "set" (:every srv) (str "dispatch.override=" record)))
      (is (= [:broken []] ((juxt (comp :state :policy) :start) (plan srv "worker"))))
      (ok (if (= "steers" actor)
            (policy srv "end" "--role" "every-role")
            (policy srv "set" "override" "{:slots 2}" "--role" "every-role" "--for" "PT1H" "--yes")))
      (is (= :in-force (:state (:policy (plan srv "worker"))))))))

(deftest a-stored-instant-after-9999-stops-no-command-in-direct-mode
  (let [srv (server)
        steers (direct srv "steers")]
    (ok (as srv "eve" "set" (:worker srv) "dispatch.override={:until #inst \"+10000-01-01T00:00:00Z\"}"))
    (is (= 200 (first (ask srv "alice" "dispatch/check" {"role" ":verifier"}))))
    (doseq [verb ["status" "explain" "log"]]
      (is (zero? (:exit (steers verb (:worker srv)))) verb))
    (is (str/includes? (ok (steers "status" (:worker srv))) "+10000-01-01T00:00:00Z"))
    (is (zero? (:exit (steers "dispatch" "policy" "--role" "worker"))))
    (is (= :broken (:state (:policy (plan srv "worker")))))
    (ok (steers "dispatch" "policy" "set" "standing" "{:slots 1}" "--role" "every-role"))
    (ok (steers "dispatch" "policy" "end" "--role" "worker"))
    (is (= :in-force (:state (:policy (plan srv "worker")))))
    (testing "the value stays in the log, and the commands go on"
      (ok (steers "dispatch" "policy" "set" "override" "{:slots 1}" "--role" "worker" "--for" "PT1H"))
      (is (= 1 (get-in (plan srv "worker") [:policy :fields :slots :value]))))))

(deftest a-malformed-register-is-refused-with-and-without-readings
  (let [srv (server)]
    (spit (io/file (:root srv) "roles.edn") "{:worker")
    (doseq [readings [{} {"readings" "{:cap 1}"}]
            :let [[status msg] (ask srv "alice" "dispatch" (merge {"role" ":worker"} readings))]]
      (is (= [400 "read/refused"] [status (get msg "error")]))
      (is (str/includes? (get msg "detail") "malformed role register")))))

;; ------------------------------------------------------------ the definition in a store

(deftest a-policy-in-force-is-in-nobodys-inbox-and-stays-writable
  (let [srv (server)
        policies [(:every srv) (:worker srv)]
        shown (fn [& argv] (let [out (ok (apply on-store srv argv))] (filter #(str/includes? out (subs % 0 8)) policies)))]
    (is (= policies (shown "ls" "--all")) "the listing would show them")
    (doseq [argv [["ls"] ["next" "--actor" "steers"] ["next" "--role" ":supervisor"] ["ls" "acts-next=steers"] ["ls" "acts-next=:supervisor"]]]
      (is (empty? (apply shown argv)) (pr-str argv)))
    (testing "only records of policy tickets carry one"
      (binding [core/*root* (:root srv)]
        (let [s (core/the-store)]
          (is (= (set policies) (set (map (comp str :id) (filter #(contains? % :dispatch) (:rows (dc/warm-records s (core/now)))))))))))
    (testing "a gated member of the steering role writes again and again through the server"
      (spit (io/file (:root srv) "write-policy.edn") "{:actors {\"alice\" :open}}")
      (let [steers #(apply (direct srv "steers") "dispatch" "policy" %&)]
        (doseq [n [1 3 2]]
          (ok (steers "set" "standing" (str "{:slots " n "}") "--role" "worker"))
          (ok (steers "set" "override" (str "{:slots " n "}") "--role" "worker" "--for" "PT1H"))
          (is (= n (get-in (plan srv "worker") [:policy :fields :slots :value]))))
        (ok (steers "end" "--role" "worker"))))))

(deftest a-policy-ticket-without-its-definition-stops-its-role
  (let [srv (bare-server)
        named (io/file (:root srv) "processes" "dispatch-policy.edn")
        archived #(set (.listFiles (io/file (:root srv) "processes" "by-hash")))
        every (minted srv "dispatch-policy" "every role")
        before (archived)
        text (slurp named)]
    (ok (policy srv "set" "standing" "{}" "--role" "every-role" "--ticket" every))
    (spit named (str/replace text ":process/version 1" ":process/version 2"))
    (let [worker (minted srv "dispatch-policy" "worker")]
      (ok (as srv "steers" "set" worker "dispatch.role=:worker"))
      (spit named text)
      (doseq [f (remove before (archived))] (spit f "{"))
      ;; run-tik! starts with empty caches, so the archived definition is read again
      (let [{:keys [policy start]} (canonical/parse (ok (h/run-tik! {:root (:root srv)} "dispatch" "plan" "--role" "worker" "--edn")))]
        (is (= [:broken [] [[:underivable (parse-uuid worker)]]]
               [(:state policy) start (map (juxt :cause :ticket) (:broken policy))]))
        (is (= [:review] (names srv (:start (plan srv "verifier")))) "another role goes on")))))

(deftest a-policy-ticket-whose-log-cannot-be-read-stops-its-role
  (let [srv (server)
        dir (io/file (:root srv) "tickets" (:worker srv) "events")
        files #(set (filter (fn [f] (str/ends-with? (str f) ".edn")) (.listFiles dir)))
        stops (fn [cause]
                (let [{:keys [policy start]} (plan srv "worker")]
                  (is (= [:broken [] [cause]] [(:state policy) start (distinct (map :cause (:broken policy)))]))
                  (is (= [:review] (names srv (:start (plan srv "verifier")))) "another role goes on")))]
    (testing "no event reads: the role is listed and has no policy of its own"
      ;; a record derived before its file was damaged would answer from memory
      (ok (as srv "steers" "set" (:worker srv) "dispatch.standing={:slots 3}"))
      (doseq [f (files)] (spit f "{"))
      (stops :no-policy-of-its-own)
      (is (some #(= :unread-ticket (:note %)) (:notes (:policy (plan srv "worker"))))))))

;; ------------------------------------------------------------ the verbs

(deftest only-three-subcommands-ask-the-store
  (let [pulled (atom [])
        replica {:opts {} :transport nil}]
    (with-redefs [remote/ensure-url-replica! (fn [& _] (swap! pulled conj :looked) nil)
                  core/replica? (constantly false)]
      (doseq [[sub asks?] {"plan" true "why" true "policy" true
                           "run" false "check" false "status" false "retry" false "adopt" false nil false}
              :let [pos (if sub [sub] [])]]
        (testing (str "dispatch " sub)
          (reset! pulled [])
          (is (= asks? (remote/asks-store? pos)))
          (is (= (not asks?) (direct/store-free? "dispatch" pos)))
          (remote/before-command! "dispatch" (assoc replica :pos pos))
          (is (= (if asks? [:looked] []) @pulled)))))
    (testing "in direct mode the others send nothing"
      (let [srv {:router (fn [_] (throw (ex-info "asked the server" {})))
                 :keys {"alice" (str (:file (h/composite-key! "dispatching-alice")))}}
            r ((direct srv "alice") "dispatch" "status" "--role" "worker")]
        (is (not (str/includes? (str (:out r) (:err r)) "asked the server")))))
    (testing "on a replica that cannot pull, an answer is refused"
      (with-redefs [remote/ensure-url-replica! (constantly nil)
                    core/replica? (constantly true)
                    remote/offline? (constantly true)]
        (binding [core/*exit-fn* (fn [code] (throw (ex-info "exit" {:code code})))]
          (is (thrown-with-msg? clojure.lang.ExceptionInfo #"exit"
                                (binding [*err* (java.io.StringWriter.)]
                                  (remote/before-command! "dispatch" {:pos ["plan"] :opts {}}))))
          (is (nil? (remote/before-command! "dispatch" {:pos ["status"] :opts {}}))))))))

(deftest the-signed-role-register-says-who-steers-and-who-reports
  (let [{:keys [root keys claude] :as fx} (rf/registered!)
        srv {:root root :keys {"seb" (first keys) "claude" claude}}
        plan #(on-store srv "dispatch" "plan" "--role" "worker")]
    (io/copy (io/file "processes/dispatch-policy.edn") (io/file root "processes" "dispatch-policy.edn"))
    (with-redefs [registry/path (constantly (str (:registry fx)))]
      (let [every (first (str/split-lines (ok (as srv "claude" "new" "dispatch-policy" "--no-repo" "--title" "every role"))))
            state #(binding [core/*root* root]
                     (get-in (dispatching/plan-answer (core/the-store) (core/now) {:role :worker}) [:policy :state]))
            member? #(binding [core/*root* root] (dispatching/member? %1 %2))]
        (testing "the definition names no supervisor, so the register's member steers"
          (ok (as srv "claude" "dispatch" "policy" "set" "standing" "{:order :oldest-first}" "--role" "every-role" "--ticket" every))
          (is (= :in-force (state)))
          (ok (plan)))
        (testing "only the register's members of a role report for it"
          (is (member? :worker "claude"))
          (is (not (member? :worker "seb"))))
        (testing "a member the register removed steers no more"
          (ok (rf/tik fx "roles" "remove" "supervisor" "claude" "--key" (first keys) "--touch-key" (first (:touch fx))))
          (is (= :missing (state)))
          (is (not (zero? (:exit (as srv "claude" "dispatch" "policy" "set" "standing" "{:slots 1}" "--role" "every-role"))))))))))
