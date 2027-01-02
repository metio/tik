;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.direct-test
  "Direct server mode (ADR 0062): a registry entry with :mode :direct
  runs every verb against the server through its v1 API, keeps nothing
  of the store on this host, and exits 69 when the server cannot be
  reached."
  (:require [briko.http.fake :as fake]
            [briko.json :as json]
            [briko.paths :as paths]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.context :as context]
            [tik.derivation-cache :as dc]
            [tik.dag :as dag]
            [tik.direct :as direct]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.process :as process]
            [tik.probe-runner :as probes]
            [tik.register-fixture :as rf]
            [tik.remote :as remote]
            [tik.review :as review]
            [tik.role-source :as membership]
            [tik.tty :as tty]
            [tik.serve :as serve]
            [tik.sign :as sign]
            [tik.store-registry :as registry]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.sync-server :as sync-server]
            [tik.sync-wire :as wire]
            [tik.verify :as verify]
            [tik.waiting :as waiting])
  (:import (java.io ByteArrayInputStream InputStream)
           (java.net URI)
           (java.nio.file Files LinkOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.time Instant)))

(def ^:private url "http://127.0.0.1:7777/s/t")

(defn- server
  "Store t of a multi-store router with the support-request definition
  published, alice's and bob's composite keys granted tik-event (alice's
  also tik-process and tik-witness), and one ticket alice minted."
  []
  (let [{:keys [root]} (h/temp-store!)
        ks {"alice" (str (:file (h/composite-key! "direct-alice")))
            "bob" (str (:file (h/composite-key! "direct-bob")))
            "witness" (str (:file (h/composite-key! "direct-witness")))}]
    (spit (io/file root "actors")
          (str (h/composite-actors-line "alice" "direct-alice" ["tik-event" "tik-process"]) "\n"
               (h/composite-actors-line "alice" "direct-witness" ["tik-witness"]) "\n"
               (h/composite-actors-line "bob" "direct-bob" ["tik-event"]) "\n"))
    (h/signs-no-definitions! root)
    (io/copy (io/file "processes/support-request.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "support-request.edn"))
    (let [out (binding [core/*root* (str root)]
                (cli/run-argv ["new" "support-request" "--no-repo" "--title" "seeded"
                               "--actor" "alice" "--key" (ks "alice")]))]
      {:root (str root) :keys ks
       :ticket (parse-uuid (first (str/split-lines (:out out))))
       :router (serve/store-router {:host "127.0.0.1" :port 7777
                                    :stores {"t" {:ctx {:name "t" :root (str root) :actor "alice"}
                                                  :origin url :board? false}}})})))

(defn- ring-request [{:keys [method url headers body]}]
  (let [u (URI. url)]
    {:request-method method :uri (.getRawPath u) :query-string (.getRawQuery u)
     :headers (assoc (into {} (for [[k v] headers] [(str/lower-case k) v]))
                     "host" (str (.getHost u) ":" (.getPort u)))
     :body (when body (ByteArrayInputStream. ^bytes body))}))

(defn- hop-answer [r]
  {:status (:status r)
   :headers (into {} (for [[k v] (:headers r)] [(str/lower-case k) (str v)]))
   :body (let [b (:body r)]
           (cond (instance? InputStream b) (.readAllBytes ^InputStream b)
                 (string? b) b
                 (nil? b) ""
                 :else (str b)))})

(defn- network [srv up]
  (fake/transport [[(constantly true)
                    (fn [hop]
                      (if @up
                        (hop-answer ((:router srv) (ring-request hop)))
                        (fake/connect-failed)))]]))

(defn- host
  "A host whose registry names store t of `srv` in direct mode for
  `actor`, its entry extended with `more`, with its own empty state home:
  {:tik f :state dir :up atom}."
  [srv actor & {:as more}]
  (let [cfg (h/temp-dir! "tik-direct-registry")
        state (h/temp-dir! "tik-direct-state")
        f (io/file cfg "stores.edn")
        up (atom true)]
    (spit f (pr-str {:stores {:t (merge {:url url :mode :direct :org "o" :actor actor
                                         :key (get-in srv [:keys actor])}
                                        more)}}))
    {:state state :up up
     :tik (fn [& argv]
            (with-redefs [registry/path (constantly (str f))
                          paths/state-home (constantly (str state))]
              (binding [core/*root* nil]
                (cli/run-argv (into ["--store" "t"] (map str) argv) {:transport (network srv up)}))))}))

(defn- two-actor-host
  "A host whose registry names store t of `srv` twice in direct mode, as
  :t for alice and :t-bob for bob, on one :url."
  [srv]
  (let [cfg (h/temp-dir! "tik-direct-registry")
        state (h/temp-dir! "tik-direct-state")
        f (io/file cfg "stores.edn")
        entry (fn [actor] {:url url :mode :direct :org "o" :actor actor
                           :key (get-in srv [:keys actor])})]
    (spit f (pr-str {:stores {:t (entry "alice") :t-bob (entry "bob")}}))
    (fn [env & argv]
      (with-redefs [registry/path (constantly (str f))
                    paths/state-home (constantly (str state))
                    context/env (fn [k] (get env k))]
        (binding [core/*root* nil]
          (cli/run-argv (mapv str argv) {:transport (network srv (atom true))}))))))

(defn- said [r] (str (:out r) (:err r)))

(defn- files-under [dir]
  (filterv #(.isFile ^java.io.File %) (file-seq (io/file (str dir)))))

(defn- events-of [srv t]
  (store/events (fstore/file-store (:root srv)) t))

(deftest every-verb-runs-against-the-server-and-keeps-nothing-here
  (let [srv (server)
        t (:ticket srv)
        {:keys [tik state]} (host srv "alice")
        ok (fn [& argv]
             (let [r (apply tik argv)]
               (is (zero? (:exit r)) (str argv "\n" (:out r) (:err r)))
               r))]
    (testing "reads render the server's derivation"
      (is (str/includes? (:out (ok "ls")) "seeded"))
      (is (= #{t} (set (map :id (edn/read-string {:default (fn [_ v] v)} (:out (ok "ls" "--edn")))))))
      (is (str/includes? (:out (ok "status" (subs (str t) 0 8))) (str t)))
      (is (vector? (edn/read-string {:default (fn [_ v] v)} (:out (ok "explain" t "--edn")))))
      (ok "log" t)
      (ok "next")
      (ok "board")
      (is (str/includes? (:out (ok "show" "support-request" t)) "support-request"))
      (is (str/includes? (:out (ok "agent" "actions" t)) ":admissible")))
    (testing "process sign publishes a definition with a signature made here"
      (is (str/includes? (:out (ok "process" "sign" "support-request")) "published")))
    (testing "writes are prepared on the server, signed here and admitted there"
      (let [before (count (events-of srv t))]
        (ok "set" t "note=from-direct")
        (ok "attest" t ":reviewed")
        (ok "comment" t "looks" "good")
        (let [f (io/file (h/temp-dir! "tik-direct-file") "log.txt")]
          (spit f "a log")
          (ok "attach" t (str f)))
        (ok "retract" t "note")
        (ok "dispute" t "note" "--reason" "wrong")
        (is (= (+ before 6) (count (events-of srv t))))
        (is (every? #(= "alice" (:event/actor %)) (events-of srv t)))))
    (testing "new mints a ticket pinning the published definition"
      (let [id (parse-uuid (str/trim (:out (ok "new" "support-request" "--title" "direct"))))]
        (is (= 1 (count (events-of srv id))))))
    (testing "verify and witness check the ticket fetched into a private directory"
      (ok "verify" t)
      (let [r (ok "witness" t "--key" (get-in srv [:keys "witness"]))]
        (is (str/includes? (:out r) "countersigned"))
        (is (some #(str/includes? % ".cwitness.")
                  (store/sidecar-names (fstore/file-store (:root srv)) t)))))
    (testing "the replica verbs and the whole-store verify are refused"
      (doseq [argv [["sync"] ["outbox"] ["clone"] ["verify"]]]
        (is (= 1 (:exit (apply tik argv))) (str argv))))
    (testing "nothing of the store lies under the state home afterwards"
      (is (empty? (files-under (io/file state "tik")))))))

(defn- counting-host
  "A direct-mode host for `actor` on store t of `srv` whose transport
  records the path of every request: {:tik f :paths atom}. `answer`,
  when given, answers each request in place of the server."
  [srv actor & [answer]]
  (let [cfg (h/temp-dir! "tik-direct-registry")
        state (h/temp-dir! "tik-direct-state")
        f (io/file cfg "stores.edn")
        paths (atom [])
        net (fake/transport [[(constantly true)
                              (fn [hop]
                                (swap! paths conj (.getRawPath (URI. (:url hop))))
                                (if answer
                                  (answer hop)
                                  (hop-answer ((:router srv) (ring-request hop)))))]])]
    (spit f (pr-str {:stores {:t {:url url :mode :direct :org "o" :actor actor
                                  :key (get-in srv [:keys actor])}}}))
    {:paths paths
     :tik (fn [& argv]
            (reset! paths [])
            (with-redefs [registry/path (constantly (str f))
                          paths/state-home (constantly (str state))]
              (binding [core/*root* nil]
                (cli/run-argv (into ["--store" "t"] (map str) argv) {:transport net}))))}))

(deftest a-read-by-prefix-asks-the-server-once-and-prints-what-the-full-id-prints
  (let [srv (server)
        t (:ticket srv)
        prefix (subs (str t) 0 8)
        {:keys [tik paths]} (counting-host srv "alice")]
    (doseq [argv [["status"] ["status" "--edn"] ["explain"] ["explain" "--edn"]
                  ["explain" "--edn" "--actor" "bob"] ["log"] ["log" "--edn"]
                  ["agent" "actions"] ["agent" "actions" "--edn"]]
            :let [with (fn [ref] (if (= "agent" (first argv))
                                   (into [(first argv) (second argv) ref] (drop 2 argv))
                                   (into [(first argv) ref] (rest argv))))]]
      (testing (pr-str argv)
        (let [full (apply tik (with t))
              short (apply tik (with prefix))]
          (is (zero? (:exit short)) (str (:out short) (:err short)))
          (is (= 1 (count @paths)) (pr-str @paths))
          (is (= (:out full) (:out short))))))
    (testing "show reads the ticket's status once"
      (let [r (tik "show" "support-request" prefix)]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (= 1 (count (filter #(str/includes? % "/v1/status/") @paths))) (pr-str @paths))))
    (testing "a prefix that names no ticket is refused once, in the words of a status read"
      (doseq [verb [["status"] ["explain"] ["log"] ["agent" "actions"]]]
        (let [r (apply tik (conj verb "00000000"))]
          (is (= 3 (:exit r)) (str verb (:out r) (:err r)))
          (is (= 1 (count @paths)) (pr-str @paths))
          (is (str/includes? (str (:out r) (:err r)) "refused status/00000000 (404)")
              (str (:out r) (:err r))))))
    (testing "a reference that is no id is refused before any request"
      (let [r (tik "status" "not-an-id")]
        (is (= 1 (:exit r)))
        (is (empty? @paths))
        (is (str/includes? (str (:out r) (:err r)) "is no ticket id or prefix"))))))

(deftest an-ambiguous-prefix-is-refused-like-a-status-read
  (let [srv (server)
        prefix (subs (str (:ticket srv)) 0 8)
        twin (parse-uuid (str prefix "-0000-4000-8000-000000000001"))
        {:keys [tik paths]} (counting-host srv "alice")
        minted (with-redefs [random-uuid (constantly twin)]
                 (tik "new" "support-request" "--title" "twin"))]
    (is (= (str twin) (str/trim (:out minted))) (:err minted))
    (doseq [argv [["status" prefix] ["explain" prefix] ["log" prefix] ["agent" "actions" prefix]
                  ["show" "support-request" prefix] ["set" prefix "note=x"]]]
      (testing (pr-str argv)
        (let [r (apply tik argv)]
          (is (= 3 (:exit r)))
          (is (= 1 (count (filter #(str/includes? % prefix) @paths))) (pr-str @paths))
          (is (str/includes? (str (:err r))
                             (str "refused status/" prefix " (404): read/no-ticket: "
                                  "no unique ticket matching '" prefix "'"))
              (str (:out r) (:err r))))))))

(deftest a-refusal-names-what-was-asked
  (let [srv (server)
        t (:ticket srv)
        prefix (subs (str t) 0 8)
        unknown "00000000-0000-4000-8000-000000000000"
        {:keys [tik paths]} (counting-host srv "alice")]
    (testing "the query of a refused read is part of what was asked"
      (doseq [ref [(str t) prefix]]
        (let [r (tik "explain" ref "--actor" "carol")]
          (is (= 3 (:exit r)))
          (is (= 1 (count @paths)) (pr-str @paths))
          (is (str/includes? (str (:err r)) (str "refused explain/" ref "?actor=carol (400)"))
              (str (:err r))))))
    (testing "an unknown full id is refused under the lens that was asked"
      (doseq [[lens argv] {"status" ["status"] "explain" ["explain"] "log" ["log"]
                           "actions" ["agent" "actions"]}]
        (let [r (apply tik (conj argv unknown))]
          (is (= 3 (:exit r)))
          (is (= 1 (count @paths)) (pr-str @paths))
          (is (str/includes? (str (:err r)) (str "refused " lens "/" unknown " (404): read/no-ticket"))
              (str (:err r))))))
    (testing "a 404 for a route the server does not know keeps the path of that route"
      (let [{:keys [tik]} (counting-host srv "alice"
                                         (constantly {:status 404
                                                      :headers {"content-type" wire/content-type}
                                                      :body (wire/encode {"error" "sync/not-found"})}))
            r (tik "agent" "actions" prefix)]
        (is (= 3 (:exit r)))
        (is (str/includes? (str (:err r)) (str "refused actions/" prefix " (404): sync/not-found"))
            (str (:err r)))))))

(deftest a-gated-write-the-frontier-does-not-admit-is-refused-with-exit-3
  (let [srv (server)
        t (:ticket srv)
        {:keys [tik]} (host srv "bob")
        before (count (events-of srv t))
        r (tik "agent" "set" t "nothing.here=1")]
    (is (= 3 (:exit r)) (str (:out r) (:err r)))
    (is (= before (count (events-of srv t))))))

(deftest one-host-acts-as-several-actors-of-one-store
  (let [srv (server)
        t (:ticket srv)
        tik (two-actor-host srv)
        last-actor #(:event/actor (last (sort-by :event/at (events-of srv t))))
        ok (fn [env & argv]
             (let [r (apply tik env argv)]
               (is (zero? (:exit r)) (str argv "\n" (:out r) (:err r)))
               r))]
    (testing "the store name selects the entry and so the actor"
      (ok {} "--store" "t-bob" "comment" t "by" "bob")
      (is (= "bob" (last-actor)))
      (ok {"TIK_STORE" "t"} "comment" t "by" "alice")
      (is (= "alice" (last-actor))))
    (testing "--actor and TIK_ACTOR switch to the entry of that actor"
      (ok {} "--store" "t" "comment" t "--actor" "bob" "again")
      (is (= "bob" (last-actor)))
      (ok {"TIK_STORE" "t-bob" "TIK_ACTOR" "alice"} "comment" t "again")
      (is (= "alice" (last-actor))))
    (testing "an actor no entry of the url holds a key for is refused"
      (let [before (count (events-of srv t))]
        (doseq [[env argv] [[{} ["--store" "t" "comment" t "--actor" "carol" "x"]]
                            [{"TIK_STORE" "t" "TIK_ACTOR" "carol"} ["comment" t "x"]]]]
          (let [r (apply tik env argv)]
            (is (= 1 (:exit r)) (str argv (:out r) (:err r)))
            (is (str/includes? (:err r) "carol"))))
        (is (= before (count (events-of srv t))))))))

(deftest a-stopped-server-makes-every-verb-exit-69
  (let [srv (server)
        t (str (:ticket srv))
        {:keys [tik up state]} (host srv "alice")]
    (reset! up false)
    (doseq [argv [["ls"] ["board"] ["next"] ["status" t] ["explain" t] ["log" t]
                  ["show" "support-request"] ["agent" "actions" t] ["agent" "set" t "a=b"]
                  ["agent" "attest" t ":x"] ["set" t "a=b"] ["retract" t "a"] ["dispute" t "a"]
                  ["attest" t ":x"] ["comment" t "words"] ["new" "support-request" "--title" "x"]
                  ["verify" t] ["witness" t "--key" (get-in srv [:keys "witness"])] ["probe" t "--command" "true"] ["review" "--yes"] ["sign" t] ["process" "sign" "support-request"]
                  ["rollout" "proj" "--population" "products"] ["recur" "proj" "--period" "2026-W49"]]]
      (let [r (apply tik argv)]
        (is (= 69 (:exit r)) (str argv "\n" (:out r) (:err r)))
        (is (str/includes? (:err r) url) (str argv))))
    (testing "an unreachable server leaves nothing behind either"
      (is (empty? (files-under (io/file state "tik")))))))

(deftest a-direct-entry-needs-a-url-and-a-known-mode
  (is (seq (registry/check {:stores {:a {:root "/x" :mode :direct :org "o" :actor "a"}}})))
  (is (seq (registry/check {:stores {:a {:url url :mode :ephemeral :org "o" :actor "a"}}})))
  (is (empty? (registry/check {:stores {:a {:url url :mode :direct :org "o" :actor "a"}}})))
  (is (nil? (:root (registry/lookup {:stores {:a {:url url :mode :direct :org "o" :actor "a"}}} "a")))))

(def ^:private approve-process
  {:process/id :approve :process/version 1 :process/guard-vocab 1
   :process/facts {[:ok] :boolean}
   :process/stages [{:stage/id :opened :guards []}
                    {:stage/id :approved :after [:opened] :guards [[:fact [:ok]]]}]})

(deftest probe-review-and-sign-run-here-and-submit-what-they-wrote
  (let [srv (server)
        t (:ticket srv)
        {:keys [tik state]} (host srv "alice")
        ok (fn [& argv]
             (let [r (apply tik argv)]
               (is (zero? (:exit r)) (str argv "\n" (:out r) (:err r)))
               r))
        fact (fn [id path] (some #(when (= path (get-in % [:event/body :fact/path]))
                                    (get-in % [:event/body :fact/value]))
                                 (sort-by :event/at (events-of srv id))))]
    (testing "probe runs its command in the checkout below the working directory"
      (ok "set" t "repo=dev")
      (ok "probe" t "--command" "echo severity=low")
      (is (= :low (fact t [:severity]))))
    (testing "a base given to probe is what its fact claims on the server"
      (let [latest #(last (sort-by :event/at (events-of srv t)))
            at (.plusSeconds ^Instant (:event/at (latest)) 2)]
        (ok "probe" t "--command" "echo severity=high" "--at" (str at))
        (is (= [:high at] ((juxt (comp :fact/value :event/body) :event/at) (latest))))))
    (testing "sign adds the signatures of another key of the actor"
      (let [k (str (:file (h/composite-key! "direct-alice-2")))
            sidecars #(count (store/sidecar-names (fstore/file-store (:root srv)) t))]
        (spit (io/file (:root srv) "actors")
              (str (h/composite-actors-line "alice" "direct-alice-2" ["tik-event"]) "\n") :append true)
        (let [before (sidecars)]
          (ok "sign" t "--key" k)
          (is (= (+ before (count (events-of srv t))) (sidecars))))))
    (testing "review signs what waits on the reviewer alone"
      (spit (io/file (:root srv) "processes" "approve.edn") (pr-str approve-process))
      (let [id (binding [core/*root* (:root srv)]
                 (parse-uuid (first (str/split-lines
                                     (:out (cli/run-argv ["new" "approve" "--no-repo" "--title" "approve me"
                                                          "--actor" "alice" "--key" (get-in srv [:keys "alice"])]))))))]
        (ok "review" "ok=true" "--yes")
        (is (true? (fact id [:ok])))))
    (testing "nothing of the store lies under the state home afterwards, only the empty lock of the checkout"
      (is (= [["clone-locks" 0]]
             (map (juxt #(.getName (.getParentFile (io/file %))) #(.length (io/file %)))
                  (files-under (io/file state "tik"))))))))

;; ------------------------------------------------------------ reprocess

(defn- archive-v2!
  "Archive on `srv`, unsigned, a second definition of support-request
  with another purpose; its hash."
  [srv]
  (let [p (-> (canonical/parse (slurp (io/file "processes/support-request.edn")))
              (assoc :process/purpose "support requests, as a later definition reads them"))
        hash (process/process-hash p)
        f (io/file (:root srv) "processes" "by-hash" (str hash ".edn"))]
    (io/make-parents f)
    (spit f (canonical/emit p))
    hash))

(defn- pins [srv t]
  (keep #(get-in % [:event/body :process/hash])
        (filter #(= :process/migrate (:event/type %)) (events-of srv t))))

(deftest reprocess-runs-here-and-submits-the-re-pin
  (let [srv (server)
        t (:ticket srv)
        v2 (archive-v2! srv)
        {:keys [tik state]} (host srv "alice")]
    (testing "a dry run prints the diff and submits nothing"
      (let [before (set (map :event/id (events-of srv t)))
            r (tik "reprocess" t v2)]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (:out r) "pinned:"))
        (is (str/includes? (:out r) "proposed:"))
        (is (str/includes? (:out r) "dry run"))
        (is (= before (set (map :event/id (events-of srv t)))))))
    (testing "a file path and an unarchived hash are refused before anything is submitted"
      (let [before (count (events-of srv t))
            path (tik "reprocess" t "processes/support-request.edn" "--apply")
            unknown (tik "reprocess" t (str "sha256-" (str/join (repeat 64 "0"))) "--apply")]
        (is (= 1 (:exit path)) (str (:out path) (:err path)))
        (is (str/includes? (:err path) "tik process sign <file.edn>")
            "a bare name would publish the definition the server already serves")
        (is (= 1 (:exit unknown)) (str (:out unknown) (:err unknown)))
        (is (str/includes? (str (:out unknown) (:err unknown)) "tik process sign"))
        (is (= before (count (events-of srv t))))))
    (testing "--apply submits one re-pin by alice, and the server derives under it"
      (let [before (count (events-of srv t))
            r (tik "reprocess" t v2 "--apply")]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (= (inc before) (count (events-of srv t))))
        (is (= [v2] (pins srv t)))
        (is (every? #(= "alice" (:event/actor %)) (events-of srv t)))
        (is (str/includes? (:out (tik "status" t)) (subs v2 0 19)))))
    (testing "nothing of the store lies under the state home afterwards"
      (is (empty? (files-under (io/file state "tik")))))))

(deftest the-server-refuses-a-re-pin-to-an-unpublished-definition
  (let [srv (server)
        t (:ticket srv)
        v2 (archive-v2! srv)
        {:keys [tik]} (host srv "bob")
        apply! #(with-redefs [core/require-pinnable! (constantly nil)]
                  (tik "reprocess" t v2 "--apply"))]
    (spit (io/file (:root srv) "definitions.edn") "{:pin :published-by-another}\n")
    (testing "the client's own check is bypassed, and the gate refuses"
      (let [before (count (events-of srv t))
            r (apply!)]
        (is (= 3 (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (str (:out r) (:err r)) ":pin/self-published") (str (:out r) (:err r)))
        (is (= before (count (events-of srv t))))
        (is (empty? (pins srv t)))))
    (testing "and admits it once alice published the definition"
      (binding [core/*root* (:root srv)]
        (core/publish-definition! (get-in srv [:keys "alice"]) v2))
      (let [r (apply!)]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (= [v2] (pins srv t)))))))

(def ^:private probed-process
  {:process/id :probed :process/version 1 :process/guard-vocab 1
   :probe "probes/demo.sh"
   :process/facts {[:severity] [:enum :low :high]}
   :process/stages [{:stage/id :opened :guards []}
                    {:stage/id :rated :after [:opened] :guards [[:fact [:severity]]]}]})

(defn- probed-ticket!
  "A ticket of `probed-process` with repo=dev, minted on `srv`, whose
  root serves probes/demo.sh printing severity=low."
  [srv]
  (spit (io/file (:root srv) "processes" "probed.edn") (pr-str probed-process))
  (spit (io/file (doto (io/file (:root srv) "probes") (.mkdirs)) "demo.sh") "echo severity=low\n")
  (binding [core/*root* (:root srv)]
    (let [k (get-in srv [:keys "alice"])
          id (parse-uuid (first (str/split-lines
                                 (:out (cli/run-argv ["new" "probed" "--no-repo" "--title" "probe me"
                                                      "--actor" "alice" "--key" k])))))]
      (cli/run-argv ["set" (str id) "repo=dev" "--actor" "alice" "--key" k])
      id)))

(defn- answering
  "`network` of `srv` whose answer at `path` is what `f` makes of it."
  [srv path f]
  (fake/transport [[(constantly true)
                    (fn [hop]
                      (let [a (hop-answer ((:router srv) (ring-request hop)))]
                        (if (str/includes? (str (:url hop)) path)
                          (update a :body (comp wire/encode f wire/decode))
                          a)))]]))

(defn- serving
  "`network` of `srv` whose GET definitions answer carries what `f` makes
  of its probe files."
  [srv f]
  (answering srv "/v1/definitions" #(update % "probes" f)))

(defn- through
  "Run `f` with every command going through `transport`."
  [transport f]
  (let [run cli/run-argv]
    (with-redefs [cli/run-argv (fn [argv & _] (run argv {:transport transport}))]
      (f))))

(deftest a-listing-names-on-stderr-the-tickets-the-server-left-out
  (let [srv (server)
        t (:ticket srv)
        id (probed-ticket! srv)
        {:keys [tik]} (host srv "alice")
        real core/ticket-ctx]
    (is (not (str/includes? (:err (tik "ls" "--where" "stage=:received")) "skipping")))
    (dc/clear!)
    (with-redefs [core/ticket-ctx (fn [s id & more]
                                    (if (= t id) (throw (ex-info "cannot read" {})) (apply real s id more)))]
      (let [r (tik "ls" "--edn" "--where" "stage=:received")]
        (is (zero? (:exit r)) (:err r))
        (is (= [] (edn/read-string (:out r))))
        (is (str/includes? (:err r) (str "skipping " (subs (str t) 0 8) ": cannot read"))))
      (testing "an older server sends no such field"
        (is (= "" (:err (through (answering srv "/v1/tickets" #(dissoc % "skipped"))
                                 #(tik "ls" "--edn" "--where" "stage=:received"))))))
      (testing "probe names it and goes on with the rest"
        (let [r (tik "probe" "--where" "not ~absent")]
          (is (str/includes? (:err r) "cannot read"))
          (is (some #(= [:severity] (get-in % [:event/body :fact/path])) (events-of srv id))))))))

(defn- other-bytes [probe]
  (assoc probe "bytes" (.getBytes "echo severity=high\n")))

(defn- mode! [f mode]
  (Files/setPosixFilePermissions (.toPath (io/file f)) (PosixFilePermissions/fromString mode)))

(defn- mode [f]
  (PosixFilePermissions/toString
   (Files/getPosixFilePermissions (.toPath (io/file f)) (make-array LinkOption 0))))

(defn- probe-file!
  "Write `text` to probes/<name> below `root` with the permissions `m`."
  [root name text m]
  (let [f (io/file root "probes" name)]
    (io/make-parents f)
    (spit f text)
    (mode! f m)))

(defn- helpers!
  "Make the probes/demo.sh of `srv` source one helper and execute
  another, nested one, which prints severity=low."
  [{:keys [root]}]
  (probe-file! root "demo.sh"
               ". \"$(dirname \"$0\")/lib/rate.sh\"\n\"$(dirname \"$0\")/lib/sub/emit\" \"$rate\"\n" "rw-r--r--")
  (probe-file! root "lib/rate.sh" "rate=low\n" "rw-r--r--")
  (probe-file! root "lib/sub/emit" "#!/bin/sh\necho \"severity=$1\"\n" "rwxr-xr-x"))

(deftest a-definitions-probe-runs-the-script-the-server-serves
  (let [srv (server)
        id (probed-ticket! srv)
        {:keys [tik]} (host srv "alice")
        severity #(some (fn [e] (when (= [:severity] (get-in e [:event/body :fact/path]))
                                  (get-in e [:event/body :fact/value])))
                        (events-of srv id))]
    (testing "the working directory holds no probes/demo.sh; the served script runs"
      (is (not (.exists (io/file "probes" "demo.sh"))))
      (let [r (tik "probe" id)]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (= :low (severity)))))
    (testing "a script the server does not serve is refused, not run as a shell command"
      (spit (io/file (:root srv) "processes" "probed.edn")
            (pr-str (assoc probed-process :probe "probes/missing.sh")))
      (let [r (tik "probe" id)]
        (is (not (zero? (:exit r))))
        (is (str/includes? (str (:out r) (:err r)) "serves no probe script probes/missing.sh"))))))

(deftest a-probe-is-told-the-entry-it-acts-through-and-never-the-private-root
  (let [srv (server)
        t (:ticket srv)
        out (io/file (h/temp-dir! "tik-probe-seen") "env")
        roots (atom [])
        private-dir @#'direct/private-dir
        seen #(into {} (for [l (str/split-lines (slurp out)) :let [[k v] (str/split l #"=" 2)] :when v] [k v]))
        alice {"TIK_ACTOR" "alice" "TIK_KEY" (get-in srv [:keys "alice"])}
        probe ["probe" t "--command" (str "env > '" out "'")]]
    (is (zero? (:exit ((:tik (host srv "alice")) "set" t "repo=dev"))))
    (with-redefs-fn {#'direct/private-dir (fn [] (let [d (private-dir)] (swap! roots conj (str d)) d))}
      (fn []
        (doseq [[why env argv entry actor]
                [["--store" {} (into ["--store" "t"] probe) "t" "alice"]
                 ["TIK_STORE" {"TIK_STORE" "t-bob"} probe "t-bob" "bob"]
                 ["--actor beside another actor's variables"
                  (assoc alice "TIK_STORE" "t") (into probe ["--actor" "bob"]) "t-bob" "bob"]]]
          (testing why
            (reset! roots [])
            ;; the probe is a real program and inherits this JVM's variables,
            ;; so only values that must differ from the entry's are pretended
            (with-redefs [context/process-env (constantly (merge (into {} (System/getenv))
                                                                 (dissoc env "TIK_STORE")))]
              (let [r (apply (two-actor-host srv) env argv)]
                (is (zero? (:exit r)) (str (:out r) (:err r)))))
            (is (= {"TIK_STORE" entry "TIK_ACTOR" actor "TIK_KEY" (get-in srv [:keys actor])}
                   (select-keys (seen) ["TIK_ROOT" "TIK_STORE" "TIK_ACTOR" "TIK_KEY"])))
            (is (seq @roots))
            (is (not-any? (fn [[_ v]] (some #(str/includes? v %) @roots)) (seen))
                "no value names the private root")))))))

(deftest a-sweep-that-fails-for-its-host-has-stored-what-its-probes-found
  (let [srv (server)
        t (:ticket srv)
        id (probed-ticket! srv)
        hosted (assoc probed-process :process/id :hosted :subject :host)
        k (get-in srv [:keys "alice"])
        _ (spit (io/file (:root srv) "processes" "hosted.edn") (pr-str hosted))
        host-id (binding [core/*root* (:root srv)]
                  (let [id (first (str/split-lines
                                   (:out (cli/run-argv ["new" "hosted" "--no-repo" "--title" "a host"
                                                        "--actor" "alice" "--key" k]))))]
                    (cli/run-argv ["set" id "host=web-1" "--actor" "alice" "--key" k])
                    (cli/run-argv ["set" (str t) "repo=absent-too" "--actor" "alice" "--key" k])
                    (parse-uuid id)))
        {:keys [tik]} (host srv "alice")
        severity (fn [id] (some #(when (= [:severity] (get-in % [:event/body :fact/path]))
                                   (get-in % [:event/body :fact/value]))
                                (events-of srv id)))]
    (binding [core/*root* (:root srv)]
      (cli/run-argv ["set" (str id) "repo=absent" "--actor" "alice" "--key" k]))
    (testing "with --where the other tickets are unknown, so the cause is printed and the exit stays 0"
      (let [r (tik "probe" "--where" "process=probed")]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (re-find #"cannot probe 1 ticket\(s\): no such directory: \S+/absent: " (:out r)) (:out r))))
    (is (nil? (severity host-id)))
    (let [r (tik "probe")]
      (is (= 1 (:exit r)) (str (:out r) (:err r)))
      (is (str/includes? (:err r) "the repository directory of none of the") (:err r))
      (is (= :low (severity host-id)) "the fact of the probe that ran is on the server"))))

(deftest a-probe-reclaims-through-the-server-for-a-member-of-the-served-register
  (let [srv (server)
        reviewed (-> probed-process
                     (assoc :process/roles {:bridge {:members ["alice"]}})
                     (assoc-in [:process/stages 1 :guards] [[:signed-by :bridge [:severity]]]))
        id (with-redefs [probed-process reviewed] (probed-ticket! srv))
        signers #(vec (for [e (events-of srv id)
                            :when (= [:severity] (get-in e [:event/body :fact/path]))]
                        (:event/actor e)))]
    (binding [core/*root* (:root srv)]
      (cli/run-argv ["set" (str id) "severity=low" "--actor" "alice" "--key" (get-in srv [:keys "alice"])]))
    (spit (io/file (:root srv) "roles.edn") (pr-str {:bridge {:members ["bob"]}}))
    (testing "the register replaces the definition's members, so alice is refused"
      (let [r ((:tik (host srv "alice")) "probe" id "--reclaim" "bridge")]
        (is (= 1 (:exit r)))
        (is (str/includes? (str (:out r) (:err r)) "alice is no member of the role :bridge"))
        (is (= ["alice"] (signers)))))
    (testing "and bob takes the fact back, once"
      (dotimes [_ 2]
        (let [r ((:tik (host srv "bob")) "probe" id "--reclaim" "bridge")]
          (is (zero? (:exit r)) (str (:out r) (:err r)))))
      (is (= ["alice" "bob"] (sort (signers)))))))

(deftest a-probe-script-whose-content-differs-from-the-served-digest-is-refused
  (let [srv (server)
        id (probed-ticket! srv)
        {:keys [tik]} (host srv "alice")
        r (through (serving srv #(mapv other-bytes %)) #(tik "probe" id))]
    (is (= 3 (:exit r)) (str (:out r) (:err r)))
    (is (str/includes? (str (:out r) (:err r)) "does not hash to the digest"))
    (is (not-any? #(= [:severity] (get-in % [:event/body :fact/path])) (events-of srv id)))))

(deftest a-served-probe-runs-with-its-helpers
  (let [srv (server)
        id (probed-ticket! srv)
        _ (helpers! srv)
        {:keys [tik]} (host srv "alice")
        r (tik "probe" id)]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (some #(and (= [:severity] (get-in % [:event/body :fact/path]))
                    (= :low (get-in % [:event/body :fact/value])))
              (events-of srv id)))
    (is (not (.exists (io/file "probes" "lib"))))))

(deftest the-staged-helpers-have-the-served-bytes-and-modes
  (let [root (h/temp-dir! "tik-direct-staged")
        bs #(.getBytes ^String %)]
    (#'direct/checked-store! root {:probes {"demo.sh" {:bytes (bs "a") :executable false}
                                            "lib/rate.sh" {:bytes (bs "b") :executable false}
                                            "lib/sub/emit" {:bytes (bs "c") :executable true}}})
    (is (= {"demo.sh" ["a" "rw-------"] "lib/rate.sh" ["b" "rw-------"] "lib/sub/emit" ["c" "rwx------"]}
           (into {} (for [n ["demo.sh" "lib/rate.sh" "lib/sub/emit"]
                          :let [f (io/file root "probes" n)]]
                      [n [(slurp f) (mode f)]]))))))

(deftest the-server-serves-probe-scripts-and-lib-and-nothing-else-below-probes
  (let [root (h/temp-dir! "tik-direct-probes")
        outside (io/file (h/temp-dir! "tik-direct-outside") "secret")]
    (testing "a store without probes serves none"
      (is (= [] (binding [core/*root* (str root)] (sync-server/probe-files)))))
    (spit outside "secret")
    (doseq [[n m] {"demo.sh" "rw-r--r--" "run.sh" "rwxr-xr-x" "lib/a/b.clj" "rw-r--r--"
                   "lib/emit" "rwxr-xr-x" "lib/.hidden" "rw-r--r--" "lib/with space" "rw-r--r--"
                   "tests/x.test.sh" "rwxr-xr-x"}]
      (probe-file! root n n m))
    (Files/createSymbolicLink (.toPath (io/file root "probes" "lib" "link")) (.toPath outside)
                              (make-array FileAttribute 0))
    (Files/createSymbolicLink (.toPath (io/file root "probes" "lib" "linked")) (.toPath (.getParentFile outside))
                              (make-array FileAttribute 0))
    (is (= [["demo.sh" false] ["lib/a/b.clj" false] ["lib/emit" true] ["run.sh" true]]
           (binding [core/*root* (str root)]
             (mapv (juxt #(get % "name") #(get % "executable")) (sync-server/probe-files)))))))

(deftest a-probe-file-named-outside-the-rule-is-refused
  (let [srv (server)
        id (probed-ticket! srv)
        {:keys [tik]} (host srv "alice")
        bs (.getBytes "echo severity=high\n")
        before (count (events-of srv id))
        entry (fn [n] {"name" n "bytes" bs "digest" (canonical/address-of-bytes bs) "executable" true})
        absolute (str (io/file (h/temp-dir! "tik-direct-escape") "escape"))
        temp (io/file (System/getProperty "java.io.tmpdir"))]
    (doseq [[names named] [[["lib/../escape"]] [["lib/../../../escape"]] [[absolute]] [["lib//x"]]
                           [["lib/.x"]] [["tests/x"]] [[nil]]
                           [["lib/a" "lib/a/b"] "lib/a"] [["lib/a/b/c" "lib/a"] "lib/a"]
                           [["lib/a" "lib/a"] "lib/a"]]
            :let [r (through (serving srv #(into (vec %) (map entry) names)) #(tik "probe" id))]]
      (is (= 3 (:exit r)) (str names (:out r) (:err r)))
      (is (str/includes? (:err r) (or named (pr-str (first names)))) (pr-str names)))
    (is (= before (count (events-of srv id))))
    (is (not-any? #(.exists ^java.io.File %)
                  [(io/file absolute) (io/file temp "escape") (io/file "escape") (io/file "probes" "lib")]))))

(deftest a-helper-whose-content-differs-from-the-served-digest-is-refused
  (let [srv (server)
        id (probed-ticket! srv)
        _ (helpers! srv)
        {:keys [tik]} (host srv "alice")
        before (count (events-of srv id))
        r (through (serving srv (fn [ps] (mapv #(if (= "lib/sub/emit" (get % "name")) (other-bytes %) %) ps)))
                   #(tik "probe" id))]
    (is (= 3 (:exit r)) (str (:out r) (:err r)))
    (is (str/includes? (:err r) "lib/sub/emit"))
    (is (str/includes? (:err r) "does not hash to the digest"))
    (is (= before (count (events-of srv id))))))

(deftest the-definitions-digest-covers-the-probe-files
  (let [srv (server)
        _ (probed-ticket! srv)
        _ (helpers! srv)
        bodies (atom {})
        {:keys [tik]} (host srv "alice")
        recording (fake/transport
                   [[(constantly true)
                     (fn [hop]
                       (let [a (hop-answer ((:router srv) (ring-request hop)))
                             path (last (str/split (.getPath (URI. (str (:url hop)))) #"/"))]
                         (swap! bodies assoc path a)
                         a))]])
        served (fn []
                 (through recording #(tik "show" "probed"))
                 (get (wire/decode (:body (get @bodies "definitions"))) "digest"))
        stated (fn [endpoint]
                 (get (wire/decode
                       (.readAllBytes
                        ^InputStream (:body (binding [core/*root* (:root srv)]
                                              (endpoint (fstore/file-store (:root srv)))))))
                      "definitions"))
        heads #(stated @#'sync-server/heads)
        changes (fn []
                  (let [cursor (binding [core/*root* (:root srv)]
                                 (#'sync-server/cursor-of (sync-server/refresh! (fstore/file-store (:root srv)))))]
                    (stated #(#'sync-server/changes % {:query-string (str "since=" cursor)}))))
        agreed (fn []
                 (let [d (served)]
                   (is (string? d))
                   (is (= d (heads) (changes)))
                   d))
        first-digest (agreed)]
    (testing "a file that is not served leaves it alone"
      (probe-file! (:root srv) "tests/x.test.sh" "true\n" "rwxr-xr-x")
      (is (= first-digest (agreed))))
    (testing "a helper's bytes and its executable bit each change it"
      (probe-file! (:root srv) "lib/rate.sh" "rate=high\n" "rw-r--r--")
      (let [second-digest (agreed)]
        (is (not= first-digest second-digest))
        (mode! (io/file (:root srv) "probes" "lib/sub/emit") "rw-r--r--")
        (is (not (contains? #{first-digest second-digest} (agreed))))))))

(deftest a-probe-path-is-a-script-or-a-file-below-lib
  (let [deep (fn [n] (str/join "/" (cons "lib" (repeat (dec n) "d"))))
        long-segment (str/join (repeat 201 "a"))
        long-path (fn [n] (let [p (str/join "/" (cons "lib" (repeat 5 long-segment)))]
                            (str p "/" (str/join (repeat (- n (count p) 1) "b")))))]
    (doseq [n ["demo.sh" "lib/x" "lib/bank/src/bank/cli.clj" (deep 16)]]
      (is (wire/probe-path? n) n))
    (doseq [n [nil 1 "" "." ".." "/etc/x" "lib/" "lib//x" "lib/x/" "lib/./x" "lib/../x" "lib/.hidden"
               "tests/x" "Lib/x" "lib/a b" "lib/a\\b" "lib/x\n" (str "lib/" long-segment "a") (deep 17)]]
      (is (not (wire/probe-path? n)) (pr-str n)))
    (is (= 1025 (count (long-path 1025))))
    (is (wire/probe-path? (long-path 1024)))
    (is (not (wire/probe-path? (long-path 1025))))))

(deftest explain-for-another-registered-actor-matches-the-replica
  (let [srv (server)
        t (:ticket srv)
        {:keys [tik]} (host srv "alice")
        local (fn [who] (binding [core/*root* (:root srv)]
                          (cli/run-argv ["explain" (str t) "--edn" "--actor" who])))
        read (fn [r] (edn/read-string {:default (fn [_ v] v)} (:out r)))]
    (testing "bob's frontier, asked with alice's key, is the one a replica derives for bob"
      (let [r (tik "explain" t "--edn" "--actor" "bob")]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (= (read (local "bob")) (read r)))))
    (testing "the entry's own actor is explained as before"
      (is (= (read (local "alice")) (read (tik "explain" t "--edn" "--actor" "alice")))))
    (testing "an actor the actors file does not register is refused with exit 3"
      (let [r (tik "explain" t "--edn" "--actor" "mallory")]
        (is (= 3 (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (:err r) "mallory"))))
    (testing "another verb still refuses a foreign --actor"
      (is (= 1 (:exit (tik "status" t "--actor" "bob")))))))

;; ------------------------------------------------------------ registries

(defn- recording-host
  "`host` of `srv` for alice whose transport records every hop as
  {:path :query :body} in :hops and lets `answer` replace the server's
  answer: (answer path) is a hop answer, or nil to ask the server, which
  sees the request as `rewrite` leaves it, and whose hop answer reaches
  the client as (altered path answer) leaves it. `entry` holds more keys
  of the registry entry."
  [srv answer & [rewrite altered entry]]
  (let [hops (atom [])
        transport (fake/transport
                   [[(constantly true)
                     (fn [{:keys [body] :as hop}]
                       (let [{:keys [uri query-string] :as r} (ring-request hop)]
                         (swap! hops conj {:path (str/replace uri #"^/s/t/v1/" "") :query query-string
                                           :body (when body (wire/decode body))})
                         (or (answer (str/replace uri #"^/s/t/v1/" ""))
                             (cond->> (hop-answer ((:router srv) ((or rewrite identity) r)))
                               altered (altered (str/replace uri #"^/s/t/v1/" ""))))))]])
        run cli/run-argv
        {:keys [tik]} (apply host srv "alice" (mapcat identity entry))]
    {:hops hops
     :tik (fn [& argv]
            (reset! hops [])
            (with-redefs [cli/run-argv (fn [argv & _] (run argv {:transport transport}))]
              (apply tik argv)))}))

(defn- registry-ticket!
  "Mint an identity-registry ticket on `srv`; its id."
  [srv]
  (io/copy (io/file "processes/identity-registry.edn")
           (io/file (:root srv) "processes" "identity-registry.edn"))
  (binding [core/*root* (:root srv)]
    (first (str/split-lines (:out (cli/run-argv ["new" "identity-registry" "--no-repo" "--title" "keys"
                                                 "--actor" "alice" "--key" (get-in srv [:keys "alice"])]))))))

(defn- wanted [hops]
  (set (for [{:keys [path body]} hops :when (= "want" path)
             {:strs [ticket]} (get body "tickets")]
         ticket)))

(defn- listings [hops]
  (keep #(when (= "tickets" (:path %)) (:query %)) hops))

(deftest the-registry-tickets-are-fetched-without-listing-the-store
  (let [srv (server)
        t (:ticket srv)
        registry (registry-ticket! srv)
        {:keys [tik hops]} (recording-host srv (constantly nil))]
    (is (= #{registry} (set (map (comp str first) (verify/registry-tickets (fstore/file-store (:root srv)))))))
    (is (zero? (:exit (tik "set" t "repo=dev"))))
    (doseq [argv [["verify" t] ["witness" t "--key" (get-in srv [:keys "witness"])]
                  ["sign" t] ["probe" t "--command" "echo severity=low"]
                  ["review" "--yes"]]
            :let [r (apply tik argv)]]
      (is (zero? (:exit r)) (str argv "\n" (:out r) (:err r)))
      (is (some #(= "registries" (:path %)) @hops) (str argv))
      (is (empty? (listings @hops)) (str argv))
      (is (contains? (wanted @hops) registry) (str argv)))))

(deftest a-server-without-the-registries-route-is-asked-through-the-listing
  (let [srv (server)
        t (:ticket srv)
        registry (registry-ticket! srv)
        absent {:status 404 :headers {"content-type" wire/content-type}
                :body (wire/encode {"error" "sync/not-found"})}
        {:keys [tik hops]} (recording-host srv #(when (= "registries" %) absent))
        r (tik "verify" t)]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (= ["where=process%3Didentity-registry&all=true"] (listings @hops)))
    (is (= #{(str t) registry} (wanted @hops)))))

(deftest a-malformed-registries-answer-ends-the-command-before-any-fetch
  (let [srv (server)]
    (doseq [garbage [{"registries" "x"} {"registries" ["x"]} {"registries" [1]} {}]
            :let [{:keys [tik hops]} (recording-host
                                      srv #(when (= "registries" %)
                                             {:status 200 :headers {"content-type" wire/content-type}
                                              :body (wire/encode garbage)}))
                  r (tik "verify" (:ticket srv))]]
      (is (= 69 (:exit r)) (str garbage (:out r) (:err r)))
      (is (str/includes? (:err r) "registries") (str garbage))
      (is (empty? (wanted @hops)) (str garbage)))))

;; ------------------------------------------------------------ review

(def ^:private depends-process
  "A ticket alice approves with [:ok] true, that may wait on an upstream
  and may miss a value somebody else holds."
  {:process/id :depends :process/version 1 :process/guard-vocab 1 :lint {:runbooks :off}
   :process/roles {:approver {:members ["alice"]}}
   :process/facts {[:ok] :boolean [:other] :string [:link :depends-on] :string}
   :process/stages [{:stage/id :opened :guards []}
                    {:stage/id :approved :after [:opened] :stage/sticky? true
                     :guards [[:fact= [:ok] true] [:signed-by :approver [:ok]]]}]})

(def ^:private stuck-process
  "A ticket whose next stage needs a value no review here passes."
  {:process/id :stuck :process/version 1 :process/guard-vocab 1 :lint {:runbooks :off}
   :process/facts {[:other] :string}
   :process/stages [{:stage/id :opened :guards []}
                    {:stage/id :told :after [:opened] :stage/sticky? true :guards [[:fact [:other]]]}]})

(def ^:private typed-process
  "A ticket whose next stage needs a passed map and a passed instant."
  {:process/id :typed :process/version 1 :process/guard-vocab 1 :lint {:runbooks :off}
   :process/facts {[:shape] :any [:since] :any}
   :process/stages [{:stage/id :opened :guards []}
                    {:stage/id :shaped :after [:opened] :stage/sticky? true :guards [[:fact [:shape]] [:fact [:since]]]}]})

(def ^:private broken-process
  "A definition that does not lint."
  {:process/id :broken :process/version 1 :process/guard-vocab 1 :lint {:runbooks :off}
   :process/stages [{:stage/id :opened :after [:nowhere] :guards []}]})

(defn- beside
  "What tik `argv` does run against the store of `srv` where it lies, as
  alice: {:exit :out :err}."
  [srv & argv]
  (binding [core/*root* (:root srv)]
    (cli/run-argv (into (mapv str argv) ["--actor" "alice" "--key" (get-in srv [:keys "alice"])]))))

(defn- on-server!
  "The output of `beside`, which has to succeed."
  [srv & argv]
  (let [r (apply beside srv argv)]
    (is (zero? (:exit r)) (str argv (:out r) (:err r)))
    (:out r)))

(defn- review-server
  "`server` with a registry and one ticket per case: :ready, :after-done
  (its upstream :done settled, named by prefix), :after-open (its upstream
  :ready is not settled), :dangling (its upstream names nothing), :stuck,
  which alice's inbox unlocks and no review plans, :recorded, whose
  [:ok] bob asserted and alice has to sign, and :typed, which misses two
  values. alice has published the definition of :typed and no other, and
  one definition does not lint."
  []
  (let [srv (server)
        registry (registry-ticket! srv)]
    (doseq [p [depends-process stuck-process typed-process broken-process]]
      (spit (io/file (:root srv) "processes" (str (name (:process/id p)) ".edn")) (pr-str p)))
    (let [mint! (fn [process title]
                  (first (str/split-lines (on-server! srv "new" process "--no-repo" "--title" title))))
          ids (into {} (for [k [:ready :done :after-done :after-open :dangling :recorded]]
                         [k (mint! "depends" (name k))]))]
      (on-server! srv "set" (:done ids) "ok=true")
      (on-server! srv "set" (:after-done ids) (str "link.depends-on=" (subs (:done ids) 0 8)))
      (on-server! srv "set" (:after-open ids) (str "link.depends-on=" (:ready ids)))
      (on-server! srv "set" (:dangling ids) "link.depends-on=deadbeef-0000-0000-0000-000000000000")
      (binding [core/*root* (:root srv)]
        (cli/run-argv ["set" (:recorded ids) "ok=true" "--actor" "bob" "--key" (get-in srv [:keys "bob"])]))
      (on-server! srv "process" "sign" "typed")
      (assoc srv :registry registry :ids (assoc ids :stuck (mint! "stuck" "stuck") :typed (mint! "typed" "typed"))))))

(defn- listed
  "The tickets a `review … --list --edn` answer prints."
  [out]
  (:tickets (edn/read-string {:default (fn [_ v] v)} out)))

(defn- forget-waiting
  "The request `r` as a server that knows no waiting parameter reads it."
  [r]
  (update r :query-string #(some-> % (str/replace #"waiting=self" ""))))

(defn- wire-answer
  "A hop answer of status `status` carrying the message `msg`."
  [status msg]
  {:status status :headers {"content-type" wire/content-type} :body (wire/encode msg)})

(defn- without-review
  "The answer of a server that has no review route."
  [path]
  (when (= "review" path) (wire-answer 404 {"error" "sync/not-found"})))

(defn- other-format
  "The answer of a server whose review list this client cannot read."
  [path]
  (when (= "review" path) (wire-answer 200 {"edn" "{:format 2 :rows []}" "receipts" [] "trust" "t"})))

(defn- altering
  "An `altered` for `recording-host` that passes the list a server draws
  through `f`."
  [f]
  (fn [path r]
    (if (= "review" path)
      (let [msg (wire/decode (:body r))]
        (assoc r :body (wire/encode (update msg "edn" #(canonical/emit (f (canonical/parse %)))))))
      r)))

(defn- submitted
  "The events the submits among `hops` carried, each without what differs
  between two stores: [actor type path value]."
  [hops]
  (sort-by pr-str
           (for [{:keys [path body]} hops :when (= "submit" path)
                 {:strs [bytes]} (get body "events")
                 :let [{:event/keys [actor type body]} (canonical/parse (String. ^bytes bytes "UTF-8"))]]
             [actor type (:fact/path body) (:fact/value body)])))

(defn- wrote?
  "Did any of `hops` send something to be stored?"
  [hops]
  (boolean (some #(or (= "submit" (:path %)) (str/starts-with? (:path %) "definitions/")) hops)))

(defn- json-rows
  "The rows under `k` of what `review … --list --format json` prints."
  [r k]
  (get (json/parse-string (:out r)) k))

(deftest the-served-list-is-the-one-beside-the-store-in-one-request
  (let [srv (review-server)
        {:keys [ids]} srv
        {:keys [tik hops]} (recording-host srv (constantly nil))
        rows (json-rows (beside srv "review" "ok=true" "--list" "--format" "json") "tickets")
        pin-of (into {} (map (juxt #(get % "id") #(get % "pin"))) rows)
        ready (pin-of (:ready ids))
        bare (str/replace ready #"\+plan-.*" "")
        typed ["since=#inst \"2026-01-02T03:04:05Z\"" "shape={:b {:d 1 :c 2} :a [1 \"x\"]}"]]
    (is (= (set (map ids [:ready :after-done :recorded])) (set (keys pin-of))))
    (doseq [argv [[] ["ok=true"] ["ok=false"] ["ok=maybe so"]
                  ["ok=true" (subs (:after-done ids) 0 8)] ["ok=true" (:after-open ids)] ["ok=true" (:dangling ids)]
                  ["ok=true" "depends"] ["ok=true" "stuck"] ["broken"] ["typed"]
                  (into ["typed"] typed) (into ["ok=true"] typed)
                  ["ok=true" ready] ["ok=true" bare] ["ok=false" ready]
                  ["ok=true" (str (:ready ids) "@sha256-stale")]
                  ["ok=true" (str bare "+plan-" (str/join (repeat 64 "0")))]
                  ["ok=true" ready (pin-of (:recorded ids)) "depends@sha256-stale"]
                  ["ok=true" "a b=1" "=x"]]
            format [[] ["--edn"] ["--format" "json"]]
            :let [args (concat ["review"] argv ["--list"] format)
                  here (apply tik args)
                  asked (mapv :path @hops)
                  there (apply beside srv args)]]
      (is (= (select-keys there [:exit :out :err]) (select-keys here [:exit :out :err])) (pr-str args))
      (is (= ["review"] asked) (pr-str args)))
    (testing "the cases above list what they are meant to"
      (let [shown (fn [& args] (:out (apply tik "review" (concat args ["--list"]))))]
        (is (str/includes? (apply shown "typed" typed) "shape = {:a [1 \"x\"], :b {:c 2, :d 1}}"))
        (is (str/includes? (apply shown "typed" typed) "since = #inst \"2026-01-02T03:04:05Z\""))
        (is (not (str/includes? (shown) "definition typed")) "alice has published it")
        (is (str/includes? (shown) "definition depends"))
        (is (str/includes? (:err (tik "review" "--list")) "broken does not lint"))
        (is (str/includes? (:err (tik "review" "ok=false" ready "--list")) "its pin names"))))
    (testing "over the warm records the server lists what the local command lists"
      (binding [core/*root* (:root srv)]
        (let [s (core/the-store) t (core/now) given [["ok" "true"]]]
          (is (= {:definitions (review/unsigned-definitions "alice" (constantly true))
                  :tickets (review/waiting-tickets s t "alice" given (constantly true))}
                 (dissoc (waiting/listing (:rows (dc/records s t)) s t "alice" given [] (dc/definition-standing))
                         :unlinted))))))))

(deftest a-list-that-differs-from-the-tickets-signs-nothing
  (let [srv (review-server)
        {:keys [ids]} srv
        id (:ready ids)
        row (fn [f & args] (fn [form] (apply update-in form [:tickets 0] f args)))]
    (doseq [[what f word] [["value" (row assoc-in [:steps 0 1] false) "ok: listed false, checked true"]
                           ["path" (row assoc-in [:steps 0 0] [:other]) "other: listed true, checked nothing"]
                           ["stage" (row assoc :stage :opened) "stage"]
                           ["title" (row assoc :title "harmless") "title"]
                           ["process" (row assoc :process "other") "process"]
                           ["definition" (row assoc :definition (str "sha256-" (str/join (repeat 64 "a")))) "definition"]
                           ["heads" (row assoc :heads #{(str "sha256-" (str/join (repeat 64 "b")))}) "heads"]
                           ["a ticket that waits for nothing" (row assoc :id (parse-uuid (:done ids))) "nothing on it waits"]]
            [answer argv] [["" ["--yes"]] ["y\n" []]]
            :let [{:keys [tik hops]} (recording-host srv (constantly nil) nil (altering f))
                  ;; the client drops a row its filters do not select, so the
                  ;; ticket put in place of another is asked for by process
                  asked (if (str/starts-with? what "a ticket") "depends" id)
                  r (with-in-str answer (apply tik "review" "ok=true" asked argv))]]
      (is (= 1 (:exit r)) (str what (:out r) (:err r)))
      (is (str/includes? (:err r) "signed nothing: ") (str what (:err r)))
      (is (str/includes? (:err r) word) (str what (:err r)))
      (is (str/includes? (:err r) (subs (if (str/starts-with? what "a ticket") (:done ids) id) 0 8)) what)
      (is (not (wrote? @hops)) what))
    (testing "a definition listed under another hash is not published"
      (let [{:keys [tik hops]} (recording-host srv (constantly nil) nil
                                               (altering #(assoc-in % [:definitions 0 :hash] "sha256-other")))
            r (tik "review" "depends" "--yes")]
        (is (= 1 (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (:err r) "definition depends is not what the list showed"))
        (is (not (wrote? @hops)))))
    (testing "a ticket the filter does not select is neither shown nor signed"
      (let [ignoring (fn [r] (if (= "review" (str/replace (:uri r) #"^/s/t/v1/" ""))
                               (update r :body #(ByteArrayInputStream.
                                                 (wire/encode (assoc (wire/decode (.readAllBytes ^InputStream %)) "filters" []))))
                               r))
            {:keys [tik hops]} (recording-host srv (constantly nil) ignoring)
            r (tik "review" "ok=true" "stuck" id "--list")]
        (is (str/includes? (:out r) (subs id 0 8)) (:err r))
        (is (str/includes? (:out r) "definition stuck"))
        (is (not (str/includes? (:out r) (subs (:recorded ids) 0 8))))
        (is (not (str/includes? (:out r) "definition depends")))
        (is (= ["review"] (mapv :path @hops)))))
    (testing "a pin taken from a false list matches nothing at an honest server"
      (let [{lying :tik} (recording-host srv (constantly nil) nil (altering (row assoc-in [:steps 0 1] false)))
            {:keys [tik hops]} (recording-host srv (constantly nil))
            [{:strs [pin]}] (json-rows (lying "review" "ok=true" id "--list" "--format" "json") "tickets")
            r (tik "review" "ok=true" pin "--yes")]
        (is (str/includes? pin "+plan-"))
        (is (str/includes? (:err r) (str (subs id 0 8) " no longer waits with the plan")))
        (is (not (wrote? @hops)))))))

(deftest a-definition-served-under-a-hash-it-does-not-have-signs-nothing
  (let [srv (review-server)
        id (:ready (:ids srv))
        forge (fn [bs] (.getBytes (canonical/emit (assoc (canonical/parse (String. ^bytes bs "UTF-8")) :process/version 9)) "UTF-8"))
        hash (get (first (json-rows (beside srv "review" "ok=true" id "--list" "--format" "json") "tickets")) "definition")
        swap-bytes (fn [k name wanted msg]
                     (update msg k (partial mapv #(if (= wanted (get % name)) (update % "bytes" forge) %))))
        in-archive (partial swap-bytes "archived" "name" (str hash ".edn"))
        in-want (partial swap-bytes "definitions" "hash" hash)
        without-want #(assoc % "definitions" [])]
    (doseq [[what by-path word] [["the archive alone" {"definitions" in-archive "want" without-want} "does not hash to that"]
                                 ["both answers" {"definitions" in-archive "want" in-want} "do not hash to their name"]]
            :let [{:keys [tik hops]} (recording-host
                                      srv (constantly nil) nil
                                      (fn [path r]
                                        (let [f (by-path path)]
                                          (cond-> r f (update :body #(wire/encode (f (wire/decode %))))))))
                  r (tik "review" "ok=true" id "--yes")]]
      (is (= 1 (:exit r)) (str what (:out r) (:err r)))
      (is (str/includes? (:err r) word) (str what (:err r)))
      (is (not (wrote? @hops)) what))))

(deftest a-pin-without-a-plan-needs-the-prompt
  (let [srv (review-server)
        id (:ready (:ids srv))
        {:keys [tik hops]} (recording-host srv (constantly nil))
        [{:strs [pin]}] (json-rows (tik "review" "ok=true" id "--list" "--format" "json") "tickets")
        bare (str/replace pin #"\+plan-.*" "")
        r (tik "review" "ok=true" "--yes" bare)]
    (is (= 1 (:exit r)))
    (is (str/includes? (:err r) (str "the pin " bare " names no plan")))
    (is (= ["review"] (mapv :path @hops)) "nothing was fetched")
    (let [r (with-in-str "y\n" (tik "review" "ok=true" bare))]
      (is (zero? (:exit r)) (str (:out r) (:err r)))
      (is (str/includes? (:out r) (str "approved depends " (subs id 0 8)))))))

(deftest review-signs-the-same-whether-or-not-the-server-draws-the-list
  (let [signs (fn [answer]
                (let [srv (review-server)
                      {:keys [ids registry]} srv
                      {:keys [tik hops]} (recording-host srv answer)
                      rows (json-rows (tik "review" "ok=true" "depends" "--list" "--format" "json") "tickets")
                      pins (for [{:strs [id pin]} rows :when (#{(:after-done ids) (:recorded ids)} id)] pin)
                      r (apply tik "review" "ok=true" "--yes" pins)
                      by-pin @hops
                      d (tik "review" "stuck" "--yes")]
                  (is (= 2 (count pins)))
                  (is (zero? (:exit r)) (str (:out r) (:err r)))
                  (is (str/includes? (:out d) "published stuck") (:err d))
                  (is (= #{(:after-done ids) (:recorded ids) registry} (wanted by-pin)) "only the listed tickets")
                  {:events (submitted by-pin)
                   :published (count (filter #(str/starts-with? (:path %) "definitions/") @hops))
                   :left (count (json-rows (tik "review" "ok=true" "--list" "--format" "json") "tickets"))}))
        served (signs (constantly nil))]
    (is (= {:events [["alice" :fact/assert [:ok] true] ["alice" :fact/assert [:ok] true]] :published 1 :left 1}
           served))
    (is (= served (signs without-review)) "a server without the route")
    (is (= served (signs other-format)) "a server with a list in a later format")))

(deftest a-malformed-review-list-ends-the-command
  (let [srv (review-server)]
    (doseq [text ["{}" "[]" "{:format 1}" "{:format \"1\" :definitions [] :unlinted [] :tickets []}"
                  "{:format 1 :definitions [] :unlinted [] :tickets [{:id 1}]}" "{"]
            :let [{:keys [tik hops]} (recording-host
                                      srv #(when (= "review" %)
                                             (wire-answer 200 {"edn" text "receipts" [] "trust" "t"})))
                  r (tik "review" "ok=true" "--list")]]
      (is (= 69 (:exit r)) text)
      (is (str/includes? (:err r) "malformed list") text)
      (is (= ["review"] (mapv :path @hops)) text))))

(deftest the-review-route-answers-for-the-proven-actor-and-refuses-a-malformed-body
  (let [srv (review-server)
        ask (fn [actor msg]
              (remote/call {:url url :origin url :actor actor :key (get-in srv [:keys actor])
                            :transport (network srv (atom true))}
                           :post "v1/review" msg {}))
        list-of (fn [[status msg]] (is (= 200 status) (pr-str msg)) (canonical/parse (get msg "edn")))
        whole {"given" [["ok" "true"]] "filters" []}]
    (doseq [msg [{} (dissoc whole "given") (dissoc whole "filters") (assoc whole "given" [["ok"]])
                 (assoc whole "given" [["ok" 1]]) (assoc whole "given" {}) (assoc whole "filters" "depends")
                 (assoc whole "filters" [1])]
            :let [[status answer] (ask "alice" msg)]]
      (is (= 400 status) (pr-str msg))
      (is (= "read/malformed" (get answer "error")) (pr-str msg)))
    (let [[_ msg :as r] (ask "alice" (assoc whole "actor" "bob"))
          form (list-of r)]
      (is (= "alice" (:actor form)))
      (is (= 3 (count (:tickets form))))
      (is (not-any? :pin (concat (:tickets form) (:definitions form))) "a pin is the reader's to compute")
      (is (= (set (for [{:keys [id heads definition]} (:tickets form)] [(str id) (vec (sort heads)) definition]))
             (set (for [{:strs [ticket heads definition]} (get msg "receipts")] [ticket heads definition])))))
    (let [form (list-of (ask "bob" (assoc whole "actor" "alice")))]
      (is (= "bob" (:actor form)))
      (is (= [] (:tickets form)) "bob approves nothing"))
    (testing "a value no event can hold is refused with the reason"
      (is (= 400 (first (ask "alice" {"given" [["shape" "1.5"] ["since" "1"]] "filters" []})))))))

(deftest review-without-the-route-lists-the-same-and-fetches-only-candidates
  (let [srv (review-server)
        {:keys [ids registry]} srv
        {:keys [tik hops]} (recording-host srv without-review)
        named (fn [& ks] (set (map ids ks)))]
    (doseq [[argv lists fetches]
            [[["ok=true"] (named :ready :after-done :recorded) (named :ready :after-done :recorded)]
             [[] (named :recorded) (named :recorded)]
             ;; the server judges no value, so the client's dry run drops these
             [["ok=false"] #{} (named :ready :after-done :recorded)]
             [["ok=true" (subs (:after-done ids) 0 8)] (named :after-done) (named :after-done)]
             [["ok=true" "depends"] (named :ready :after-done :recorded) (named :ready :after-done :recorded)]
             [["ok=true" "stuck"] #{} #{}]
             [["ok=true" (str (:ready ids) "@sha256-stale")] #{} (named :ready)]
             [["ok=true" "a b=1" "=x"] (named :ready :after-done :recorded) (named :ready :after-done :recorded)]]
            :let [r (apply tik "review" (concat argv ["--list" "--edn"]))
                  want (wanted @hops)
                  beside (listed (apply on-server! srv "review" (concat argv ["--list" "--edn"])))]]
      (is (zero? (:exit r)) (str argv (:out r) (:err r)))
      (is (= beside (listed (:out r))) (str argv " lists what the store's holder lists"))
      (is (= lists (set (map (comp str :id) (listed (:out r))))) (str argv))
      (is (= (conj fetches registry) want) (str argv)))))

(deftest a-review-by-pin-signs-a-ticket-with-a-settled-upstream
  (let [srv (review-server)
        {:keys [ids]} srv
        {:keys [tik]} (host srv "alice")
        id (:after-done ids)
        [{:keys [pin]}] (listed (:out (tik "review" "ok=true" "--list" "--edn" id)))
        r (tik "review" "ok=true" "--yes" pin)]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (str/includes? (:out r) (str "approved depends " (subs id 0 8))))
    (is (= #{:ready :recorded}
           (set (for [[k v] ids :when (some #(= v (str (:id %))) (listed (:out (tik "review" "ok=true" "--list" "--edn"))))] k)))
        "only the pinned ticket was signed")))

(deftest a-review-against-a-server-that-ignores-waiting-reads-its-inbox
  (let [srv (review-server)
        {:keys [ids registry]} srv
        {:keys [tik hops]} (recording-host srv without-review forget-waiting)
        r (tik "review" "ok=true" "--list" "--edn")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (= (set (map ids [:ready :recorded])) (set (map (comp str :id) (listed (:out r)))))
        "the tickets without an upstream, which the private store lacks")
    (is (contains? (wanted @hops) (:stuck ids)) "every unlocked ticket is fetched")
    (is (contains? (wanted @hops) registry))))

(deftest an-answer-that-is-neither-ends-the-review
  (let [srv (review-server)]
    (doseq [x [{} [] nil {:waiting :self} {:waiting :self :tickets [{:id "x"}]}
               {:waiting :self :tickets nil :items []} {:tickets []} {:items nil}]
            :let [{:keys [tik hops]} (recording-host
                                      srv #(or (without-review %)
                                               (when (= "next" %)
                                                 (wire-answer 200 {"edn" (pr-str x) "receipts" [] "trust" "t"}))))
                  r (tik "review" "ok=true" "--list")]]
      (is (= 69 (:exit r)) (pr-str x))
      (is (str/includes? (:err r) "waiting=self") (pr-str x))
      (is (not (str/includes? (:out r) "nothing waits")) (pr-str x))
      (is (empty? (wanted @hops)) (pr-str x)))))

(defn- retire-classical!
  "Leave every event of the server's ticket with alice's classical
  signature alone, credited by a migration anchor, and no ssh-ed25519
  line in `actors`; the anchor's digest."
  [{:keys [root ticket keys]}]
  (let [actors (io/file root "actors")
        before (slurp actors)
        ssh-key (str (io/file (h/temp-dir! "tik-direct-ssh") "alice"))
        fpr (sign/fingerprint (h/keygen! ssh-key))
        dir (h/events-dir root ticket)
        composite-only (str before (h/composite-actors-line "w" "direct-anchor" ["tik-anchor" "tik-witness"]) "\n")]
    (doseq [{eid :event/id} (store/events (fstore/file-store root) ticket)]
      (io/copy (sign/sign-bytes ssh-key (Files/readAllBytes (.toPath (io/file dir (str eid ".edn")))))
               (io/file dir (str eid ".sig." fpr))))
    (doseq [^java.io.File f (.listFiles dir)
            :when (str/includes? (.getName f) ".csig.")]
      (io/delete-file f))
    (spit actors (str composite-only (sign/allowed-signers-line "alice" (sign/pubkey ssh-key)) "\n"))
    (let [r (binding [core/*root* root]
              (cli/run-argv ["migrate" "composite" "--edn" "--actor" "w"
                             "--key" (str (:file (h/composite-key! "direct-anchor")))]))]
      (is (zero? (:exit r)) (str keys (:out r) (:err r)))
      (spit actors composite-only)
      (:digest (edn/read-string {:default (fn [_ v] v)} (:out r))))))

(deftest a-direct-verify-pins-the-anchor-of-its-entry
  (let [srv (server)
        t (:ticket srv)
        digest (retire-classical! srv)]
    (testing "the check store admits what the pinned anchor credits, and verify prints the pin"
      (let [r ((:tik (host srv "alice" :anchor digest)) "verify" t)]
        (is (zero? (:exit r)) (str (:out r) (:err r)))
        (is (str/includes? (:out r) "the anchor you pinned"))
        (is (str/includes? (:out r) "credited by the migration anchor"))
        (is (str/includes? (:out r) "every event and sidecar is admissible"))))
    (testing "another pin credits nothing"
      (let [r ((:tik (host srv "alice" :anchor (str/join (repeat 64 "b")))) "verify" t)]
        (is (not (zero? (:exit r))))))))

;; ------------------------------------------------------------ review --pick

(defn- by-number
  "(f) with `answer` on standard input and no screen for --pick."
  [answer f]
  (with-redefs [tty/usable? (constantly false) tty/size (constantly nil)]
    (with-in-str answer (f))))

(defn- number-of
  "The number `tik review --pick` gives the ticket `id` in its output."
  [out id]
  (second (re-find (re-pattern (str "(\\d+) +" (subs id 0 8))) out)))

(deftest pick-fetches-what-it-shows-and-signs-what-is-chosen
  (let [srv (review-server)
        {:keys [ready recorded]} (:ids srv)
        {:keys [tik hops]} (recording-host srv (constantly nil))
        pick (fn [answer & args] (by-number answer #(apply tik "review" "ok=true" "depends" "--pick" args)))
        listing (pick "q\n")
        n (number-of (:out listing) ready)]
    (testing "the list takes one request and a quit sends nothing"
      (is (zero? (:exit listing)) (:err listing))
      (is (= ["review"] (mapv :path @hops)))
      (is (str/includes? (:out listing) "signed nothing")))
    (testing "a view fetches the one ticket it shows, once"
      (let [r (pick (str n "\n" n "\nq\n"))]
        (is (str/includes? (:out r) "ok = true") (:err r))
        (is (= 1 (count (filter #(contains? (wanted [%]) ready) @hops))))
        (is (not (contains? (wanted @hops) recorded)))
        (is (not (wrote? @hops)))))
    (testing "the chosen ticket is signed after the server named its heads again"
      (let [r (pick (str "sign " n "\ny\n"))
            paths (mapv :path @hops)]
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) (str "approved depends " (subs ready 0 8))))
        (is (= ["want" "submit" "want"] (take-last 3 paths)))
        (is (= #{ready} (wanted (take 1 (take-last 3 @hops)))))
        (is (not (str/includes? (:out r) (str "approved depends " (subs recorded 0 8)))))))
    (testing "what every ticket is judged by is fetched once for all views"
      (let [r (pick "1\n2\n3\nq\n")
            asked (frequencies (map :path @hops))]
        (is (= 3 (count (re-seq #"Your signature sets" (:out r)))) (:err r))
        (is (= {"trust" 1 "registries" 1 "definitions" 1} (select-keys asked ["trust" "registries" "definitions"])))
        (is (= 1 (count (filter #(contains? (wanted [%]) (:registry srv)) @hops))))
        (is (= 3 (asked "want")) "the registry and the two tickets beside a definition")))
    (testing "no private directory is left behind"
      (let [private-dir @#'direct/private-dir
            made (atom [])]
        (with-redefs [direct/private-dir (fn [] (let [d (private-dir)] (swap! made conj d) d))]
          (pick (str n "\nq\n"))
          (is (= 1 (count @made)))
          (pick (str "sign " (number-of (:out (pick "q\n")) recorded) "\ny\n")))
        (is (< 2 (count @made)))
        (is (not-any? #(.exists ^java.io.File %) @made))))))

(deftest an-uncredited-event-is-not-shown-and-does-not-stop-the-signing
  (let [srv (review-server)
        s (fstore/file-store (:root srv))
        {:keys [tik hops]} (recording-host srv (constantly nil))]
    (doseq [[k argv answer] [[:ready ["--pick"] "1\nsign 1\ny\n"] [:recorded ["--yes"] ""]]
            :let [id (get-in srv [:ids k])
                  t (parse-uuid id)]]
      ;; no signature: one the actor's key did not make is not admitted
      (store/append! s (event/assert-fact {:ticket t :actor "bob" :at (java.time.Instant/now)
                                           :parents (dag/heads (store/events s t))
                                           :path [:other] :value "planted"}))
      (is (str/includes? (on-server! srv "status" id) "uncredited: 1 event(s)"))
      (let [r (by-number answer #(apply tik "review" "ok=true" id argv))]
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) (str "approved depends " (subs id 0 8))) (:err r))
        (is (not (str/includes? (:out r) "planted")))
        (is (= ["want" "submit" "want"] (take-last 3 (map :path @hops))))
        (is (str/includes? (on-server! srv "status" id) "(by alice)"))))))

(deftest a-ticket-that-moves-before-the-submit-stops-the-whole-review
  (let [srv (review-server)
        {:keys [ready recorded]} (:ids srv)
        move! #(on-server! srv "set" ready "other=moved")
        wants (atom 0)
        ;; the last want before the submit is the one that compares heads
        run (fn [route argv answer moves-at]
              (reset! wants 0)
              (let [{:keys [tik hops]} (recording-host srv (fn [path]
                                                             (when (and (= "want" path) (= moves-at (swap! wants inc)))
                                                               (move!))
                                                             (route path)))]
                [(by-number answer #(apply tik "review" "ok=true" ready recorded argv)) @hops]))]
    (doseq [[route argv answer moves-at] [[(constantly nil) ["--yes"] "" 2]
                                          [(constantly nil) ["--pick"] "sign 1 2\ny\n" 4]
                                          [without-review ["--yes"] "" 2]
                                          [without-review ["--pick"] "sign 1 2\ny\n" 2]]
            :let [[r hops] (run route argv answer moves-at)]]
      (is (= 1 (:exit r)) (str argv (:out r) (:err r)))
      (is (str/includes? (:err r) (str "sent nothing: " (subs ready 0 8) " changed on the server")) (:err r))
      (is (= "want" (:path (last hops))))
      (is (not (wrote? hops)) (str argv)))
    (is (not (str/includes? (on-server! srv "status" recorded) "(by alice)")))))

(deftest a-server-whose-events-do-not-check-gets-no-view
  (let [srv (review-server)
        {:keys [ready]} (:ids srv)
        forge (fn [msg] (update msg "tickets"
                                (partial mapv (fn [t] (update t "events" (partial mapv #(assoc % "bytes" (.getBytes "{}" "UTF-8"))))))))
        {:keys [tik hops]} (recording-host srv (constantly nil) nil
                                           (fn [path r] (cond-> r (= "want" path) (update :body #(wire/encode (forge (wire/decode %)))))))
        r (by-number "1\nsign 1\n" #(tik "review" "ok=true" ready "--pick"))]
    (is (str/includes? (:out r) "events that do not check") (:err r))
    (is (str/includes? (:out r) "signed nothing"))
    (is (not (wrote? @hops)))))

(deftest pick-works-against-a-server-without-the-review-route
  (let [srv (review-server)
        {:keys [ready]} (:ids srv)
        {:keys [tik hops]} (recording-host srv without-review)
        r (by-number "1\nsign 1\ny\n" #(tik "review" "ok=true" ready "--pick"))]
    (is (zero? (:exit r)) (:err r))
    (is (str/includes? (:out r) "Your signature sets"))
    (is (str/includes? (:out r) (str "approved depends " (subs ready 0 8))))
    (is (= ["want" "submit" "want"] (take-last 3 (map :path @hops))))))

(deftest a-view-pins-the-anchor-of-its-entry
  (let [srv (server)
        t (str (:ticket srv))
        _ (spit (io/file (:root srv) "processes" "depends.edn") (pr-str depends-process))
        digest (retire-classical! srv)
        {:keys [pin] :as row} {:id (:ticket srv) :pin "p"}
        seen (fn [anchor]
               (let [inspect review/inspect-rows
                     answer (atom nil)]
                 (with-redefs [review/review! (fn [_ _ _ view]
                                                (reset! answer (get (view "alice" [] [row]) pin)))
                               review/inspect-rows
                               ;; whether the create is credited is the subject here
                               (fn [s who given rows]
                                 (if-let [r (first rows)]
                                   {pin {:view (:state (core/ticket-ctx s (:id r)))}}
                                   (inspect s who given rows)))]
                   ((:tik (host srv "alice" :anchor anchor)) "review" "--pick"))
                 @answer))]
    (is (= "seeded" (get-in (seen digest) [:view :title])) t)
    (is (str/includes? (str (:changed (seen (str/join (repeat 64 "b"))))) "do not check"))))

;; ------------------------------------------------------------ review: results

(defn- pair!
  "Mint two tickets of `process` on `srv`, both waiting for alice's
  ok=true; their ids."
  [srv process]
  (vec (for [title ["one" "two"]]
         (first (str/split-lines (on-server! srv "new" process "--no-repo" "--title" title))))))

(defn- as-bob!
  "Run `argv` as bob against the store of `srv` where it lies."
  [srv & argv]
  (let [r (binding [core/*root* (:root srv)]
            (cli/run-argv (into (mapv str argv) ["--actor" "bob" "--key" (get-in srv [:keys "bob"])])))]
    (is (zero? (:exit r)) (str argv (:out r) (:err r)))))

(defn- unsigned-submit
  "A `:rewrite` under which the events `drop?` picks, by ticket id and
  fact path, reach the server without their signature."
  [drop?]
  (fn [{:keys [uri body] :as r}]
    (if-not (str/ends-with? uri "/v1/submit")
      r
      (let [msg (wire/decode (.readAllBytes ^InputStream body))
            bare (set (for [{:strs [id ticket bytes]} (get msg "events")
                            :when (drop? ticket (get-in (canonical/parse (String. ^bytes bytes "UTF-8"))
                                                        [:event/body :fact/path]))]
                        id))]
        (assoc r :body (ByteArrayInputStream.
                        (wire/encode (update msg "sidecars"
                                             (partial filterv #(not (bare (store/sidecar-target (get % "name")))))))))))))

(defn- settle
  "What `tik review` with `argv` does as alice against `srv`, {:exit :out
  :err :hops}, :hops being the requests from the first submit on, and that
  it leaves nothing behind. The network around the submit is disturbed:

    :before    a thunk run once, right before the first submit arrives
    :rewrite   as `recording-host` takes it
    :submit    :never, :lost when it arrives and its answer does not, or a
               function of the answer
    :want      a function of each want answer after the submit, or an
               answer in place of it
    :route     what answers before the server does, such as `without-review`
    :entry     more keys of the registry entry"
  [srv {:keys [before rewrite submit want route entry]} & argv]
  (let [sent? (atom false)
        private-dir @#'direct/private-dir
        made (atom [])
        {:keys [tik hops]}
        (recording-host
         srv
         (fn [path]
           (when (and (= "submit" path) (compare-and-set! sent? false true) before) (before))
           (cond (and (= "submit" path) (= :never submit)) (fake/connect-failed)
                 (and (= "want" path) @sent? (map? want)) want
                 (and (= "want" path) @sent? (= :never want)) (fake/connect-failed)
                 route (route path)))
         rewrite
         (fn [path answer]
           (cond (and (= "submit" path) (= :lost submit)) (fake/connect-failed)
                 (and (= "submit" path) (fn? submit)) (update answer :body (comp wire/encode submit wire/decode))
                 (and (= "want" path) @sent? (fn? want)) (update answer :body (comp wire/encode want wire/decode))
                 :else answer))
         entry)
        r (with-redefs [direct/private-dir (fn [] (let [d (private-dir)] (swap! made conj d) d))]
            (apply tik "review" argv))]
    (is (seq @made))
    (is (not-any? #(.exists ^java.io.File %) @made) "no private directory is left")
    (assoc r :hops (vec (drop-while #(not= "submit" (:path %)) @hops)))))

(defn- id8 [id] (subs id 0 8))

(defn- line-of
  "The result line of the ticket `id` in the output of `r`."
  [r id]
  (first (filter #(re-find (re-pattern (str "^\\D*" (id8 id) " →")) %)
                 (remove #(re-find #"^ *\d+ " %) (str/split-lines (:out r))))))

(defn- begins?
  "Does the result line of `id` in `r` begin with `start` and its process?"
  [r id start process]
  (str/starts-with? (str (line-of r id)) (str start " " process " " (id8 id) " → ")))

(defn- approved? [r id] (boolean (re-find (re-pattern (str "(?m)^approved \\S+ " (id8 id))) (:out r))))

(deftest a-competing-write-is-reported-as-a-conflict
  (let [srv (review-server)]
    (spit (io/file (:root srv) "processes" "approve.edn") (pr-str approve-process))
    (doseq [[path route] [["the server draws the list" nil] ["a server without the route" without-review]]
            ;; the stage of depends is sticky, the one of approve is not
            process ["depends" "approve"]
            :let [[a b] (pair! srv process)
                  r (settle srv {:route route :before #(as-bob! srv "set" a "ok=false")} "ok=true" a b "--yes")
                  line (str (line-of r a))]]
      (testing (str path ", " process)
        (is (= 1 (:exit r)) (said r))
        (is (begins? r a "conflicted" process) (said r))
        (is (str/includes? line "true (alice)"))
        (is (str/includes? line "false (bob)"))
        (is (not (approved? r a)) (said r))
        (is (begins? r b "approved" process) (said r))
        (testing "the command the line names settles it"
          (let [command (second (re-find #"with tik (set .*)" line))
                s ((:tik (host srv "alice")) "status" a)]
            (is (str/includes? (:out s) "[CONFLICTED]") (said s))
            (is (= (str "set " (id8 a) " ok=<value>") command))
            (is (zero? (:exit (apply (:tik (host srv "alice"))
                                     (str/split (str/replace (str command) "<value>" "true") #" ")))))
            (let [s (:out ((:tik (host srv "alice")) "status" a))]
              (is (str/includes? s "[:ok] = true (by alice)") s)
              (is (re-find #"stage: +approved" s) s))))))))

(deftest an-undisturbed-review-reads-once-and-approves
  (let [srv (review-server)]
    (doseq [route [nil without-review]
            :let [[a b] (pair! srv "depends")
                  r (settle srv {:route route} "ok=true" a b "--yes")]]
      (is (zero? (:exit r)) (said r))
      (is (every? #(begins? r % "approved" "depends") [a b]) (said r))
      (is (= ["submit" "want"] (map :path (:hops r))))
      (is (= #{a b (:registry srv)} (wanted (:hops r)))))))

(deftest a-write-that-contests-nothing-changes-no-result
  (let [srv (review-server)]
    (doseq [fact ["other=harmless" "ok=true"]
            :let [[a b] (pair! srv "depends")
                  r (settle srv {:before #(as-bob! srv "set" a fact)} "ok=true" a b "--yes")]]
      (is (zero? (:exit r)) (said r))
      (is (every? #(begins? r % "approved" "depends") [a b]) (said r)))))

(deftest a-refused-event-is-named-as-not-signed
  (let [srv (review-server)
        [a b] (pair! srv "depends")
        r (settle srv {:rewrite (unsigned-submit (fn [t _] (= a t)))} "ok=true" a b "--yes")]
    (testing "one ticket of two"
      (is (= 3 (:exit r)) (said r))
      (is (begins? r a "not signed" "depends") (said r))
      (is (not (approved? r a)))
      (is (begins? r b "approved" "depends") (said r))
      (is (str/includes? (:err r) "refused the write")))
    (testing "one fact of two"
      (let [t (get-in srv [:ids :typed])
            r (settle srv {:rewrite (unsigned-submit (fn [_ path] (= [:since] path)))}
                      "shape={:a 1}" "since=#inst \"2026-01-01T00:00:00Z\"" t "--yes")]
        (is (= 3 (:exit r)) (said r))
        (is (begins? r t "signed in part" "typed") (said r))
        (is (str/includes? (str (line-of r t)) "shape is stored, since is not: ") (said r))))
    (testing "beside a conflict"
      (let [[a b] (pair! srv "depends")
            r (settle srv {:rewrite (unsigned-submit (fn [t _] (= a t))) :before #(as-bob! srv "set" b "ok=false")}
                      "ok=true" a b "--yes")]
        (is (= 3 (:exit r)) (said r))
        (is (begins? r a "not signed" "depends") (said r))
        (is (begins? r b "conflicted" "depends") (said r))))))

(deftest a-submit-without-an-answer-says-what-is-stored
  (let [srv (review-server)
        run (fn [disturbance start]
              (let [[a b] (pair! srv "depends")
                    r (settle srv disturbance "ok=true" a b "--yes")]
                (is (= 69 (:exit r)) (said r))
                (is (every? #(begins? r % start "depends") [a b]) (said r))
                (is (str/includes? (:err r) "is unavailable") (said r))
                (assoc r :held (mapv #(count (events-of srv (parse-uuid %))) [a b]))))]
    (testing "it never arrived"
      (doseq [route [nil without-review]
              :let [r (run {:submit :never :route route} "not signed")]]
        (is (= [1 1] (:held r)))
        (is (not (str/includes? (:out r) "approved depends")))))
    (testing "it was stored and the answer got lost"
      (let [r (run {:submit :lost} "approved")]
        (is (= [2 2] (:held r)))
        (is (str/includes? (:err r) "the lines above show what the server holds"))))
    (testing "it was stored and the answer says nothing"
      (doseq [garbage [{"events" "x"} {"sidecars" 7} {"events" ["x"]}]
              :let [r (run {:submit #(merge % garbage)} "approved")]]
        (is (= [2 2] (:held r)) (pr-str garbage))
        (is (str/includes? (:err r) "it answered submit with a malformed message"))))
    (testing "and the state cannot be read either"
      (is (str/includes? (:err (run {:submit :never :want :never} "unknown")) "landed is unknown")))))

(deftest an-answer-after-the-submit-that-does-not-hold-up-approves-nothing
  (let [srv (review-server)
        forged (partial mapv #(assoc % "bytes" (.getBytes "{}" "UTF-8")))
        each (fn [f] (fn [msg] (update msg "tickets" (partial mapv f))))
        own-unknown (each (fn [t] (assoc t "unknown" (vec (sort (map :event/id (filter #(= :fact/assert (:event/type %))
                                                                                       (events-of srv (parse-uuid (get t "ticket"))))))))))]
    (doseq [[why want start] [["no answer" :never "signed, result unknown"]
                              ["a malformed one" (wire-answer 200 {"tickets" "x"}) "signed, result unknown"]
                              ["rows that are none" (each #(dissoc % "heads")) "signed, result unknown"]
                              ["other heads" (each #(assoc % "heads" [(str "sha256-" (str/join (repeat 64 "a")))]))
                               "signed, result unknown"]
                              ["bytes that are not the event's" (each #(update % "events" forged)) "signed, result unknown"]
                              ["definitions that are no list" #(assoc % "definitions" 7) "signed, result unknown"]
                              ["a definition under a hash it does not have"
                               #(assoc % "definitions" [{"hash" (str "sha256-" (str/join (repeat 64 "a")))
                                                         "bytes" (.getBytes "{}" "UTF-8")}])
                               "signed, result unknown"]
                              ["the events answered as stored are unknown" own-unknown "not signed"]
                              ["the events are held without their signatures" (each #(assoc % "sidecar-names" []))
                               "not signed"]]
            :let [[a b] (pair! srv "depends")
                  ;; both tickets gain an event, so the answer carries one
                  r (settle srv {:want want :before #(run! (fn [t] (as-bob! srv "set" t "other=x")) [a b])}
                            "ok=true" a b "--yes")]]
      (testing why
        (is (= 69 (:exit r)) (said r))
        (is (every? #(begins? r % start "depends") [a b]) (said r))
        (is (not (str/includes? (:out r) "approved depends")) (said r))))))

(deftest a-definition-is-published-once-the-server-stored-it
  (doseq [[answer code text] [[(wire-answer 403 {"error" "definition/refused"}) 3 "it did not publish "]
                              [(fake/connect-failed) 69 "whether it published "]]]
    (let [srv (review-server)
          puts (atom 0)
          {:keys [tik hops]} (recording-host srv #(when (and (str/starts-with? % "definitions/") (= 2 (swap! puts inc)))
                                                    answer))
          r (tik "review" "support-request" "stuck" "depends" "--yes")
          named #(set (re-seq #"support-request|stuck|depends" (str %)))
          published (named (str/join "\n" (re-seq #"(?m)^published .*" (:out r))))
          [_ failed] (re-find (re-pattern (str text "(\\S+?)(;| is unknown)")) (:err r))]
      (is (= code (:exit r)) (said r))
      (is (= 1 (count published)) (said r))
      (is (= published (named (second (re-find #"published before: ([^;]+)" (:err r))))) (said r))
      (is (= #{"support-request" "stuck" "depends"}
             (into published (conj (named (second (re-find #"not tried: ([^;]+)" (:err r)))) failed)))
          (said r))
      (is (str/includes? (:err r) "no ticket was signed"))
      (is (not (str/includes? (:out r) "approved depends")))
      (is (not-any? #(= "submit" (:path %)) @hops)))))

(deftest a-competing-write-under-a-delegation-is-a-conflict-too
  (let [srv (review-server)
        s (fstore/file-store (:root srv))
        registry (:registry srv)
        delegate! (fn [t] (binding [core/*root* (:root srv)]
                            (review/approve-batch! s [{:id (parse-uuid t) :heads (set (dag/heads (store/events s (parse-uuid t))))
                                                       :steps [[[:ok] false]]}]
                                                   {:actor "bob" :key (get-in srv [:keys "bob"]) :registry registry})))
        run (fn [want]
              (let [[a b] (pair! srv "depends")
                    delegation (atom nil)
                    r (settle srv {:before #(reset! delegation (:event/id (delegate! a)))
                                   :want (when want #(want % @delegation))}
                              "ok=true" a b "--yes")]
                [r a b]))
        registry-row? #(= registry (get % "ticket"))]
    (let [[r a b] (run nil)]
      (is (= 1 (:exit r)) (said r))
      (is (begins? r a "conflicted" "depends") (said r))
      (is (begins? r b "approved" "depends") (said r)))
    (doseq [[why want] [["the registry is not answered"
                         (fn [msg _] (update msg "tickets" (partial filterv (complement registry-row?))))]
                        ["the delegation is left out"
                         (fn [msg id]
                           (update msg "tickets"
                                   (partial mapv (fn [t] (cond-> t
                                                           (registry-row? t)
                                                           (update "events" (partial filterv #(not= id (get % "id")))))))))]]
            :let [[r a b] (run want)]]
      (testing why
        (is (= 69 (:exit r)) (said r))
        (is (every? #(begins? r % "signed, result unknown" "depends") [a b]) (said r))))))

(deftest a-competing-write-this-client-cannot-credit-leaves-the-result-unknown
  (let [srv (review-server)
        s (fstore/file-store (:root srv))
        [a b] (pair! srv "depends")
        t (parse-uuid a)
        ;; the registry is newer than what the review fetched, so the
        ;; delegation on it is not among what the client reads again
        delegate! #(let [registry (registry-ticket! srv)]
                     (binding [core/*root* (:root srv)]
                       (review/approve-batch! s [{:id t :heads (set (dag/heads (store/events s t))) :steps [[[:ok] false]]}]
                                              {:actor "bob" :key (get-in srv [:keys "bob"]) :registry registry})))
        r (settle srv {:before delegate!} "ok=true" a b "--yes")]
    (is (= 69 (:exit r)) (said r))
    (is (begins? r a "signed, result unknown" "depends") (said r))
    (is (begins? r b "approved" "depends") (said r))))

(deftest a-role-taken-away-before-the-submit-approves-nothing
  (doseq [[answered? code start] [[true 1 "signed, but not yet"] [false 69 "signed, result unknown"]]]
    (let [{:keys [root claude touch ticket] :as fx} (rf/registered!)
          id (str/trim (:out (rf/as-claude fx "new" "work" "--title" "a task")))
          srv {:root root :keys {"claude" claude}
               :router (serve/store-router {:host "127.0.0.1" :port 7777
                                            :stores {"t" {:ctx {:name "t" :root root :actor "seb"}
                                                          :origin url :board? false}}})}
          remove! #(let [r (rf/tik fx "roles" "remove" "worker" "claude" "--touch-key" (first touch))]
                     (is (zero? (:exit r)) (said r)))
          without-register (fn [msg] (update msg "tickets" (partial filterv #(not= (str ticket) (get % "ticket")))))
          r (settle srv (cond-> {:before remove! :entry {:actor "claude" :key claude}}
                          (not answered?) (assoc :want without-register))
                    "done=true" id "--yes")]
      (is (= code (:exit r)) (said r))
      (is (begins? r id start "work") (said r))
      (is (not (approved? r id)) (said r)))))

(deftest the-result-is-derived-under-the-anchor-of-the-entry
  (let [srv (server)
        _ (spit (io/file (:root srv) "processes" "depends.edn") (pr-str depends-process))
        id (first (str/split-lines (on-server! srv "new" "depends" "--no-repo" "--title" "old")))
        _ (on-server! srv "set" id "other=old")
        digest (retire-classical! (assoc srv :ticket (parse-uuid id)))
        dir (h/events-dir (:root srv) (parse-uuid id))
        late (:event/id (first (filter #(= :fact/assert (:event/type %)) (events-of srv (parse-uuid id)))))
        aside (h/temp-dir! "tik-direct-late")
        move! (fn [from to] (doseq [^java.io.File f (.listFiles (io/file from)) :when (str/starts-with? (.getName f) late)]
                              (Files/move (.toPath f) (.toPath (io/file to (.getName f))) (make-array java.nio.file.CopyOption 0))))]
    (move! dir aside)
    (let [r (settle srv {:entry {:anchor digest} :before #(move! aside dir)} "ok=true" id "--yes")]
      (is (zero? (:exit r)) (said r))
      (is (begins? r id "approved" "depends") (said r))
      (is (= 3 (count (events-of srv (parse-uuid id))))))))

(deftest a-review-that-signs-nothing-sends-nothing
  (let [srv (review-server)
        {:keys [tik hops]} (recording-host srv without-review)
        ready (get-in srv [:ids :ready])]
    (doseq [[argv answer] [[["ok=true" ready "--list"] ""] [["ok=true" ready] "n\n"] [["ffffffff" "--yes"] ""]]
            :let [r (with-in-str answer (apply tik "review" argv))]]
      (is (zero? (:exit r)) (said r))
      (is (not (wrote? @hops)) (str argv))
      (is (>= 1 (count (filter #(= "want" (:path %)) @hops))) (str argv)))))

(deftest only-a-review-reads-after-its-submit
  (let [srv (server)
        t (:ticket srv)
        {:keys [tik hops]} (recording-host srv (constantly nil))]
    (is (zero? (:exit (tik "set" t "repo=dev"))))
    (spit (io/file (:root srv) "actors")
          (str (h/composite-actors-line "alice" "direct-alice-3" ["tik-event"]) "\n") :append true)
    (doseq [argv [["probe" t "--command" "echo severity=low"]
                  ["sign" t "--key" (str (:file (h/composite-key! "direct-alice-3")))]
                  ["reprocess" t (archive-v2! srv) "--apply"]]
            :let [r (apply tik argv)]]
      (is (zero? (:exit r)) (str argv (said r)))
      (is (= "submit" (:path (last @hops))) (str argv)))))

;; ------------------------------------------------------------ show

(def ^:private work-process
  {:process/id :work :process/version 1 :process/guard-vocab 1 :lint {:runbooks :off}
   :process/stages [{:stage/id :tracked :guards []}]})

(defn- serve-process!
  "processes/<name>.edn of `srv`'s store holding `proc`, archived there
  when `archived?`: its hash, or nil when it has none."
  [srv name proc archived?]
  (spit (io/file (:root srv) "processes" (str name ".edn")) (pr-str proc))
  (when archived?
    (binding [core/*root* (:root srv)] (core/archive-process! proc))))

(defn- store-events [srv]
  (let [s (fstore/file-store (:root srv))]
    (into {} (for [t (store/ticket-ids s)] [t (set (map :event/id (store/events s t)))]))))

(defn- shown
  "The record `tik show <name> --edn` prints through `tik`."
  [tik name]
  (let [r (tik "show" name "--edn")]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (edn/read-string (:out r))))

(defn- show-agrees!
  "The record `actor` is shown for `name`, checked against what tik new
  then does as the same actor; the read leaves the server's events and
  this host's state as they were."
  [srv actor name]
  (let [{:keys [tik state]} (host srv actor)
        before (store-events srv)
        {:keys [pin] :as r} (shown tik name)
        _ (is (= before (store-events srv)))
        _ (is (empty? (files-under (io/file state "tik"))))
        minted (tik "new" name "--title" "t")]
    (is (= actor (:actor r)))
    (is (= (:allowed pin) (zero? (:exit minted))) (str (:out minted) (:err minted)))
    (when-not (:allowed pin)
      (is (= 3 (:exit minted))))
    r))

(deftest show-gives-the-verdict-the-server-gives-tik-new
  (let [verdict (juxt :archived :publishers (comp :reason :pin))
        policy! (fn [srv text] (spit (io/file (:root srv) "definitions.edn") text))]
    (testing "named but not archived, though the policy asks for nothing"
      (let [srv (server)]
        (serve-process! srv "work" work-process false)
        (is (= [false [] :prepare/no-definition] (verdict (show-agrees! srv "alice" "work"))))))
    (testing "archived and unpublished"
      (let [srv (server)]
        (serve-process! srv "work" work-process true)
        (policy! srv "{:pin :published}")
        (is (= [true [] :pin/unpublished] (verdict (show-agrees! srv "alice" "work"))))))
    (testing "published by alice"
      (let [srv (server)
            _ (serve-process! srv "work" work-process true)
            _ (is (zero? (:exit ((:tik (host srv "alice")) "process" "sign" "work"))))]
        (policy! srv "{:pin :published-by-another}")
        (is (= [true ["alice"] :pin/self-published] (verdict (show-agrees! srv "alice" "work"))))
        (is (= [true ["alice"] nil] (verdict (show-agrees! srv "bob" "work"))))
        (let [out (:out ((:tik (host srv "bob")) "show" "work"))]
          (is (str/includes? out "published by: alice"))
          (is (str/includes? out "pin: bob may pin this definition"))
          (is (str/includes? out "tracked")))
        (testing "a malformed policy refuses it"
          (policy! srv "{:pin :everyone}")
          (is (= [true ["alice"] :pin/malformed-policy] (verdict (show-agrees! srv "bob" "work")))))))
    (testing "a damaged archived copy"
      (let [srv (server)
            hash (serve-process! srv "work" work-process true)]
        (spit (io/file (:root srv) "processes" "by-hash" (str hash ".edn")) "{:process/id :other}")
        (let [{:keys [tik]} (host srv "alice")
              r (show-agrees! srv "alice" "work")]
          (is (= [false [] :prepare/no-definition] (verdict r)))
          (is (str/includes? (:out (tik "show" "work")) "archived: no")))))))

(deftest show-takes-the-verdict-of-a-policy-this-client-does-not-read
  (let [srv (server)
        _ (serve-process! srv "work" work-process true)
        {:keys [tik]} (host srv "alice")
        policy (.getBytes "{:pin :any :later true}" "UTF-8")
        newer #(update % "inputs"
                       (partial mapv (fn [i] (if (= "definitions.edn" (get i "name"))
                                               (assoc i "bytes" policy "digest" (canonical/address-of-bytes policy))
                                               i))))]
    (is (= {:allowed true :reason nil :message nil}
           (:pin (through (answering srv "/v1/trust" newer) #(shown tik "work")))))))

(deftest show-of-a-file-answers-for-the-file
  (let [srv (server)
        _ (serve-process! srv "work" work-process true)
        file (io/file (h/temp-dir! "tik-direct-show") "work.edn")
        _ (spit file (pr-str (assoc work-process :process/version 2)))
        r (show-agrees! srv "alice" (str file))]
    (is (= [{:file (str file)} 2 false] ((juxt :source :version :archived) r)))
    (is (= {:name "work"} (:source (show-agrees! srv "alice" "work"))))
    (testing "and once the server holds that definition, it may be pinned"
      (is (zero? (:exit ((:tik (host srv "alice")) "process" "sign" (str file)))))
      (let [r (show-agrees! srv "alice" (str file))]
        (is (= [true ["alice"] true] [(:archived r) (:publishers r) (get-in r [:pin :allowed])]))))))

(deftest show-draws-a-definition-without-an-id-or-an-address
  (let [srv (server)
        _ (serve-process! srv "bare" (dissoc work-process :process/id :process/version) true)
        _ (serve-process! srv "loose" (assoc work-process :x 1.5) false)
        {:keys [tik paths]} (counting-host srv "alice")
        prepared? (fn [] (boolean (some #(str/ends-with? % "/v1/prepare") @paths)))]
    (let [r (shown tik "bare")]
      (is (= [nil nil true] [(:process r) (:version r) (get-in r [:pin :allowed])]))
      (is (prepared?))
      (is (zero? (:exit (tik "show" "bare")))))
    (let [r (shown tik "loose")]
      (is (= [nil false [] :definition/no-address]
             [(:hash r) (:archived r) (:publishers r) (get-in r [:pin :reason])]))
      (is (not (prepared?)))
      (let [r (tik "show" "loose")]
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) "<no content address: "))))))

(deftest show-judges-a-definition-whose-label-is-no-readable-keyword
  (let [srv (server)
        {:keys [tik]} (host srv "alice")
        policy! (fn [text] (spit (io/file (:root srv) "definitions.edn") text))
        answers! (fn [arg id]
                   (doseq [[policy reason] [["{:pin :any}" nil] ["{:pin :published}" :pin/unpublished]]]
                     (policy! policy)
                     (let [r (shown tik arg)]
                       (is (= [id true reason] [(:process r) (:archived r) (get-in r [:pin :reason])])))
                     (let [r (tik "show" arg)]
                       (is (zero? (:exit r)) (:err r))
                       (is (str/includes? (:out r) "tracked")))))]
    (doseq [id ["a b" "" "a)b" "a :x 1"]]
      (testing (pr-str id)
        (serve-process! srv "odd" (assoc work-process :process/id id) true)
        (answers! "odd" id)))
    (testing "a file without an id below a directory with a space"
      (let [proc (dissoc work-process :process/id)
            file (io/file (h/temp-dir! "tik-direct-show") "my defs" "work.edn")]
        (io/make-parents file)
        (spit file (pr-str proc))
        (serve-process! srv "bare" proc true)
        (answers! (str file) nil)))))

(deftest show-refuses-a-format-it-cannot-answer-before-any-request
  (let [srv (server)
        {:keys [tik paths]} (counting-host srv "alice")]
    (doseq [argv [["show" "support-request" "--format" "xml"]
                  ["show" "support-request" (:ticket srv) "--edn"]
                  ["show" "support-request" (:ticket srv) "--format" "json"]]]
      (let [r (apply tik argv)]
        (is (= 1 (:exit r)) (str argv (:out r) (:err r)))
        (is (str/blank? (:out r)))
        (is (empty? @paths))))
    (let [r (tik "show" "nope" "--edn")]
      (is (= 3 (:exit r)))
      (is (str/includes? (:err r) "serves no definition named nope")))))

(deftest an-answer-that-is-no-verdict-ends-show-without-a-record
  (let [srv (server)
        {:keys [tik]} (host srv "alice")
        dirs #(set (filter (fn [n] (str/starts-with? n "tik-direct"))
                           (.list (io/file (System/getProperty "java.io.tmpdir")))))
        before (dirs)
        prepare-answers (fn [status error]
                          (fake/transport
                           [[(constantly true)
                             (fn [hop]
                               (if (str/ends-with? (str (:url hop)) "/v1/prepare")
                                 {:status status :headers {"content-type" wire/content-type}
                                  :body (wire/encode {"error" error})}
                                 (hop-answer ((:router srv) (ring-request hop)))))]]))
        bad-digest #(update % "inputs" (partial mapv (fn [i] (assoc i "digest" "sha256-other"))))]
    (doseq [[what transport code] [["a failure" (prepare-answers 500 "server/failed") 3]
                                   ["no such route" (prepare-answers 404 "sync/not-found") 3]
                                   ["no event" (answering srv "/v1/prepare" #(dissoc % "event")) 69]
                                   ["a wrong digest" (answering srv "/v1/trust" bad-digest) 69]]]
      (testing what
        (let [r (through transport #(tik "show" "support-request" "--edn"))]
          (is (= code (:exit r)) (str (:out r) (:err r)))
          (is (str/blank? (:out r))))))
    (is (zero? (:exit (tik "show" "support-request"))))
    (is (= before (dirs)) "the private directory is gone in every case")))

;; ------------------------------------------------------------ rollout and recur

(def ^:private proj-process
  {:process/id :proj :process/version 1 :process/guard-vocab 1 :lint {:runbooks :off}
   :process/stages [{:stage/id :tracked :guards []}
                    {:stage/id :retired :after [:tracked] :stage/sticky? true
                     :guards [[:fact [:population :left]]]}]})

(defn- serve-definition!
  "Serve `proc` as processes/proj.edn of `srv`, archived unless
  `unarchived?`."
  [srv proc & [unarchived?]]
  (spit (io/file (:root srv) "processes" "proj.edn") (pr-str proc))
  (when-not unarchived?
    (binding [core/*root* (:root srv)] (core/archive-process! proc))))

(defn- archive-track! [srv]
  (binding [core/*root* (:root srv)] (core/archive-process! (core/load-process "track"))))

(defn- declare-populations! [srv populations]
  (spit (io/file (:root srv) "populations.edn") (pr-str populations)))

(defn- rollout-server
  "`server` with `proj-process` and track archived, and the population
  products of klimpi and aro."
  []
  (let [srv (server)]
    (serve-definition! srv proj-process)
    (archive-track! srv)
    (declare-populations! srv {:products {:list ["klimpi" "aro"]}})
    srv))

(defn- minted
  "The event ids of every ticket in the store at `root` but the seeded
  one of `srv`: {ticket #{id}}."
  ([srv] (minted srv (:root srv)))
  ([srv root]
   (let [s (fstore/file-store (str root))]
     (into {} (for [t (store/ticket-ids s) :when (not= t (:ticket srv))]
                [t (set (map :event/id (store/events s t)))])))))

(defn- facts-of
  "{path value} of the facts asserted on ticket `t` of `srv`."
  [srv t]
  (into {} (for [e (sort-by :event/at (events-of srv t)) :when (= :fact/assert (:event/type e))]
             ((juxt :fact/path :fact/value) (:event/body e)))))

(defn- children
  "{subject [ticket]} of the tickets of `srv` with a fact at `path`."
  ([srv] (children srv [:project]))
  ([srv path]
   (reduce (fn [m t] (if-let [v (get (facts-of srv t) path)] (update m v (fnil conj []) t) m))
           {} (sort-by str (keys (minted srv))))))

(defn- twin
  "A store of its own with the definitions, populations and trust inputs
  of `srv` and none of its tickets; `tik` runs there as alice."
  [srv]
  (let [{:keys [root]} (h/temp-store!)]
    (doseq [n ["actors" "definitions.edn" "populations.edn" "processes/proj.edn" "processes/track.edn"]
            :let [from (io/file (:root srv) n)] :when (.exists from)]
      (io/make-parents (io/file root n))
      (io/copy from (io/file root n)))
    {:root (str root)
     :tik (fn [& argv]
            (binding [core/*root* (str root)]
              (cli/run-argv (into (mapv str argv) ["--actor" "alice" "--key" (get-in srv [:keys "alice"])]))))}))

(defn- standing-in
  "Run `f` as if the command's working directory were `dir`."
  [dir f]
  (with-redefs-fn {#'direct/working-directory (fn [] (.getCanonicalFile (io/file dir)))} f))

(deftest a-rollout-over-a-list-needs-no-git-and-mints-what-a-local-run-mints
  (let [srv (rollout-server)
        {:keys [tik state]} (host srv "alice")
        rollout ["rollout" "proj" "--population" "products" "--period" "2026-W49"]
        local (twin srv)
        r (apply tik rollout)
        by-subject (children srv)
        parents (remove (set (mapcat val by-subject)) (keys (minted srv)))]
    (is (zero? (:exit r)) (said r))
    (is (str/includes? (:out r) "2 ticket(s) created"))
    (testing "one parent, and one child per member with its fact, its link and alice's signature"
      (is (= #{"klimpi" "aro"} (set (keys by-subject))))
      (is (= 1 (count parents)))
      (doseq [[subject [t & more]] by-subject]
        (is (nil? more))
        (is (= (str t) (get (facts-of srv (first parents)) [:link (keyword subject)])))
        (is (= (count (events-of srv t))
               (count (filter #(str/includes? % ".csig.")
                              (store/sidecar-names (fstore/file-store (:root srv)) t)))))))
    (is (empty? (files-under (io/file state "tik"))))
    (testing "an independent local store mints the same events"
      (let [r (apply (:tik local) rollout)]
        (is (zero? (:exit r)) (said r))
        (is (= (minted srv) (minted srv (:root local))))))
    (testing "a second run writes nothing"
      (let [before (minted srv)
            r (apply tik rollout)]
        (is (zero? (:exit r)) (said r))
        (is (str/includes? (:out r) "0 ticket(s) created"))
        (is (= before (minted srv)))))))

(defn- interposed
  "`network` of `srv` that calls `f` with the hop and the server's answer,
  a delay, in place of answering hops whose path ends with `path`."
  [srv path f]
  (fake/transport [[(constantly true)
                    (fn [hop]
                      (let [answer (delay (hop-answer ((:router srv) (ring-request hop))))]
                        (if (str/ends-with? (.getPath (URI. (str (:url hop)))) path) (f hop answer) @answer)))]]))

(deftest two-clients-running-one-rollout-at-once-store-the-events-of-one
  (let [srv (rollout-server)
        a (host srv "alice")
        b (host srv "alice")
        rollout ["rollout" "proj" "--population" "products" "--period" "2026-W49"]
        other (volatile! nil)
        run cli/run-argv
        transport (interposed srv "/v1/submit"
                              (fn [_ answer]
                                (when-not @other
                                  (vreset! other ::running)
                                  (vreset! other (with-redefs [cli/run-argv run] (apply (:tik b) rollout))))
                                @answer))
        r (through transport #(apply (:tik a) rollout))
        local (twin srv)]
    (is (zero? (:exit @other)) (said @other))
    (is (zero? (:exit r)) (said r))
    (is (zero? (:exit (apply (:tik local) rollout))))
    (is (= (minted srv (:root local)) (minted srv)))))

(deftest a-sidecar-refused-beside-an-event-that-was-not-there-is-a-refusal
  (let [srv (rollout-server)
        {:keys [tik]} (host srv "alice")
        refuse #(assoc % "verdict" "refused" "reason" ":sidecar/exists")
        r (through (answering srv "/v1/submit" #(update % "sidecars" (partial mapv refuse)))
                   #(tik "rollout" "proj" "--population" "products" "--period" "2026-W49"))]
    (is (= 3 (:exit r)) (said r))
    (is (str/includes? (:err r) ":sidecar/exists"))
    (is (not (str/includes? (:out r) "created")))))

(deftest a-member-without-an-answer-fails-the-run-after-the-others-are-stored
  (let [srv (rollout-server)
        {:keys [tik]} (host srv "alice")
        here (h/temp-dir! "tik-direct-holder")]
    (.mkdirs (io/file here "work" "aro"))
    (declare-populations! srv {:products {:list ["klimpi" {:subject "aro" :dir "work/aro"}
                                                 {:subject "gone" :dir "no-such-directory"}]}})
    (let [r (standing-in here #(tik "rollout" "proj" "--population" "products" "--period" "2026-W49"))]
      (is (= 1 (:exit r)) (said r))
      (is (str/includes? (:err r) "gone: no such directory"))
      (is (= #{"klimpi" "aro"} (set (keys (children srv)))))
      (is (= "work/aro" (get (facts-of srv (first (get (children srv) "aro"))) [:repo]))))))

(deftest a-population-command-and-a-scope-run-only-as-served-scripts
  (let [srv (rollout-server)
        {:keys [tik]} (host srv "alice")
        marker (io/file (h/temp-dir! "tik-direct-marker") "ran")
        rollout (fn [& more] (apply tik "rollout" "proj" "--population" "hosts" "--period" "2026-W49" more))
        refused (fn [what]
                  (let [before (minted srv)
                        r (rollout)]
                    (is (= 1 (:exit r)) (str what (said r)))
                    (is (str/includes? (:err r) "direct mode runs a :") what)
                    (is (not (.exists marker)) what)
                    (is (= before (minted srv)) what)))]
    (probe-file! (:root srv) "members.sh" (str "touch '" marker "'\nfor m in \"$@\"; do echo \"$m\"; done\n") "rw-r--r--")
    (probe-file! (:root srv) "scope.sh" "test \"$TIK_SUBJECT\" != b:2\n" "rw-r--r--")
    (testing "any other command is refused before anything runs"
      (doseq [command ["probes/members.sh a | cat" "probes/members.sh $(id)" (str "true; touch " marker)
                       "probes/../members.sh" "probes/absent.sh" (str "touch " marker) "sh" "probes/members.sh a\nb"]]
        (declare-populations! srv {:hosts {:command command}})
        (refused command)))
    (declare-populations! srv {:hosts {:command "sh .tik/probes/members.sh a:1 b:2"}})
    (testing "a definition's scope that is no served script is refused before the population is asked"
      (doseq [scope [(str "touch " marker) "probes/absent.sh" "probes/scope.sh x"]]
        (serve-definition! srv (assoc proj-process :scope scope))
        (refused scope)))
    (testing "served scripts run, the scope once per member"
      (serve-definition! srv (assoc proj-process :scope "probes/scope.sh"))
      (let [r (rollout)]
        (is (zero? (:exit r)) (said r))
        (is (.exists marker))
        (is (= ["a:1"] (keys (children srv))))))
    (testing "--scope runs as given"
      (let [r (rollout "--scope" "test \"$TIK_SUBJECT\" = b:2")]
        (is (zero? (:exit r)) (said r))
        (is (= #{"a:1" "b:2"} (set (keys (children srv)))))))))

(deftest a-populations-file-is-checked-and-named-as-the-servers
  (let [srv (rollout-server)
        {:keys [tik]} (host srv "alice")
        rollout #(tik "rollout" "proj" "--population" "products" "--period" "2026-W49")
        definitions (fn [f] (answering srv "/v1/definitions" f))]
    (testing "bytes that differ from the stated digest"
      (let [r (through (definitions #(assoc-in % ["populations" "bytes"] (.getBytes "{}"))) rollout)]
        (is (= 3 (:exit r)) (said r))
        (is (str/includes? (:err r) "populations.edn with content that does not hash"))))
    (testing "a server that serves none"
      (let [r (through (definitions #(dissoc % "populations")) rollout)]
        (is (= 1 (:exit r)) (said r))
        (is (str/includes? (:err r) "the server serves no populations.edn"))))
    (testing "messages about its content name the server's file"
      (doseq [[text why] [["{:products" "malformed EDN in the populations.edn the server serves"]
                          ["[]" "the populations.edn the server serves must hold a map"]
                          ["{:other {:list []}}" "is not declared in the populations.edn the server serves"]]]
        (spit (io/file (:root srv) "populations.edn") text)
        (let [r (rollout)]
          (is (= 1 (:exit r)) (said r))
          (is (str/includes? (:err r) why) (said r))
          (is (not (str/includes? (said r) "tik-direct")) "no private path"))))
    (is (empty? (minted srv)))))

(deftest a-definition-the-server-does-not-hold-is-never-pinned
  (let [srv (server)
        {:keys [tik]} (host srv "alice")
        refused (fn [why argv]
                  (let [r (apply tik argv)]
                    (is (= 1 (:exit r)) (str argv (said r)))
                    (is (str/includes? (:err r) why) (said r))
                    (is (not (str/includes? (:out r) "created")))
                    (is (empty? (minted srv)))))
        rollout ["rollout" "proj" "--population" "products" "--period" "2026-W49"]
        recurring ["recur" "proj" "--period" "2026-W49"]]
    (declare-populations! srv {:products {:list ["klimpi"]}})
    (serve-definition! srv proj-process :unarchived)
    (doseq [argv [rollout recurring]]
      (refused "is not archived on the server - the maintainer publishes it with `tik process sign proj`" argv))
    (serve-definition! srv proj-process)
    (refused "is not archived on the server - the maintainer publishes it with `tik process sign track`" rollout)
    (archive-track! srv)
    (testing "an archived definition nobody published"
      (spit (io/file (:root srv) "definitions.edn") "{:pin :published}\n")
      (doseq [argv [rollout recurring]]
        (refused "is not published" argv)))))

(deftest retiring-needs-a-declared-population
  (let [srv (rollout-server)
        {:keys [tik]} (host srv "alice")
        here (h/temp-dir! "tik-direct-holder")
        rollout (fn [& more] (standing-in here #(apply tik "rollout" "proj" more)))
        ok (fn [& more] (let [r (apply rollout more)] (is (zero? (:exit r)) (said r)) r))]
    (testing "a dropped member's ticket is retired, and a returning one gets a new ticket"
      (ok "--population" "products" "--period" "2026-W49")
      (declare-populations! srv {:products {:list ["klimpi"]}})
      (is (str/includes? (:out (ok "--population" "products" "--period" "2026-W50" "--retire"))
                         "aro: no longer in population products — retired"))
      (let [[t] (get (children srv) "aro")]
        (is (= "no longer in population products" (get (facts-of srv t) [:population :left]))))
      (declare-populations! srv {:products {:list ["klimpi" "aro"]}})
      (ok "--population" "products" "--period" "2026-W50")
      (is (= {"klimpi" 1 "aro" 2} (update-vals (children srv) count))))
    (testing "the repositories below the working directory are members, and retire nothing"
      (doseq [d ["one" "group/two"]] (.mkdirs (io/file here d ".git")))
      (let [before (minted srv)
            r (rollout "--period" "2026-W50" "--retire")]
        (is (= 1 (:exit r)) (said r))
        (is (str/includes? (:err r) "--retire needs a declared population in direct mode"))
        (is (= before (minted srv))))
      (ok "--period" "2026-W50")
      (is (= #{:one "group/two"} (set (keys (children srv [:repo]))))))))

(deftest a-rollout-finds-its-parent-by-its-exact-title-or-its-id
  (let [srv (rollout-server)
        {:keys [tik]} (host srv "alice")
        track! (fn [title]
                 (binding [core/*root* (:root srv)]
                   (parse-uuid (first (str/split-lines
                                       (:out (cli/run-argv ["new" "track" "--no-repo" "--title" title "--actor" "alice"
                                                            "--key" (get-in srv [:keys "alice"])])))))))
        near (track! "notes on the proj rollout")
        named (track! "elsewhere")
        links (fn [t] (count (filter #(= :link (first (key %))) (facts-of srv t))))
        ok (fn [& more]
             (let [r (apply tik "rollout" "proj" "--population" "products" more)]
               (is (zero? (:exit r)) (said r))))
        tickets #(count (minted srv))]
    (ok "--period" "2026-W49")
    (is (zero? (links near)))
    (is (= 5 (tickets)) "two tracks, one parent and two children")
    (testing "a later period links a new member from the open parent"
      (declare-populations! srv {:products {:list ["klimpi" "aro" "ilo"]}})
      (ok "--period" "2026-W50")
      (is (= 6 (tickets))))
    (testing "--parent takes a prefix"
      (ok "--period" "2026-W50" "--parent" (subs (str named) 0 8))
      (is (= 6 (tickets)))
      (is (= 3 (links named))))))

(deftest a-large-rollout-lands-over-several-requests-and-a-cut-one-is-completed
  (let [srv (rollout-server)
        {:keys [tik]} (host srv "alice")
        rollout ["rollout" "proj" "--population" "products" "--period" "2026-W49"]
        submits (atom 0)
        cut (interposed srv "/v1/submit"
                        (fn [_ answer] (if (= 1 (swap! submits inc)) @answer (fake/connect-failed))))
        local (twin srv)]
    (is (zero? (:exit (apply (:tik local) rollout))))
    (with-redefs [remote/submit-chunk 4
                  remote/want-chunk 1]
      (let [r (through cut #(apply tik rollout))]
        (is (= 69 (:exit r)) (said r))
        (is (str/includes? (:err r) "2 event(s) the command wrote are stored; run it again with the same --period or --at"))
        (is (not (str/includes? (:out r) "created")))
        (is (= 2 (reduce + (map count (vals (minted srv)))))))
      (reset! submits 0)
      (let [r (through (interposed srv "/v1/submit" (fn [_ answer] (swap! submits inc) @answer)) #(apply tik rollout))]
        (is (zero? (:exit r)) (said r))
        (is (< 1 @submits))))
    (is (= (minted srv (:root local)) (minted srv)))))

(deftest recur-mints-a-periods-ticket-once
  (let [srv (rollout-server)
        {:keys [tik state]} (host srv "alice")
        local (twin srv)
        ok (fn [tik argv] (let [r (apply tik "recur" "proj" argv)] (is (zero? (:exit r)) (said r)) r))
        ;; the last label ends in an em space, which a selector trims
        periods [["--period" "2026-W49"] ["--period" "2026"] ["--period" "week one" "--at" "2026-11-30T00:00:00Z"]
                 ["--period" "sprint\u2003" "--at" "2026-11-30T00:00:00Z"]]]
    (doseq [period periods]
      (is (str/includes? (:out (ok tik period)) "created proj for"))
      (ok (:tik local) period))
    (is (= 4 (count (minted srv))))
    (is (= (minted srv (:root local)) (minted srv)))
    (let [ticket (fn [period] (some (fn [t] (when (= period (get (facts-of srv t) [:period])) t)) (keys (minted srv))))]
      (is (= #{#inst "2026-11-30T00:00:00.000-00:00"}
             (set (map #(java.util.Date/from (:event/at %)) (events-of srv (ticket "2026-W49"))))))
      (testing "a settled ticket still covers its period"
        (is (zero? (:exit (tik "set" (ticket "2026-W49") "population.left=done"))))))
    (let [before (minted srv)]
      (doseq [period periods]
        (is (str/includes? (:out (ok tik (into period ["--title" "another title"]))) "already have proj for")))
      (is (= before (minted srv))))
    (is (empty? (files-under (io/file state "tik"))))))

(deftest a-minting-verb-sends-only-a-definitions-name-to-the-server
  (let [srv (rollout-server)
        {:keys [tik paths]} (counting-host srv "alice")]
    (doseq [argv [["rollout"] ["rollout" "proj and stage=:x"] ["recur" "../proj" "--period" "2026"]]]
      (let [r (apply tik argv)]
        (is (= 1 (:exit r)) (str argv (said r)))
        (is (str/includes? (:err r) (str "usage: tik " (first argv))))
        (is (empty? @paths))))))

;; ------------------------------------------------------------ the role register

(deftest the-verbs-that-run-here-read-the-register-the-server-uses
  (let [{:keys [root keys claude touch ticket] :as fx} (rf/registered!)
        id (str/trim (:out (rf/as-claude fx "new" "work" "--title" "a task")))
        srv {:root root :keys {"seb" (first keys) "claude" claude}
             :router (serve/store-router {:host "127.0.0.1" :port 7777
                                          :stores {"t" {:ctx {:name "t" :root root :actor "seb"}
                                                        :origin url :board? false}}})}
        roots (:roots (membership/fold-ticket (fstore/file-store root) ticket nil))
        ok (fn [r] (is (zero? (:exit r)) (str (:out r) (:err r))) r)]
    (testing "unpinned and pinned"
      (doseq [pin [nil roots]]
        (let [{:keys [tik]} (apply host srv "claude" (when pin [:register-root pin]))]
          (ok (tik "verify" id))
          (ok (tik "verify" ticket))
          (ok (tik "sign" id "--key" claude)))))
    (testing "the server derives the role"
      (ok ((:tik (host srv "claude")) "set" id "done=true"))
      (is (re-find #"stage: +[^\n]*done" (:out (ok ((:tik (host srv "claude")) "status" id))))))
    (testing "a pin the served register does not match is refused"
      (let [r ((:tik (host srv "claude" :register-root [(str/join (repeat 64 "a"))])) "verify" id)]
        (is (not (zero? (:exit r))) (str (:out r) (:err r)))))
    (testing "the commands that write the register are refused in direct mode"
      (doseq [argv [["roles" "add" "worker" "ana" "--touch-key" (first touch)] ["register" "pin"]]]
        (is (not (zero? (:exit (apply (:tik (host srv "seb")) argv)))) (str argv))))))

(deftest a-view-reads-the-register-the-server-uses
  (let [{:keys [root keys claude ticket] :as fx} (rf/registered!)
        id (parse-uuid (str/trim (:out (rf/as-claude fx "new" "work" "--title" "a task"))))
        srv {:root root :keys {"seb" (first keys) "claude" claude}
             :router (serve/store-router {:host "127.0.0.1" :port 7777
                                          :stores {"t" {:ctx {:name "t" :root root :actor "seb"}
                                                        :origin url :board? false}}})}
        roots (:roots (membership/fold-ticket (fstore/file-store root) ticket nil))
        seen (fn [pin]
               (let [answer (atom nil)]
                 (with-redefs [review/review! (fn [_ _ _ view] (reset! answer (view "seb" [] [{:id id :pin "p"}])))
                               review/inspect-rows
                               (fn [s _ _ [row]]
                                 {(:pin row) (get-in (core/ticket-ctx s (:id row)) [:roles :worker :members])})]
                   (let [r ((:tik (apply host srv "seb" (when pin [:register-root pin]))) "review" "--pick")]
                     (assoc r :members (get @answer "p"))))))]
    (testing "the definition names no worker, so the member comes from the register"
      (doseq [pin [nil roots]
              :let [r (seen pin)]]
        (is (= ["claude"] (vec (:members r))) (str pin (:out r) (:err r)))))
    (testing "a pin the served register does not match shows nothing"
      (let [r (seen [(str/join (repeat 64 "a"))])]
        (is (nil? (:members r)))
        (is (not (zero? (:exit r))) (str (:out r) (:err r)))))))

;; ------------------------------------------------------------ probe --server

(defn- probing
  "`srv` with one ticket of `probed-process` and a backend's probes for it.
  Before each GET of a request the queue runs dry, each run answering
  @answer, or stays as it is while @answer is nil: {:srv :id :answer :ran
  :restart!}."
  []
  (let [srv (server)
        id (probed-ticket! srv)
        ctx {:name "t" :root (:root srv) :actor "alice" :key (get-in srv [:keys "alice"])}
        fresh #(probes/open ctx [{:id :p :on-change true :as "alice" :quiet-ms 10000
                                  :run ["probe" "--where" "process=probed"] :tik/store ctx}])
        answer (atom {:ticket id :outcome :ran :facts [["severity" :low]] :reclaimed [["pr.head" "abc"]] :gained [:rated]})
        ran (atom [])
        router-of (fn [ps] (serve/store-router {:host "127.0.0.1" :port 7777
                                                :stores {"t" {:ctx ctx :origin url :board? false :probes ps}}}))
        now (atom (let [ps (fresh)] {:probes ps :router (router-of ps)}))
        env {:self [["tik"] []] :props {} :tick-argv (fn [_ p] (:run p))
             :run-child (fn [_ argv & _] (swap! ran conj argv) {:exit 0 :ms 1 :out (pr-str @answer)})}]
    {:id id :answer answer :ran ran
     :restart! #(let [ps (fresh)] (reset! now {:probes ps :router (router-of ps)}))
     :srv (assoc srv :router
                 (fn [request]
                   (when (and @answer (= :get (:request-method request)) (str/includes? (:uri request) "/v1/probe/"))
                     (binding [*out* (java.io.StringWriter.) *err* (java.io.StringWriter.)]
                       (context/with-store ctx
                         (probes/pass! env (:probes @now) (probes/begin! env (:probes @now))))))
                   ((:router @now) request)))}))

(deftest probe-server-asks-for-the-ticket-and-runs-nothing-here
  (let [{:keys [srv id ran answer restart!]} (probing)
        {:keys [tik paths]} (counting-host srv "bob")
        before (count (events-of srv id))]
    (doseq [argv [["probe" id "--server"] ["probe" "--server" id] ["probe" "--server" (subs (str id) 0 8)]]]
      (restart!)
      (reset! ran [])
      (let [r (apply tik argv)]
        (is (zero? (:exit r)) (str argv (:out r) (:err r)))
        (is (str/includes? (:out r) "severity = :low"))
        (is (str/includes? (:out r) "pr.head = \"abc\" (reclaimed)"))
        (is (str/includes? (:out r) "-> rated"))
        (is (= 1 (count @ran)))
        (is (some #{(str id)} (first @ran)))
        (is (every? #(str/includes? % "/v1/probe/") @paths) "no log is fetched and no fact submitted")))
    (is (= before (count (events-of srv id))))
    (restart!)
    (is (= @answer (edn/read-string (:out (tik "probe" id "--server" "--edn")))))
    (testing "a probe that did not run exits 1 with the server's words"
      (doseq [[a shown] [[{:outcome :failed :problem "sesame"} "probe failed for"]
                         [{:outcome :blocked :need :checkout :reason "sesame"} "cannot probe"]
                         [{:outcome :unprobeable :reason "sesame"} "cannot probe"]]]
        (restart!)
        (reset! answer a)
        (let [r (tik "probe" id "--server")]
          (is (= 1 (:exit r)))
          (is (str/includes? (:out r) shown))
          (is (not (str/includes? (str (:out r) (:err r)) "sesame"))))))))

(deftest probe-server-says-when-the-outcome-is-unknown
  (let [{:keys [srv id answer restart!]} (probing)
        {:keys [tik]} (host srv "alice")]
    (reset! answer nil)
    (binding [direct/*probe-wait-ms* 0]
      (let [r (tik "probe" id "--server")]
        (is (= 75 (:exit r)))
        (is (str/includes? (:err r) "is still waiting on"))))
    (testing "a server that restarted knows no such request"
      (let [router (:router srv)
            srv (assoc srv :router (fn [request]
                                     (when (= :get (:request-method request)) (restart!))
                                     (router request)))
            r ((:tik (host srv "alice")) "probe" id "--server")]
        (is (= 75 (:exit r)))
        (is (str/includes? (:err r) "no longer knows the request"))))))

(deftest probe-server-refuses-what-it-cannot-pass-on-before-it-asks
  (let [{:keys [srv id]} (probing)
        {:keys [tik paths]} (counting-host srv "alice")]
    (doseq [argv [["--server"] ["--server" "--where" "process=probed"] [id "--server" "--command" "true"]
                  [id "--server" "--reclaim" "bridge"] [id "--server" "--at" "2026-01-01T00:00:00Z"]
                  [id "--server" "--format" "yaml"]]]
      (let [r (apply tik "probe" argv)]
        (is (= 1 (:exit r)) (str argv (:out r) (:err r)))
        (is (empty? @paths) (str argv)))))
  (testing "the server's refusals"
    (let [{:keys [srv]} (probing)
          {:keys [tik up]} (host srv "alice")
          r (tik "probe" (:ticket srv) "--server")]
      (is (= 3 (:exit r)))
      (is (str/includes? (:err r) "probe/not-selected"))
      (reset! up false)
      (is (= 69 (:exit (tik "probe" (:ticket srv) "--server")))))
    (let [{:keys [tik]} (counting-host (server) "alice"
                                       (constantly {:status 404 :headers {"content-type" wire/content-type}
                                                    :body (wire/encode {"error" "sync/not-found"})}))
          r (tik "probe" (random-uuid) "--server")]
      (is (= 3 (:exit r)))
      (is (str/includes? (:err r) "too old for probe --server")))))

(defn- disturbed
  "`network` of `srv` in which `f` answers the requests of `method` for a
  probe, as a hop's answer, unless it returns nil."
  [srv method f]
  (fake/transport [[(constantly true)
                    (fn [hop]
                      (let [r (ring-request hop)]
                        (or (when (and (= method (:request-method r)) (str/includes? (:uri r) "/v1/probe/")) (f))
                            (hop-answer ((:router srv) r)))))]]))

(defn- refusal-hop [status error]
  {:status status :headers {"content-type" wire/content-type} :body (wire/encode {"error" error})})

(def ^:private disturbances
  {"a stopped server" fake/connect-failed
   "a lost answer" fake/timed-out
   "a spent request budget" #(refusal-hop 429 "limit/actor-requests")
   "a refused assertion" #(refusal-hop 401 "sync/unauthenticated")
   "a failing server" #(refusal-hop 500 "sync/internal")
   "a proxy's error page" (constantly {:status 502 :headers {"content-type" "text/html"} :body "<h1>"})
   "a proxy's sign-in page" (constantly {:status 200 :headers {"content-type" "text/html"} :body "<h1>"})
   "a message without a state" (constantly {:status 200 :headers {"content-type" wire/content-type} :body (wire/encode {})})
   "an outcome that cannot be read" (constantly {:status 200 :headers {"content-type" wire/content-type}
                                                 :body (wire/encode {"state" "ended" "outcome" "ran"
                                                                     "facts" [{"key" "a" "value" "{"}]})})})

(deftest probe-server-never-denies-a-probe-the-server-accepted
  (let [{:keys [srv id ran restart!]} (probing)
        {:keys [tik]} (host srv "alice")
        denied #"nothing was queued|refused|is unavailable"]
    (doseq [[what answer] disturbances]
      (testing (str what " for a while")
        (restart!)
        (reset! ran [])
        (let [left (atom 2)
              r (binding [direct/*probe-poll-ms* 1]
                  (through (disturbed srv :get #(when (<= 0 (swap! left dec)) (answer)))
                           #(tik "probe" id "--server")))]
          (is (zero? (:exit r)) (:err r))
          (is (= 1 (count @ran)))))
      (testing (str what " to the end")
        (restart!)
        (let [r (binding [direct/*probe-poll-ms* 1 direct/*probe-wait-ms* 20]
                  (through (disturbed srv :get answer) #(tik "probe" id "--server")))]
          (is (= 75 (:exit r)) (:err r))
          (is (str/includes? (:err r) "is unknown"))
          (is (not (re-find denied (:err r))) (:err r)))))
    (testing "a refusal that asking again cannot change ends the wait"
      (let [r (through (disturbed srv :get #(refusal-hop 409 "probe/not-configured")) #(tik "probe" id "--server"))]
        (is (= 75 (:exit r)))
        (is (str/includes? (:err r) "probe/not-configured"))))))

(deftest probe-server-tells-a-request-that-was-not-accepted-from-one-that-may-have-been
  (let [{:keys [srv id]} (probing)
        {:keys [tik]} (host srv "alice")]
    (doseq [[code answer] [[69 fake/connect-failed]
                           [69 #(refusal-hop 401 "sync/unauthenticated")]
                           [3 #(refusal-hop 429 "limit/actor-requests")]
                           [75 fake/timed-out]
                           [75 #(refusal-hop 502 "x")]
                           [75 (constantly {:status 202 :headers {"content-type" wire/content-type} :body (wire/encode {})})]]]
      (let [r (through (disturbed srv :post answer) #(tik "probe" id "--server"))]
        (is (= code (:exit r)) (:err r))
        (is (= (= 75 code) (str/includes? (:err r) "is unknown")) (:err r))))))
