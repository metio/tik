;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.remote-sync-test
  "The sync API and the CLI's remote mode (ADR 0050 step 4) with real
  keys, a real store behind the multi-store router, and replicas that
  reach it through a briko.http transport which hands each request to the
  router in process. A replica's network can be cut, so writing while
  disconnected and converging afterwards is tested end to end."
  (:require [briko.fs :as bfs]
            [briko.http.fake :as fake]
            [briko.paths :as paths]
            [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.composite-key :as ck]
            [tik.context :as context]
            [tik.credit :as credit]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.event-signature :as es]
            [tik.harness :as h]
            [tik.mcp-auth :as auth]
            [tik.register-fixture :as rf]
            [tik.remote :as remote]
            [tik.replica-store :as replica]
            [tik.review :as review]
            [tik.role-source :as membership]
            [tik.serve :as serve]
            [tik.sign :as sign]
            [tik.store-registry :as registry]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.sync-wire :as wire])
  (:import (java.io ByteArrayInputStream InputStream)
           (java.net URI)
           (java.time Duration Instant)
           (java.util Base64)))

(def ^:private url "http://127.0.0.1:7777/s/t")

;; ------------------------------------------------------------ the server

(defn- server
  "A file store served as store t of a multi-store router: its actors
  grant alice's, bob's and srv's composite keys tik-event, eve's key is
  granted to nobody, srv also holds a second composite key it publishes
  definitions with (:publisher), and it holds two :track tickets."
  []
  (let [{:keys [root store]} (h/temp-store!)
        ks (into {} (for [n ["alice" "bob" "srv" "eve"]]
                      [n (str (:file (h/composite-key! (str "rs-" n))))]))
        publisher (:file (h/composite-key! "rs-srv-publisher"))
        tickets (vec (repeatedly 2 random-uuid))]
    (spit (io/file root "actors")
          (str (str/join (for [n ["alice" "bob" "srv"]]
                           (str (h/composite-actors-line n (str "rs-" n)) "\n")))
               (h/composite-actors-line "srv" "rs-srv-publisher" ["tik-process"]) "\n"))
    (h/signs-no-definitions! root)
    (doseq [[i t] (map-indexed vector tickets)]
      (h/seed-ticket! store {:ticket t :at (Instant/parse (str "2026-12-0" (inc i) "T00:00:00Z"))
                             :title (str "ticket " i)}))
    {:root (str root) :store store :keys ks :tickets tickets :publisher (str publisher)
     :router (serve/store-router {:host "127.0.0.1" :port 7777
                                  :stores {"t" {:ctx {:name "t" :root (str root) :actor "srv"}
                                                :origin url :board? false}}})}))

(defn- ring-request
  "The ring request the router sees for the hop of briko.http."
  [{:keys [method url headers body]}]
  (let [u (URI. url)]
    {:request-method method
     :uri (.getRawPath u)
     :query-string (.getRawQuery u)
     :headers (assoc (into {} (for [[k v] headers] [(str/lower-case k) v]))
                     "host" (str (.getHost u) ":" (.getPort u)))
     :body (when body (ByteArrayInputStream. ^bytes body))}))

(defn- hop-answer
  "The ring response `r` as the fake transport hands it back."
  [r]
  {:status (:status r)
   :headers (into {} (for [[k v] (:headers r)] [(str/lower-case k) (str v)]))
   :body (let [b (:body r)]
           (cond (instance? InputStream b) (.readAllBytes ^InputStream b)
                 (string? b) b
                 (nil? b) ""
                 :else (str b)))})

(defn- network
  "A transport to `srv`'s router that answers only while `up` holds true,
  and refuses the connection otherwise."
  [srv up]
  (fake/transport [[(constantly true)
                    (fn [hop]
                      (if @up
                        (hop-answer ((:router srv) (ring-request hop)))
                        (fake/connect-failed)))]]))

;; ------------------------------------------------------------ replicas

(defn- replica
  "A replica directory for `actor` reaching `srv` over its own network."
  [srv actor]
  {:root (str (h/temp-dir! (str "tik-replica-" actor)))
   :actor actor :key (get-in srv [:keys actor])
   :up (atom true) :srv srv})

(defn- run
  "tik `argv` in the replica `r` as its actor, through its network."
  [{:keys [root actor key up srv]} & argv]
  (binding [core/*root* root]
    (cli/run-argv (into (mapv str argv) ["--actor" actor "--key" key])
                  {:transport (network srv up)})))

(defn- clone!
  [{:keys [root up srv] :as r}]
  (let [res (binding [core/*root* nil]
              (cli/run-argv ["clone" url root "--accept-trust" "--actor" (:actor r) "--key" (:key r)]
                            {:transport (network srv up)}))]
    (is (zero? (:exit res)) (str (:out res) (:err res)))
    r))

(defn- eve-key-text
  "The base64 of the composite public key in the key file `eve`, as an
  actors line carries it."
  [eve]
  (second (str/split (ck/public-key-line (ck/public-key-of eve)) #" ")))

(defn- event-ids
  "Every event id the file store at `root` holds, by ticket."
  [root]
  (let [s (fstore/file-store root)]
    (into {} (for [t (store/ticket-ids s)]
               [t (set (map :event/id (store/events s t)))]))))

(defn- sidecar-set [root]
  (let [s (fstore/file-store root)]
    (into {} (for [t (store/ticket-ids s)] [t (set (store/sidecar-names s t))]))))

;; ------------------------------------------------------------ the wire

(deftest the-envelope-carries-exact-bytes-and-reads-nothing-else
  (let [bs (byte-array (range -128 128))
        msg {"a" [1 -2 true nil "x\"y\n\u0001"] "b" bs "c" {"d" []}}
        back (wire/decode (wire/encode msg))]
    (is (= (dissoc msg "b") (dissoc back "b")))
    (is (java.util.Arrays/equals bs ^bytes (get back "b")))
    (is (= (seq (wire/encode msg)) (seq (wire/encode back))) "one message, one encoding"))
  (doseq [bad ["" "{:a 1}" "#foo 1" "{\"a\" 1} 2" "(1 2)" "#b64 \"!!\"" "1.5"
               (str (str/join (repeat 40 "[")) (str/join (repeat 40 "]")))]]
    (is (= :sync/malformed (:reason (ex-data (try (wire/decode (.getBytes ^String bad "UTF-8"))
                                                  (catch clojure.lang.ExceptionInfo e e)))))
        bad)))

(deftest the-envelope-refuses-deep-nesting-a-comment-or-character-hides
  ;; A `;` comment or a `\"` character literal holds a quote that opens no
  ;; string, so nesting after it must still be counted before the
  ;; recursive reader sees it.
  (let [deep (str/join (repeat 200000 "["))]
    (doseq [[what bad] [["after a comment" (str ";\"\n" deep)]
                        ["after a character literal" (str "\\\" " deep)]
                        ["in trailing data" (str "{} \\\" " deep)]]]
      (let [thrown (try (wire/decode (.getBytes ^String bad "UTF-8"))
                        nil
                        (catch Throwable t t))]
        (is (instance? clojure.lang.ExceptionInfo thrown) what)
        (is (= :sync/malformed (:reason (ex-data thrown))) what))))
  (testing "the deepest message encode writes still decodes"
    (let [deepest (reduce (fn [x _] [x]) (byte-array [1 2 3]) (range 16))]
      (is (= [1 2 3] (seq (get-in (wire/decode (wire/encode deepest)) (repeat 16 0)))))))
  (testing "a comment holds no nesting"
    (is (= {} (wire/decode (.getBytes (str "{} ;" (str/join (repeat 200000 "["))) "UTF-8"))))))

;; ------------------------------------------------------------ the API

(deftest every-request-needs-an-assertion-for-the-store
  (let [srv (server)
        ask (fn [headers] ((:router srv) {:request-method :get :uri "/s/t/v1/heads"
                                          :headers (merge {"host" "127.0.0.1:7777"} headers)}))
        assertion (fn [actor key origin]
                    (auth/mint {:key key :actor actor :origin origin :now (Instant/now)
                                :ttl (Duration/ofMinutes 5)}))]
    (is (= 401 (:status (ask {}))))
    (is (= 401 (:status (ask {"authorization" (assertion "eve" (get-in srv [:keys "eve"]) url)})))
        "a key the store does not grant")
    (is (= 401 (:status (ask {"authorization" (assertion "alice" (get-in srv [:keys "alice"])
                                                         "http://127.0.0.1:7777/s/other")})))
        "an assertion for another store")
    (let [r (ask {"authorization" (assertion "alice" (get-in srv [:keys "alice"]) url)})
          msg (wire/decode (.readAllBytes ^InputStream (:body r)))]
      (is (= 200 (:status r)))
      (is (= (set (map str (:tickets srv))) (set (map #(get % "ticket") (get msg "tickets"))))))))

(deftest a-clone-pins-trust-and-holds-what-the-server-holds
  (let [srv (server)
        a (clone! (replica srv "alice"))]
    (is (= (event-ids (:root srv)) (event-ids (:root a))))
    (is (= (slurp (io/file (:root srv) "actors")) (slurp (io/file (:root a) "actors"))))
    (is (= #{"actors" "definitions.edn"} (set (keys (:trust (read-string (slurp (io/file (:root a) "remote.edn"))))))))
    (testing "the replica derives on its own"
      (is (str/includes? (:out (run a "status" (first (:tickets srv)))) "ticket 0")))))

(deftest a-clone-without-accepted-trust-leaves-nothing
  (let [srv (server)
        r (replica srv "alice")
        dir (io/file (:root r) "sub")
        res (cli/run-argv ["clone" url (str dir) "--actor" "alice" "--key" (:key r)]
                          {:transport (network srv (:up r))})]
    (is (= 1 (:exit res)))
    (is (str/includes? (:err res) "--accept-trust"))
    (is (not (.exists dir)))))

(deftest a-write-is-submitted-and-a-refused-one-leaves-the-replica
  (let [srv (server)
        a (clone! (replica srv "alice"))
        [t1 t2] (:tickets srv)]
    (testing "a write reaches the server once the command returns"
      (let [res (run a "set" t1 "note=hello")]
        (is (zero? (:exit res)) (:err res))
        (is (empty? (replica/pending (:root a))))
        (is (= (event-ids (:root srv)) (event-ids (:root a))))))
    (testing "the server's write policy refuses alice; the event moves to .tik-refused/"
      (spit (io/file (:root srv) "write-policy.edn") "{:default :gated :actors {\"bob\" :open}}")
      (let [before (get (event-ids (:root a)) t2)
            res (run a "set" t2 "note=nope")]
        (is (str/includes? (:err res) "refused"))
        (is (= before (get (event-ids (:root a)) t2)) "the refused event left the replica's set")
        (is (empty? (replica/pending (:root a))))
        (let [out (:out (run a "outbox" "--edn"))
              o (read-string out)]
          (is (= [["5" ":policy/not-admitted"]]
                 (for [r (:refused o) :when (store/address? (:name r))] [(:step r) (:reason r)]))
              out)
          (is (= 1 (count (filter #(store/sidecar-target (:name %)) (:refused o))))
              "its signature follows it"))
        (is (= (get (event-ids (:root srv)) t2) (get (event-ids (:root a)) t2)))))))

(deftest a-verb-that-ends-through-exit-submits-what-it-wrote
  ;; tik submit, import --verify and the bridges end with exit! even on
  ;; success; the outbox must leave the replica all the same
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))
        p (let [{:keys [exit out err]} (run a "prepare" "set" t "outcome=shipped it" "--format" "json")]
            (is (zero? exit) err)
            (json/parse-string out))
        ev (get p "event-base64")
        bs (.decode (Base64/getDecoder) ^String ev)
        sig (.encodeToString (Base64/getEncoder)
                             ^bytes (:signature (es/signed (:key a) (get p "id") bs)))
        res (run a "submit" t ev sig "--as" "alice")]
    (is (zero? (:exit res)) (str (:out res) (:err res)))
    (is (empty? (replica/pending (:root a))) "the event and its signature left the outbox")
    (is (contains? (get (event-ids (:root srv)) t) (get p "id")))
    (is (= (sidecar-set (:root srv)) (sidecar-set (:root a))))))

(deftest a-replica-works-offline-and-submits-on-sync
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))]
    (reset! (:up a) false)
    (let [res (run a "set" t "note=offline")]
      (is (zero? (:exit res)) (:err res))
      (is (str/includes? (:err res) "outbox")))
    (is (= 2 (count (get (replica/pending (:root a)) t))) "the event and its signature")
    (testing "a stage verb refuses to run without a pull"
      (is (= 1 (:exit (run a "verify" t)))))
    (reset! (:up a) true)
    (let [res (run a "sync")]
      (is (zero? (:exit res)) (:err res)))
    (is (empty? (replica/pending (:root a))))
    (is (= (event-ids (:root srv)) (event-ids (:root a))))))

(deftest a-push-larger-than-one-submit-keeps-each-event-with-its-parents-and-signature
  ;; a submit carries at most submit-chunk entries; four stands in for
  ;; 1500, so twelve offline writes over two tickets span several submits
  ;; and a boundary falls between events, their parents and signatures
  (let [srv (server)
        a (clone! (replica srv "alice"))
        [t1 t2] (:tickets srv)
        before (reduce + (map count (vals (event-ids (:root srv)))))]
    (reset! (:up a) false)
    (doseq [i (range 6)
            t [t1 t2]]
      (is (zero? (:exit (run a "set" t (str "note=offline " i))))))
    (is (= 24 (reduce + (map count (vals (replica/pending (:root a)))))))
    (reset! (:up a) true)
    (let [res (with-redefs [remote/submit-chunk 4] (run a "sync"))]
      (is (zero? (:exit res)) (str (:out res) (:err res))))
    (is (not (.exists (replica/refused-dir (:root a)))) "nothing was refused")
    (is (= (+ before 12) (reduce + (map count (vals (event-ids (:root srv))))))
        "the server holds every offline write")
    (is (empty? (replica/pending (:root a))))
    (is (= (event-ids (:root srv)) (event-ids (:root a))))
    (is (= (sidecar-set (:root srv)) (sidecar-set (:root a))))))

(deftest a-changed-trust-input-stops-the-pull-until-accepted
  (let [srv (server)
        a (clone! (replica srv "alice"))
        eve (get-in srv [:keys "eve"])]
    (spit (io/file (:root srv) "actors")
          (str (h/composite-actors-line "alice" "rs-eve") "\n") :append true)
    (let [res (run a "sync")]
      (is (= 1 (:exit res)))
      (is (str/includes? (:err res) "tik remote trust --accept") (:err res)))
    (is (not (str/includes? (slurp (io/file (:root a) "actors")) (eve-key-text eve)))
        "the replica keeps its pinned actors")
    (is (= 3 (:exit (run a "remote" "trust"))))
    (is (zero? (:exit (run a "remote" "trust" "--accept"))))
    (is (zero? (:exit (run a "sync"))))))

(deftest accepting-the-served-trust-inputs-removes-the-ones-no-longer-served
  (let [srv (server)
        _ (spit (io/file (:root srv) "roles.edn") "{:reviewer #{\"alice\"}}")
        a (clone! (replica srv "alice"))
        held (io/file (:root a) "roles.edn")
        pins #(set (keys (:trust (read-string (slurp (io/file (:root a) "remote.edn"))))))]
    (is (.isFile held))
    (is (= #{"actors" "definitions.edn" "roles.edn"} (pins)))
    (io/delete-file (io/file (:root srv) "roles.edn"))
    (is (= 1 (:exit (run a "sync"))))
    (is (zero? (:exit (run a "remote" "trust" "--accept"))))
    (is (= #{"actors" "definitions.edn"} (pins)))
    (is (not (.exists held)) "a trust input the server dropped leaves the replica with the accept")
    (is (zero? (:exit (run a "sync"))))
    (testing "a trust input the replica holds without a pin is drift, and a pull removes it"
      (spit held "{:reviewer #{\"alice\"}}")
      (is (zero? (:exit (run a "sync"))))
      (is (not (.exists held))))))

(defn- misstating
  "A transport to `srv` whose v1/trust answers name the digests of
  `stated` (name → digest) in place of the ones of the bytes beside them,
  as a lying server or anything on an http path would."
  [srv stated]
  (fake/transport [[(constantly true)
                    (fn [hop]
                      (let [a (hop-answer ((:router srv) (ring-request hop)))]
                        (if (str/ends-with? (.getRawPath (URI. (:url hop))) "/v1/trust")
                          (let [msg (wire/decode (:body a))
                                lie (fn [in] (assoc in "digest" (get stated (get in "name") (get in "digest"))))]
                            (assoc a :body (wire/encode (update msg "inputs" #(mapv lie %)))))
                          a)))]]))

(defn- run-through
  "tik `argv` in the replica `r` as its actor, through `transport`."
  [{:keys [root actor key]} transport & argv]
  (binding [core/*root* root]
    (cli/run-argv (into (mapv str argv) ["--actor" actor "--key" key]) {:transport transport})))

(deftest a-trust-input-under-a-misstated-digest-is-refused
  (let [srv (server)
        a (clone! (replica srv "alice"))
        actors (io/file (:root a) "actors")
        pinned (:trust (remote/read-remote (:root a)))
        lying (misstating srv pinned)]
    (spit (io/file (:root srv) "actors")
          (str (h/composite-actors-line "alice" "rs-eve") "\n") :append true)
    (testing "a pull refuses actors served under the pinned digest of other bytes"
      (let [held (slurp actors)
            res (run-through a lying "sync")]
        (is (= 1 (:exit res)) (str (:out res) (:err res)))
        (is (str/includes? (:err res) "actors") (:err res))
        (is (= held (slurp actors)) "the replica keeps its pinned actors")))
    (testing "remote trust --accept pins nothing a lying server states"
      (let [held (slurp actors)]
        (is (= 1 (:exit (run-through a lying "remote" "trust" "--accept"))))
        (is (= held (slurp actors)))
        (is (= pinned (:trust (remote/read-remote (:root a)))))))
    (testing "a clone refuses an input whose stated digest is not that of its bytes"
      (let [b (replica srv "bob")
            res (binding [core/*root* nil]
                  (cli/run-argv ["clone" url (:root b) "--accept-trust" "--actor" "bob" "--key" (:key b)]
                                {:transport lying}))]
        (is (= 1 (:exit res)) (str (:out res) (:err res)))
        (is (not (.exists (io/file (:root b) "remote.edn"))))))))

(defn- login-page
  "A transport that answers every request 200 with an HTML page, as a
  reverse proxy's sign-in page or a captive portal does."
  []
  (fake/transport [[(constantly true)
                    (constantly {:status 200
                                 :headers {"content-type" "text/html; charset=utf-8"}
                                 :body "<html>login</html>"})]]))

(deftest an-answer-that-is-not-a-sync-message-is-refused-as-malformed
  (let [srv (server)
        a (clone! (replica srv "alice"))
        pinned (:trust (remote/read-remote (:root a)))
        actors (slurp (io/file (:root a) "actors"))
        ids (event-ids (:root a))]
    (testing "remote trust --accept pins nothing"
      (let [res (run-through a (login-page) "remote" "trust" "--accept")]
        (is (= 1 (:exit res)) (str (:out res) (:err res)))
        (is (str/includes? (:err res) "malformed") (:err res))
        (is (= pinned (:trust (remote/read-remote (:root a)))))
        (is (= actors (slurp (io/file (:root a) "actors"))))))
    (testing "a pull names a server that does not answer the sync API"
      (let [res (run-through a (login-page) "sync")]
        (is (= 1 (:exit res)) (str (:out res) (:err res)))
        (is (str/includes? (:err res) "malformed") (:err res))
        (is (not (str/includes? (:err res) "trust inputs differ")) (:err res))
        (is (= ids (event-ids (:root a))))))
    (testing "a submit answered by a sign-in page leaves the outbox as it was"
      (reset! (:up a) false)
      (is (zero? (:exit (run a "set" (first (:tickets srv)) "note=behind-a-proxy"))))
      (reset! (:up a) true)
      (let [pending (replica/pending (:root a))
            thrown (binding [core/*root* (:root a)]
                     (try (remote/push! {:actor "alice" :key (:key a)} (login-page))
                          (catch clojure.lang.ExceptionInfo e e)))]
        (is (= :remote/malformed (:reason (ex-data thrown))) (pr-str thrown))
        (is (= pending (replica/pending (:root a))))))
    (testing "the ex-info of the call names :remote/malformed"
      (let [c {:url url :origin url :actor "alice" :key (:key a) :transport (login-page)}]
        (is (= :remote/malformed (:reason (ex-data (try (remote/call c :get "v1/heads")
                                                        (catch clojure.lang.ExceptionInfo e e))))))))
    (testing "a refusal that is not a sync message still names its status"
      (let [c {:url url :origin url :actor "alice" :key (:key a)
               :transport (fake/transport [[(constantly true)
                                            (constantly {:status 502 :headers {"content-type" "text/html"}
                                                         :body "<html>bad gateway</html>"})]])}]
        (is (= [502 nil] (remote/call c :get "v1/heads")))))
    (is (zero? (:exit (run a "sync"))) "the replica pulls again once the server answers")))

(deftest a-server-that-takes-back-an-event-is-refused-as-a-rollback
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))]
    (is (zero? (:exit (run a "set" t "note=seen"))))
    ;; the server loses the event the replica has seen
    (let [s (fstore/file-store (:root srv))
          gone (first (remove (set (map :event/id (filter #(= :ticket/create (:event/type %)) (store/events s t))))
                              (map :event/id (store/events s t))))]
      (doseq [^java.io.File f (.listFiles (io/file (:root srv) "tickets" (str t) "events"))
              :when (str/starts-with? (.getName f) gone)]
        (.delete f)))
    (io/delete-file (io/file (:root a) ".tik-remote-state.edn"))
    (let [res (run a "sync")]
      (is (= 1 (:exit res)))
      (is (str/includes? (:err res) "no longer holds") (:err res)))))

;; ------------------------------------------------------------ writes in progress

(defn- pull-during-write
  "Pull the replica `r` from its server while a write of `event` through
  its replica store has landed in the file store and not yet returned,
  comparing every ticket's heads with the server's. Answers the pull's
  ex-info, or nil."
  [{:keys [root actor key up srv]} event]
  (let [inner (fstore/file-store root)
        landed (promise)
        release (promise)
        blocking (reify store/EventStore
                   (events [_ t] (store/events inner t))
                   (ticket-ids [_] (store/ticket-ids inner))
                   (has-event? [_ t id] (store/has-event? inner t id))
                   (event-bytes [_ t id] (store/event-bytes inner t id))
                   (put-sidecar! [_ t n b] (store/put-sidecar! inner t n b))
                   (sidecar-names [_ t] (store/sidecar-names inner t))
                   (read-sidecar [_ t n] (store/read-sidecar inner t n))
                   (append! [_ e]
                     (store/append! inner e)
                     (deliver landed true)
                     (deref release 10000 nil)
                     e))
        w (future (store/append! (replica/replica-store root blocking) event))]
    (try
      (is (deref landed 10000 false) "the write landed in the file store")
      (io/delete-file (io/file root ".tik-remote-state.edn") true)
      (io/delete-file (io/file root ".tik-remote-heads.edn") true)
      (binding [core/*root* root]
        (try (remote/pull! {:actor actor :key key} (network srv up))
             nil
             (catch clojure.lang.ExceptionInfo e e)))
      (finally
        (deliver release true)
        @w))))

(deftest a-pull-beside-a-write-in-progress-takes-it-for-the-replicas-own
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))
        n (random-uuid)
        inner (fstore/file-store (:root a))
        e1 (event/assert-fact {:ticket t :actor "alice" :at (Instant/now)
                               :parents (dag/heads (store/events inner t))
                               :path [:note] :value "in progress"})
        e2 (event/create-ticket {:ticket n :actor "alice" :at (Instant/now)
                                 :title "in progress" :process :track})]
    (testing "an event of a ticket the server holds"
      (let [ex (pull-during-write a e1)]
        (is (nil? ex) (some-> ex ex-message))
        (is (contains? (get (replica/pending (:root a)) t) (:event/id e1)))))
    (testing "the first event of a ticket the server does not list"
      (let [ex (pull-during-write a e2)]
        (is (nil? ex) (some-> ex ex-message))
        (is (contains? (get (replica/pending (:root a)) n) (:event/id e2)))))
    (testing "both reach the server, signed, with the next sync"
      (let [s (replica/replica-store (:root a) inner)
            k (:key a)]
        (doseq [{:event/keys [ticket id]} [e1 e2]]
          (let [{:keys [name signature]} (es/signed k id (store/event-bytes inner ticket id))]
            (store/put-sidecar! s ticket name signature))))
      (let [res (run a "sync")] (is (zero? (:exit res)) (str (:out res) (:err res))))
      (is (empty? (replica/pending (:root a))))
      (is (= (event-ids (:root a)) (event-ids (:root srv)))))))

(deftest an-outbox-entry-without-its-bytes-is-dropped-once-its-write-window-passed
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))
        absent (str "sha256-" (str/join (repeat 64 "a")))
        entry (io/file (replica/outbox-dir (:root a)) (str t) absent)]
    (replica/mark! (:root a) t absent)
    (testing "a younger entry is a write in progress, and a push keeps it"
      (is (zero? (:exit (run a "sync"))))
      (is (= #{absent} (get (replica/pending (:root a)) t))))
    (testing "an older one names a write that never landed, and a push drops it"
      (.setLastModified entry (- (System/currentTimeMillis) replica/write-window-ms 1000))
      (is (zero? (:exit (run a "sync"))))
      (is (empty? (replica/pending (:root a)))))))

(deftest an-event-whose-parent-is-a-write-in-progress-waits-with-it
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))
        ids #(set (filter store/address? (get (replica/pending (:root a)) t)))]
    (reset! (:up a) false)
    (is (zero? (:exit (run a "set" t "note=first"))))
    (let [first-id (first (ids))
          f (io/file (:root a) "tickets" (str t) "events" (str first-id ".edn"))
          aside (io/file (str f ".aside"))]
      (is (zero? (:exit (run a "set" t "note=second"))))
      (is (.renameTo f aside))
      (reset! (:up a) true)
      (testing "the child and every signature stay in the outbox, and nothing is refused"
        (is (zero? (:exit (run a "sync"))))
        (is (= 4 (count (get (replica/pending (:root a)) t))))
        (is (not (.exists (replica/refused-dir (:root a))))))
      (testing "once the parent's bytes land, both reach the server"
        (is (.renameTo aside f))
        (is (zero? (:exit (run a "sync"))))
        (is (empty? (replica/pending (:root a))))
        (is (not (.exists (replica/refused-dir (:root a)))))
        (is (= (event-ids (:root srv)) (event-ids (:root a))))
        (is (= (sidecar-set (:root srv)) (sidecar-set (:root a))))))))

(deftest a-push-beside-a-write-in-progress-waits-for-its-signature
  ;; a push from another process of the same replica runs while a write
  ;; is between storing its event and storing that event's signature
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))
        sign-bytes es/sign-bytes
        synced (atom nil)]
    (with-redefs [es/sign-bytes
                  (fn [& args]
                    (when (compare-and-set! synced nil :running)
                      (reset! synced (run a "sync")))
                    (apply sign-bytes args))]
      (let [res (run a "set" t "note=signed")]
        (is (zero? (:exit res)) (str (:out res) (:err res)))))
    (is (zero? (:exit @synced)) (str (:out @synced) (:err @synced)))
    (is (not (.exists (replica/refused-dir (:root a)))) "nothing was refused")
    (is (empty? (replica/pending (:root a))))
    (is (= (event-ids (:root srv)) (event-ids (:root a))))
    (is (= (sidecar-set (:root srv)) (sidecar-set (:root a))))))

(deftest a-batch-review-pushes-its-delegation-before-the-events-it-names
  ;; the server admits an event without a signature only once it holds the
  ;; delegation that names it, and the registry's id sorts after the
  ;; tickets', so only the push order carries the batch
  (let [srv (server)
        registry #uuid "ffffffff-ffff-4fff-bfff-ffffffffffff"
        _ (h/seed-ticket! (:store srv) {:ticket registry :at (Instant/parse "2026-12-01T00:00:00Z")
                                        :title "registry" :process :identity-registry})
        a (clone! (replica srv "alice"))
        s (fstore/file-store (:root a))]
    (reset! (:up a) false)
    (binding [core/*root* (:root a)]
      (review/approve-batch! (core/the-store)
                             (vec (for [t (:tickets srv)]
                                    {:id t :heads (dag/heads (store/events s t))
                                     :steps [[[:outcome] "shipped"] [[:note] "seen"]]}))
                             {:actor "alice" :key (:key a) :registry (str registry)}))
    (is (= 5 (count (filter store/address? (mapcat val (replica/pending (:root a)))))))
    (reset! (:up a) true)
    (let [res (run a "sync")]
      (is (zero? (:exit res)) (str (:out res) (:err res))))
    (is (not (.exists (replica/refused-dir (:root a)))) "nothing was refused")
    (is (empty? (replica/pending (:root a))))
    (is (= (event-ids (:root srv)) (event-ids (:root a))))
    (credit/forget!)
    (testing "the server credits every event of the batch"
      (doseq [t (:tickets srv)
              :let [evs (store/events (:store srv) t)
                    {:keys [via]} (binding [core/*root* (:root srv)]
                                    (core/credit-ticket (:store srv) t evs))]]
        (is (= 2 (count (filter #{:manifest} (vals via)))) (pr-str via))))))

(deftest a-push-that-empties-a-tickets-outbox-leaves-a-concurrent-mark-its-directory
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))
        dummy (str "sha256-" (str/join (repeat 64 "b")))
        d (io/file (replica/outbox-dir (:root a)) (str t))
        atomic-write! bfs/atomic-write!
        hooked (atom false)]
    (replica/mark! (:root a) t dummy)
    (with-redefs [bfs/atomic-write!
                  (fn [path & args]
                    ;; another process's push clears the ticket's last entry
                    ;; between this mark!'s mkdirs and its write
                    (when (and (= (str d) (str (.getParentFile (io/file (str path)))))
                               (compare-and-set! hooked false true))
                      (replica/unmark! (:root a) t dummy))
                    (apply atomic-write! path args))]
      (let [res (run a "set" t "note=marked")]
        (is (zero? (:exit res)) (str (:out res) (:err res)))))
    (is @hooked)
    (is (zero? (:exit (run a "sync"))))
    (is (empty? (replica/pending (:root a))))
    (is (= (event-ids (:root srv)) (event-ids (:root a))))))

;; ------------------------------------------------------------ convergence

(def ^:private op
  (gen/one-of
   [(gen/tuple (gen/return :write) (gen/elements [:a :b]) (gen/elements [0 1])
               (gen/elements ["note" "owner" "sev"]) (gen/elements ["x" "y" "z"]))
    (gen/tuple (gen/return :net) (gen/elements [:a :b]) gen/boolean)
    (gen/tuple (gen/return :new) (gen/elements [:a :b]))
    (gen/tuple (gen/return :sync) (gen/elements [:a :b]))]))

(defn- converges?
  "Run `ops` against a fresh server and two replicas, then sync both
  online; true when the replicas and the server hold one event set and
  one sidecar set, and nothing is pending or refused. Every write and
  every creation must succeed, online or not, or the run fails."
  [ops]
  (let [srv (server)
        rs {:a (clone! (replica srv "alice")) :b (clone! (replica srv "bob"))}
        wrote (atom true)
        ok! (fn [res] (when-not (zero? (:exit res)) (reset! wrote false)) res)]
    (doseq [[kind who x y z] ops
            :let [r (rs who)]]
      (case kind
        :write (ok! (run r "set" (nth (:tickets srv) x) (str y "=" z)))
        :new (ok! (run r "new" "track" "--title" (str "made by " (:actor r))))
        :net (reset! (:up r) x)
        :sync (run r "sync")))
    (doseq [r (vals rs)] (reset! (:up r) true))
    (doseq [who [:a :b :a]] (run (rs who) "sync"))
    (let [roots (map :root (cons srv (vals rs)))]
      (and @wrote
           (apply = (map event-ids roots))
           (apply = (map sidecar-set roots))
           (every? #(empty? (replica/pending (:root %))) (vals rs))
           (every? #(not (.exists (replica/refused-dir (:root %)))) (vals rs))))))

(deftest replicas-that-write-while-disconnected-converge
  ;; the coordination-free law over the network (ADR 0021): two replicas
  ;; that write while apart, each against the heads it holds, reach one
  ;; event set once both have synced; no lock, no leader, no order
  (let [r (tc/quick-check 8 (prop/for-all [ops (gen/vector op 1 12)] (converges? ops)) :seed 50)]
    (is (:pass? r) (pr-str (select-keys r [:shrunk :seed])))))

(deftest concurrent-writes-leave-two-heads-and-converge
  (let [srv (server)
        a (clone! (replica srv "alice"))
        b (clone! (replica srv "bob"))
        t (first (:tickets srv))]
    (reset! (:up a) false)
    (reset! (:up b) false)
    (run a "set" t "note=from-a")
    (run b "set" t "note=from-b")
    (reset! (:up a) true)
    (reset! (:up b) true)
    (doseq [r [a b a]] (is (zero? (:exit (run r "sync")))))
    (is (= (event-ids (:root srv)) (event-ids (:root a)) (event-ids (:root b))))
    (is (= 2 (count (dag/heads (store/events (fstore/file-store (:root a)) t))))
        "both writes stand, as two heads; derivation decides what they mean")))

(deftest a-replica-mints-under-a-definition-the-server-published
  ;; a store that pins only what somebody else published (ADR 0054), as
  ;; metio's does: the definition, its publishing signature and the pin
  ;; policy all reach the replica, which then mints offline
  (let [srv (server)
        srv-key (:publisher srv)]
    (spit (io/file (:root srv) "definitions.edn") "{:pin :published-by-another}\n")
    (let [res (binding [core/*root* (:root srv)]
                (cli/run-argv ["process" "sign" "track" "--key" srv-key "--actor" "srv"]))]
      (is (zero? (:exit res)) (:err res)))
    (let [a (clone! (replica srv "alice"))]
      (is (.isFile (io/file (:root a) "processes" "track.edn")))
      (reset! (:up a) false)
      (let [res (run a "new" "track" "--title" "minted offline")]
        (is (zero? (:exit res)) (:err res)))
      (reset! (:up a) true)
      (is (zero? (:exit (run a "sync"))))
      (is (= (event-ids (:root srv)) (event-ids (:root a))))
      (is (= 3 (count (event-ids (:root srv))))))))

(deftest a-url-root-names-a-replica-directory-per-server-and-store
  (testing "a URL in TIK_ROOT"
    (is (replica/url-root? "https://tik.example.org/s/metio"))
    (is (not (replica/url-root? "/home/me/store")))
    (is (re-find #"/tik/remotes/tik\.example\.org/metio-[0-9a-f]{16}$" (replica/url-replica-dir "https://tik.example.org/s/metio")))
    (is (re-find #"/tik/remotes/127\.0\.0\.1_7777/_-[0-9a-f]{16}$" (replica/url-replica-dir "http://127.0.0.1:7777")))
    (is (re-find #"/tik/remotes/h/a\.\.b-[0-9a-f]{16}$" (replica/url-replica-dir "https://h/s/a..b")))
    (testing "no store name climbs out of the remotes directory"
      (is (re-find #"/tik/remotes/h/_-[0-9a-f]{16}$" (replica/url-replica-dir "https://h/s/..")))
      (is (re-find #"/tik/remotes/h/_-[0-9a-f]{16}$" (replica/url-replica-dir "https://h/s/%2e%2e")))))
  (testing "every part of the URL that names another store names another directory"
    (doseq [[a b] [["http://h/s/a" "https://h/s/a"]
                   ["https://h/team-a/s/x" "https://h/team-b/s/x"]
                   ["https://h/s/x" "https://h/prefix/s/x"]
                   ["https://h/s/x" "https://h:8443/s/x"]
                   ["https://h/s/a_b" "https://h/s/a%20b"]]]
      (is (not= (replica/url-replica-dir a) (replica/url-replica-dir b)) (str a " and " b))))
  (testing "spellings of one URL share a directory"
    (doseq [[a b] [["https://h/s/x" "https://h/s/x/"]
                   ["https://h/s/x" "HTTPS://H/s/x"]
                   ["https://h/s/x" "https://h:443/s/x"]
                   ["http://h/s/x" "http://h:80/s/x"]]]
      (is (= (replica/url-replica-dir a) (replica/url-replica-dir b)) (str a " and " b)))))

(defn- blob-set
  "Every blob hash the file store at `root` holds, by ticket."
  [root]
  (let [s (fstore/file-store root)]
    (into {} (for [t (store/ticket-ids s)] [t (set (store/blob-hashes s t))]))))

(deftest comments-and-attachments-reach-the-server-with-their-blobs
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))
        f (io/file (:root a) "repro.txt")]
    (spit f "steps to reproduce")
    (testing "online, the command submits the blob with the event that names it"
      (is (zero? (:exit (run a "comment" t "hello"))))
      (is (zero? (:exit (run a "attach" t (str f)))))
      (is (empty? (replica/pending (:root a))))
      (is (= 2 (count (get (blob-set (:root a)) t))))
      (is (= (blob-set (:root a)) (blob-set (:root srv)))))))

(deftest a-ticket-minted-and-commented-offline-reaches-the-server-with-its-blobs
  ;; the server takes a blob only for a ticket it holds, so the events
  ;; that create the ticket have to arrive before its blobs
  (let [srv (server)
        srv-key (:publisher srv)]
    (spit (io/file (:root srv) "definitions.edn") "{:pin :published-by-another}\n")
    (is (zero? (:exit (binding [core/*root* (:root srv)]
                        (cli/run-argv ["process" "sign" "track" "--key" srv-key "--actor" "srv"])))))
    (let [a (clone! (replica srv "alice"))]
      (reset! (:up a) false)
      (let [res (run a "new" "track" "--title" "minted offline")]
        (is (zero? (:exit res)) (:err res)))
      (let [t (first (remove (set (:tickets srv)) (keys (event-ids (:root a)))))]
        (is (zero? (:exit (run a "comment" t "hello")))))
      (reset! (:up a) true)
      (let [res (run a "sync")]
        (is (zero? (:exit res)) (:err res)))
      (is (empty? (replica/pending (:root a))))
      (is (= (event-ids (:root srv)) (event-ids (:root a))))
      (is (= 1 (count (mapcat val (blob-set (:root a))))))
      (is (= (blob-set (:root a)) (blob-set (:root srv)))))))

(deftest a-blob-of-a-ticket-the-server-refused-leaves-the-outbox
  (let [srv (server)
        srv-key (:publisher srv)]
    (spit (io/file (:root srv) "definitions.edn") "{:pin :published-by-another}\n")
    (is (zero? (:exit (binding [core/*root* (:root srv)]
                        (cli/run-argv ["process" "sign" "track" "--key" srv-key "--actor" "srv"])))))
    (let [a (clone! (replica srv "alice"))
          before (set (store/ticket-ids (fstore/file-store (:root a))))]
      (spit (io/file (:root srv) "write-policy.edn") "{:default :gated :actors {\"bob\" :open}}")
      (reset! (:up a) false)
      (is (zero? (:exit (run a "new" "track" "--title" "refused later"))))
      (let [t (first (remove (set (:tickets srv)) (keys (event-ids (:root a)))))]
        (is (zero? (:exit (run a "comment" t "hello"))))
        (let [h (first (get (blob-set (:root a)) t))]
          (reset! (:up a) true)
          (run a "sync")
          (is (empty? (replica/pending (:root a))) "nothing is left that the server would take")
          (is (not (contains? (event-ids (:root srv)) t)))
          (testing "the refused ticket leaves the replica with its blob"
            (is (= before (set (store/ticket-ids (fstore/file-store (:root a))))))
            (is (not (.exists (io/file (:root a) "tickets" (str t)))))
            (is (not (str/includes? (:out (run a "ls")) (str t))))
            (is (.isFile (io/file (replica/refused-dir (:root a)) (str t) "blobs" h))
                "the blob is kept in .tik-refused/ beside the events")))
        (let [res (run a "sync")]
          (is (zero? (:exit res)) (:err res)))))))

;; ------------------------------------------------------------ a store named in the registry

(deftest a-registry-entry-by-url-opens-the-store-through-its-replica
  (let [srv (server)
        t (first (:tickets srv))
        cfg (h/temp-dir! "tik-registry")
        registry-of (fn [actor]
                      (let [f (io/file cfg (str actor ".edn"))]
                        (spit f (pr-str {:stores {:hosted {:url url :org "o" :actor actor
                                                           :key (get-in srv [:keys actor])}}}))
                        (str f)))
        up (atom true)
        tik (fn [& argv]
              (binding [core/*root* nil]
                (cli/run-argv (into ["--store" "hosted"] (map str) argv) {:transport (network srv up)})))]
    (testing "an entry whose actor the server does not grant clones nothing"
      (with-redefs [registry/path (constantly (registry-of "eve"))
                    paths/state-home (constantly (str (h/temp-dir! "tik-state")))]
        (let [res (tik "ls")]
          (is (= 1 (:exit res)) (str (:out res) (:err res)))
          (is (not (.exists (io/file (replica/url-replica-dir url))))))))
    (with-redefs [registry/path (constantly (registry-of "bob"))
                  paths/state-home (constantly (str (h/temp-dir! "tik-state")))]
      (let [dir (replica/url-replica-dir url)]
        (testing "the entry resolves to the replica directory a URL in TIK_ROOT stands for"
          (is (= dir (:root (registry/lookup (registry/read-registry) "hosted")))))
        (testing "the first use clones the store into it"
          (let [res (tik "ls")]
            (is (zero? (:exit res)) (str (:out res) (:err res)))
            (is (.isFile (io/file dir "remote.edn")))
            (is (= (event-ids (:root srv)) (event-ids dir)))))
        (testing "the entry's actor and key sign what the replica writes and submits"
          (let [res (tik "set" t "note=from-the-registry")]
            (is (zero? (:exit res)) (:err res)))
          (is (empty? (replica/pending dir)))
          (is (= (event-ids (:root srv)) (event-ids dir)))
          (let [out (:out (binding [core/*root* (:root srv)] (cli/run-argv ["status" (str t)])))]
            (is (re-find #"\[:note\] = :from-the-registry \(by bob\)" out) out)))
        (testing "store which names the entry inside its replica"
          (is (= "hosted\n" (:out (tik "store" "which")))))))))

(deftest a-replica-refuses-a-url-other-than-the-one-it-cloned
  (let [srv (server)
        other "http://127.0.0.1:7777/team-b/s/t"
        cfg (h/temp-dir! "tik-registry")
        reg (io/file cfg "bob.edn")
        _ (spit reg (pr-str {:stores {:hosted {:url url :org "o" :actor "bob"
                                               :key (get-in srv [:keys "bob"])}}}))
        tik (fn [env & argv]
              (with-redefs [context/env (fn [n] (get env n))]
                (binding [core/*root* nil]
                  (cli/run-argv (into [] (map str) argv) {:transport (network srv (atom true))}))))]
    (with-redefs [registry/path (constantly (str reg))
                  paths/state-home (constantly (str (h/temp-dir! "tik-state")))]
      (let [dir (replica/url-replica-dir url)
            planted (pr-str {:url other :freshness "PT2S"})]
        (io/make-parents (io/file dir "remote.edn"))
        (spit (io/file dir "remote.edn") planted)
        (doseq [[how env] [["a URL in TIK_ROOT" {"TIK_ROOT" url}]
                           ["a registry entry by URL" {"TIK_STORE" "hosted"}]]]
          (testing how
            (let [res (tik env "ls")]
              (is (= 1 (:exit res)) (str (:out res) (:err res)))
              (is (str/includes? (:err res) other) (:err res))
              (is (= planted (slurp (io/file dir "remote.edn"))) "the replica keeps its URL")
              (is (not (.exists (io/file dir "tickets"))) "nothing was pulled into it"))))))))

(defn- bundle-with-blob!
  "A directory bundle holding ticket `t`'s events as replica `r` holds
  them, plus `bytes` as a blob of `t` named `name`."
  [r t name ^bytes bytes]
  (let [dir (h/temp-dir! "tik-bundle")
        src (io/file (:root r) "tickets" (str t) "events")
        dest (io/file dir "tickets" (str t) "events")]
    (.mkdirs dest)
    (doseq [^java.io.File f (.listFiles src)]
      (io/copy f (io/file dest (.getName f))))
    (let [b (io/file dir "tickets" (str t) "blobs" name)]
      (io/make-parents b)
      (io/copy bytes b))
    (str dir)))

(deftest an-imported-blob-reaches-the-server-on-sync
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))
        bytes (.getBytes "hello blob\n" "UTF-8")
        hash (canonical/address-of-bytes bytes)
        bundle (bundle-with-blob! a t hash bytes)]
    (reset! (:up a) false)
    (let [res (run a "import" bundle)]
      (is (zero? (:exit res)) (str (:out res) (:err res))))
    (is (contains? (get (blob-set (:root a)) t) hash))
    (is (= {t #{(str "blob." hash)}} (replica/pending (:root a)))
        "the outbox names the imported blob")
    (reset! (:up a) true)
    (let [res (run a "sync")]
      (is (zero? (:exit res)) (:err res)))
    (is (empty? (replica/pending (:root a))))
    (is (contains? (get (blob-set (:root srv)) t) hash))))

(deftest an-imported-blob-that-does-not-hash-to-its-name-imports-nothing
  (let [srv (server)
        a (clone! (replica srv "alice"))
        t (first (:tickets srv))
        bytes (.getBytes "hello blob\n" "UTF-8")
        wrong (canonical/address-of-bytes (.getBytes "other" "UTF-8"))
        bundle (bundle-with-blob! a t wrong bytes)
        res (run a "import" bundle)]
    (is (= 1 (:exit res)) (str (:out res) (:err res)))
    (is (str/includes? (:err res) "does not hash to its name"))
    (is (empty? (get (blob-set (:root a)) t)))
    (is (empty? (replica/pending (:root a))))))

;; ------------------------------------------------------------ an inadmissible ticket

(deftest a-ticket-the-replica-does-not-admit-is-isolated-and-the-rest-keeps-syncing
  (let [srv (server)
        a (clone! (replica srv "alice"))
        [t1 t2] (:tickets srv)
        s (:store srv)
        create-of (fn [t] (first (filter #(= :ticket/create (:event/type %)) (store/events s t))))
        second-root (event/create-ticket {:ticket t1 :actor "bob" :at (Instant/parse "2026-12-05T00:00:00Z")
                                          :title "a second root" :process :track})
        child (event/assert-fact {:ticket t1 :actor "bob" :at (Instant/parse "2026-12-05T00:01:00Z")
                                  :parents #{(:event/id second-root)} :path [:note] :value "on it"})
        good-1 (event/assert-fact {:ticket t1 :actor "bob" :at (Instant/parse "2026-12-05T00:02:00Z")
                                   :parents #{(:event/id (create-of t1))} :path [:note] :value "kept"})
        good-2 (event/assert-fact {:ticket t2 :actor "bob" :at (Instant/parse "2026-12-05T00:03:00Z")
                                   :parents #{(:event/id (create-of t2))} :path [:note] :value "synced"})
        state #(read-string (slurp (io/file (:root a) ".tik-remote-state.edn")))]
    ;; what a server path that skipped admission stored
    (doseq [e [second-root child good-1 good-2]] (store/append! s e))
    (let [res (run a "sync")]
      (is (zero? (:exit res)) (:err res))
      (is (str/includes? (:err res) (str "ticket " t1 " is isolated")) (:err res))
      (is (contains? (get (event-ids (:root a)) t2) (:event/id good-2)) "every other ticket syncs")
      (is (contains? (get (event-ids (:root a)) t1) (:event/id good-1)) "what passed of the ticket is kept")
      (is (not-any? (get (event-ids (:root a)) t1) [(:event/id second-root) (:event/id child)]))
      (is (= #{(str t1)} (set (keys (:isolated (state))))))
      (is (= #{:parents/second-root :parents/refused}
             (set (map :reason (get-in (state) [:isolated (str t1) :refused])))))
      (is (some? (:cursor (state))) "the cursor advances"))
    (testing "the next pull asks for the ticket again and still isolates it"
      (let [res (run a "sync")]
        (is (zero? (:exit res)))
        (is (str/includes? (:err res) "is isolated"))))
    (testing "once the server's maintainer quarantined the second root, the ticket syncs again"
      (store/quarantine! s t1 [(:event/id second-root) (:event/id child)])
      (let [res (run a "sync")]
        (is (zero? (:exit res)) (:err res))
        (is (not (str/includes? (:err res) "isolated")))
        (is (nil? (:isolated (state))))
        (is (= (event-ids (:root srv)) (event-ids (:root a))))))))

(deftest a-replica-pulls-classical-signatures-actors-no-longer-verifies
  (let [srv (server)
        root (:root srv)
        [t1 t2] (:tickets srv)
        actors (io/file root "actors")
        composite-only (str (slurp actors)
                            (h/composite-actors-line "seb" "rs-seb") "\n"
                            (h/composite-actors-line "w" "rs-anchor" ["tik-anchor" "tik-witness"]) "\n")
        ssh-key (str (io/file (h/temp-dir! "tik-remote-ssh") "seb"))
        fpr (sign/fingerprint (h/keygen! ssh-key))
        create (fn [t] (:event/id (first (store/events (:store srv) t))))
        bytes-of (fn [t] (store/event-bytes (:store srv) t (create t)))]
    (doseq [t [t1 t2]]
      (doseq [^java.io.File f (.listFiles (h/events-dir root t))
              :when (str/includes? (.getName f) ".csig.")]
        (io/delete-file f))
      (io/copy (sign/sign-bytes ssh-key (bytes-of t))
               (io/file (h/events-dir root t) (str (create t) ".sig." fpr))))
    ;; the second ticket keeps a composite signature, so the anchor leaves it out
    (let [{:keys [name signature]} (es/signed (:file (h/composite-key! "rs-seb")) (create t2) (bytes-of t2))]
      (store/put-sidecar! (:store srv) t2 name signature))
    (spit actors (str composite-only (sign/allowed-signers-line "seb" (sign/pubkey ssh-key)) "\n"))
    (let [r (binding [core/*root* root]
              (cli/run-argv ["migrate" "composite" "--actor" "w"
                             "--key" (str (:file (h/composite-key! "rs-anchor")))]))]
      (is (zero? (:exit r)) (str (:out r) (:err r))))
    (spit actors composite-only)
    (let [a (clone! (replica srv "alice"))
          res (run a "sync")]
      (is (zero? (:exit res)) (:err res))
      (is (not (str/includes? (:err res) "isolated")) (:err res))
      (is (= (event-ids root) (event-ids (:root a))))
      (is (= (sidecar-set root) (sidecar-set (:root a))))
      (doseq [t [t1 t2]]
        (is (some #(str/includes? % ".sig.") (get (sidecar-set (:root a)) t)))))))

;; ------------------------------------------------------------ the role register

(deftest a-register-created-in-a-replica-reaches-the-server-and-is-taken-into-use
  (let [{:keys [root keys claude] :as fx} (rf/store!)
        srv {:root root :keys {"seb" (first keys) "claude" claude}
             :router (serve/store-router {:host "127.0.0.1" :port 7777
                                          :stores {"t" {:ctx {:name "t" :root root :actor "seb"}
                                                        :origin url :board? false}}})}
        seb (clone! (replica srv "seb"))
        agent (clone! (replica srv "claude"))
        stores (io/file (h/temp-dir! "tik-register-stores") "stores.edn")
        entry {:stores {:t {:root (:root seb) :org "metio" :actor "seb"}}}
        as-seb (fn [& argv]
                 (with-redefs [registry/path (constantly (str stores))]
                   (rf/with-touch
                     #(binding [core/*root* (:root seb)]
                        (cli/run-argv (into (mapv str argv) ["--actor" "seb"])
                                      {:transport (network srv (:up seb))})))))
        roles-from #(:out (apply run % ["roles"]))
        ok (fn [r] (is (zero? (:exit r)) (str (:out r) (:err r))) r)]
    (spit stores (pr-str entry))
    (let [out (:out (ok (apply as-seb (rf/init-args fx))))
          id (second (re-find #"writes ([0-9a-f-]{36}) into the file role-register" out))
          server-store (fstore/file-store root)]
      (is (some? id) out)
      (ok (as-seb "sync" "--key" (first keys)))
      (testing "the server holds every event and signature of the register"
        (is (= (get (event-ids (:root seb)) (parse-uuid id)) (get (event-ids root) (parse-uuid id))))
        (is (= (get (sidecar-set (:root seb)) (parse-uuid id)) (get (sidecar-set root) (parse-uuid id)))))
      (testing "roles.edn governs until the operator takes the register into use"
        (is (not (.exists (membership/pointer-file root))))
        (is (str/includes? (roles-from agent) "roles.edn")))
      (testing "the operator's three steps"
        (spit (membership/pointer-file root) (str id "\n"))
        (io/delete-file (io/file root "roles.edn"))
        (reset! membership/answers {})
        (is (= :register (:source (membership/resolve server-store {:root root :cache? false})))))
      (testing "a replica stops at the changed trust inputs until it accepts them"
        (is (not (zero? (:exit (run agent "sync")))))
        (ok (run agent "remote" "trust" "--accept"))
        (ok (run agent "sync"))
        (is (str/includes? (roles-from agent) (str "the role register " id))))
      (testing "an edit in a replica takes effect on the server"
        (ok (as-seb "remote" "trust" "--accept" "--key" (first keys)))
        (ok (as-seb "sync" "--key" (first keys)))
        (ok (as-seb "register" "pin"))
        (ok (as-seb "roles" "remove" "worker" "claude" "--key" (first keys) "--touch-key" (first (:touch fx))))
        (ok (as-seb "sync" "--key" (first keys)))
        (reset! membership/answers {})
        (is (= [] (get-in (membership/resolve server-store {:root root :cache? false})
                          [:register :roles :worker :members])))))))
