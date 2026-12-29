;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.prepare-test
  "prepare for every write verb and PUT definitions/<hash> (ADR 0062
  sections 3 and 8): the server composes what the local verb would
  append, the client refuses to sign bytes that are not its intent, and
  a definition is stored only with a publishing signature that verifies."
  (:require [clojure.java.io :as io]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.compose :as compose]
            [tik.event-signature :as event-signature]
            [tik.harness :as h]
            [tik.mcp-auth :as auth]
            [tik.object-signature :as object-signature]
            [tik.prepare :as prepare]
            [tik.process :as process]
            [tik.serve :as serve]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.sync-wire :as wire])
  (:import (java.io InputStream)
           (java.time Duration Instant)))

(def ^:private url "http://127.0.0.1:7777/s/t")

(defn- server
  "Store t of a multi-store router with the support-request definition,
  alice's composite key granted tik-event and tik-process, and one
  ticket alice minted through the CLI."
  []
  (let [{:keys [root]} (h/temp-store!)
        key (str (:file (h/composite-key! "prep-alice")))]
    (spit (io/file root "actors")
          (str (h/composite-actors-line "alice" "prep-alice" ["tik-event" "tik-process"]) "\n"))
    (h/signs-no-definitions! root)
    (io/copy (io/file "processes/support-request.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "support-request.edn"))
    (let [srv {:root (str root) :key key
               :router (serve/store-router {:host "127.0.0.1" :port 7777
                                            :stores {"t" {:ctx {:name "t" :root (str root) :actor "alice"}
                                                          :origin url :board? false}}})}
          out (binding [core/*root* (str root)]
                (cli/run-argv ["new" "support-request" "--no-repo" "--title" "prep"
                               "--actor" "alice" "--key" key]))]
      (assoc srv :ticket (parse-uuid (first (str/split-lines (:out out))))))))

(defn- store-of [srv] (fstore/file-store (:root srv)))

(defn- call
  "`method` `path` below the store's v1/ as `actor` (nil: no assertion)
  with the message `msg`: the status and the decoded body."
  [srv actor method path msg]
  (let [r ((:router srv) {:request-method method :uri (str "/s/t/v1/" path)
                          :headers (cond-> {"host" "127.0.0.1:7777" "content-type" wire/content-type}
                                     actor (assoc "authorization"
                                                  (auth/mint {:key (:key srv) :actor actor :origin url
                                                              :now (Instant/now) :ttl (Duration/ofMinutes 5)})))
                          :body (java.io.ByteArrayInputStream. (wire/encode msg))})
        b (:body r)
        bs (if (instance? InputStream b) (.readAllBytes ^InputStream b) (byte-array 0))]
    {:status (:status r) :body (try (wire/decode bs) (catch clojure.lang.ExceptionInfo _ (String. bs "UTF-8")))}))

(defn- prepare! [srv intent]
  (call srv "alice" :post "prepare" {"intent" (canonical/emit intent)}))

(defn- cli! [srv & argv]
  (let [r (binding [core/*root* (:root srv)]
            (cli/run-argv (into (vec argv) ["--actor" "alice" "--key" (:key srv)])))]
    (is (zero? (:exit r)) (str argv " " (:err r)))
    r))

(defn- hash-of-definition []
  (process/process-hash (canonical/parse (slurp "processes/support-request.edn"))))

;; ------------------------------------------------------------ the server

(deftest prepare-needs-an-assertion
  (let [srv (server)]
    (is (= 401 (:status (call srv nil :post "prepare" {"intent" "{}"}))))
    (is (= 401 (:status (call srv nil :put (str "definitions/" (hash-of-definition)) {}))))))

(deftest prepare-composes-and-writes-nothing
  (let [srv (server)
        s (store-of srv)
        before (set (map :event/id (store/events s (:ticket srv))))
        {:keys [status body]} (prepare! srv {:verb :set :ticket (:ticket srv) :path [:note] :raw "hello"})
        ev (canonical/parse (String. ^bytes (get body "event") "UTF-8"))]
    (is (= 200 status) (pr-str body))
    (is (= "alice" (:event/actor ev)) "the actor the connection proved")
    (is (= (canonical/address-of-bytes (get body "event")) (get body "id")))
    (is (= before (:event/parents ev)) "the ticket's heads on the server")
    (is (= before (set (map :event/id (store/events s (:ticket srv))))) "nothing was stored")))

(deftest prepare-refuses-what-no-write-composes
  (let [srv (server)
        t (:ticket srv)
        status #(:status (prepare! srv %))]
    (is (= 400 (:status (call srv "alice" :post "prepare" {"intent" "{:verb"}))))
    (is (= 400 (status {:verb :frobnicate :ticket t})))
    (is (= 404 (status {:verb :set :ticket (random-uuid) :path [:note] :raw "x"})))
    (is (= 409 (status {:verb :attach :ticket t :path "repro/x" :hash (canonical/address-of-bytes (.getBytes "x"))}))
        "a blob is put before the event naming it")
    (is (= 409 (status {:verb :comment :ticket t :text "no blob yet"})))
    (is (= 409 (status {:verb :new :ticket t :process :support-request :process-hash (hash-of-definition) :title "x"})))
    (is (= 404 (status {:verb :new :ticket (random-uuid) :process :support-request
                        :process-hash (canonical/address-of-bytes (.getBytes "nothing")) :title "x"})))
    (is (= 403 (status {:verb :set :ticket t :path [:not-in-any-guard] :raw "x" :gated true}))
        "a gated intent is held to the frontier, as tik agent set is")))

(deftest a-checked-and-signed-prepare-is-admitted-by-submit
  (let [srv (server)
        intent {:verb :set :ticket (:ticket srv) :path [:note] :raw "through the server"}
        bs (get-in (prepare! srv intent) [:body "event"])
        {:keys [ticket id bytes sidecar]} (prepare/sign intent "alice" bs (:key srv) (Instant/now))
        r (call srv "alice" :post "submit"
                {"events" [{"ticket" (str ticket) "id" id "bytes" bytes}]
                 "sidecars" [{"ticket" (str ticket) "name" (:name sidecar) "bytes" (:bytes sidecar)}]})]
    (is (= 200 (:status r)) (pr-str r))
    (is (= ["stored"] (mapv #(get % "verdict") (get-in r [:body "events"]))))
    (is (store/has-event? (store-of srv) ticket id))))

;; ------------------------------------------------------------ the client

(defn- tampered
  "The canonical bytes of the event `bs` holds after `f`."
  ^bytes [^bytes bs f]
  (.getBytes (canonical/emit (f (canonical/parse (String. bs "UTF-8")))) "UTF-8"))

(defn- refused-reason
  "The reason prepare/sign gives for not signing `bs` for `intent`,
  having checked that no signature was made."
  [srv intent bs]
  (let [signed (atom 0)]
    (with-redefs [event-signature/signed (fn [& _] (swap! signed inc) {:name "x" :signature (byte-array 1)})]
      (let [r (try (prepare/sign intent "alice" bs (:key srv) (Instant/now)) nil
                   (catch clojure.lang.ExceptionInfo e (ex-data e)))]
        (is (zero? @signed) "nothing was signed")
        (is (= :prepared/refused (:reason r)))
        (:refusal r)))))

(deftest the-client-refuses-to-sign-anything-but-its-intent
  (let [srv (server)
        t (:ticket srv)
        intent {:verb :set :ticket t :path [:note] :raw "hello"}
        bs (get-in (prepare! srv intent) [:body "event"])
        new-intent {:verb :new :ticket (random-uuid) :process :support-request
                    :process-hash (hash-of-definition) :title "fresh"}
        new-bs (get-in (prepare! srv new-intent) [:body "event"])
        _ (store/put-blob! (store-of srv) t (canonical/address-of-bytes (compose/comment-bytes "hi"))
                           (compose/comment-bytes "hi"))
        comment-intent {:verb :comment :ticket t :text "hi"}
        comment-bs (get-in (prepare! srv comment-intent) [:body "event"])]
    (testing "the honest answers are signed"
      (is (nil? (prepare/refusal intent "alice" bs (Instant/now))))
      (is (nil? (prepare/refusal new-intent "alice" new-bs (Instant/now))))
      (is (nil? (prepare/refusal comment-intent "alice" comment-bs (Instant/now)))))
    (doseq [[label expected intent' bs']
            [["ticket" :prepared/wrong-ticket intent (tampered bs #(assoc % :event/ticket (random-uuid)))]
             ["actor" :prepared/wrong-actor intent (tampered bs #(assoc % :event/actor "mallory"))]
             ["type" :prepared/wrong-type (assoc intent :verb :retract) bs]
             ["path" :prepared/wrong-path intent (tampered bs #(assoc-in % [:event/body :fact/path] [:owner]))]
             ["value" :prepared/wrong-value intent (tampered bs #(assoc-in % [:event/body :fact/value] "goodbye"))]
             ["time, behind" :prepared/wrong-time intent
              (tampered bs #(update % :event/at (fn [^Instant at] (.minusSeconds at 300))))]
             ["time, ahead" :prepared/wrong-time intent
              (tampered bs #(update % :event/at (fn [^Instant at] (.plusSeconds at 300))))]
             ["definition" :prepared/wrong-definition new-intent
              (tampered new-bs #(assoc-in % [:event/body :ticket/process-hash]
                                          (canonical/address-of-bytes (.getBytes "other"))))]
             ["process name" :prepared/wrong-definition new-intent
              (tampered new-bs #(assoc-in % [:event/body :ticket/process] :other))]
             ["artifact" :prepared/wrong-artifact comment-intent
              (tampered comment-bs #(assoc-in % [:event/body :artifact/hash]
                                              (canonical/address-of-bytes (.getBytes "other"))))]
             ["extra body" :prepared/wrong-body intent
              (tampered bs #(assoc-in % [:event/body :smuggled] true))]
             ["not canonical" :prepared/not-canonical intent
              (.getBytes (str (String. ^bytes bs "UTF-8") " ") "UTF-8")]
             ["an id inside" :prepared/not-canonical intent (tampered bs #(assoc % :event/id "sha256-00"))]
             ["not an event" :prepared/not-canonical intent (.getBytes "{:a 1}" "UTF-8")]]]
      (testing label
        (is (= expected (refused-reason srv intent' bs')))))))

(deftest a-typed-value-is-accepted-in-either-reading
  (let [srv (server)
        intent {:verb :set :ticket (:ticket srv) :path [:note] :raw "a051932"}
        bs (get-in (prepare! srv intent) [:body "event"])
        as #(tampered bs (fn [ev] (assoc-in ev [:event/body :fact/value] %)))]
    (is (nil? (prepare/refusal intent "alice" (as "a051932") (Instant/now))) "the declared string")
    (is (nil? (prepare/refusal intent "alice" (as :a051932) (Instant/now))) "the EDN reading")
    (is (= :prepared/wrong-value (:reason (prepare/refusal intent "alice" (as "a051933") (Instant/now)))))))

;; ------------------------------------------------------------ PUT definitions

(defn- definition-message [srv proc]
  (let [bs (.getBytes (canonical/emit proc) "UTF-8")
        {:keys [signature fingerprint]} (object-signature/sign (:key srv) object-signature/process-context bs)]
    {:hash (process/process-hash proc) :bytes bs
     :name (object-signature/sidecar-name (process/process-hash proc) event-signature/kind fingerprint)
     :signature signature}))

(deftest a-definition-is-stored-with-a-signature-that-verifies
  (let [srv (server)
        proc (assoc (canonical/parse (slurp "processes/support-request.edn")) :process/version 999)
        {:keys [hash bytes name signature]} (definition-message srv proc)
        put! #(call srv "alice" :put (str "definitions/" %1) %2)
        by-hash (io/file (:root srv) "processes" "by-hash")]
    (testing "a signature that does not verify stores nothing"
      (is (= 403 (:status (put! hash {"bytes" bytes "signatures" [{"name" name "bytes" (byte-array 64)}]}))))
      (is (not (.exists (io/file by-hash (str hash ".edn"))))))
    (testing "no signature stores nothing"
      (is (= 403 (:status (put! hash {"bytes" bytes "signatures" []})))))
    (testing "bytes that do not hash to the name store nothing"
      (is (= 400 (:status (put! (canonical/address-of-bytes (.getBytes "x"))
                                {"bytes" bytes "signatures" [{"name" name "bytes" signature}]})))))
    (testing "a publishing signature by a registered key stores both"
      (let [r (put! hash {"bytes" bytes "signatures" [{"name" name "bytes" signature}]})]
        (is (= 200 (:status r)) (pr-str r))
        (is (= [name] (get-in r [:body "stored"])))
        (is (= (seq bytes) (seq (store/definition-bytes (store-of srv) hash))))
        (is (.isFile (io/file by-hash name)))
        (is (= #{"alice"} (binding [core/*root* (:root srv)] (core/definition-publishers hash))))))))

;; ------------------------------------------------------------ direct = local

(def ^:private gen-path (gen/elements [[:note] [:owner] [:review :summary]]))

(def ^:private gen-intent
  (gen/one-of
   [(gen/fmap (fn [[p raw]] {:verb :set :path p :raw raw})
              (gen/tuple gen-path (gen/elements ["hello" "42" ":kw" "a051932" "two words" "\"quoted\"" "[1 2]" "true"])))
    (gen/fmap (fn [[p r]] (cond-> {:verb :retract :path p} r (assoc :reason r)))
              (gen/tuple gen-path (gen/elements [nil "superseded"])))
    (gen/fmap (fn [[p r]] {:verb :dispute :path p :reason r})
              (gen/tuple gen-path (gen/elements ["wrong" "stale"])))
    (gen/fmap (fn [c] {:verb :attest :claim c}) (gen/elements [:reviewed :tested [:checked 3]]))
    (gen/fmap (fn [t] {:verb :comment :text t}) (gen/elements ["looks good" "needs a second look"]))
    (gen/fmap (fn [c] {:verb :attach :path "repro/log.txt" :content c}) (gen/elements ["a" "b\nc"]))
    (gen/fmap (fn [t] {:verb :new :title t}) (gen/elements ["first" "second"]))]))

(defn- local!
  "Run the CLI verb of `intent` against the server's store; the event it
  appended."
  [srv intent]
  (let [s (store-of srv)
        t (str (:ticket intent))
        k (when (vector? (:path intent)) (str/join "." (map name (:path intent))))
        before (set (map :event/id (store/events s (:ticket intent))))]
    (case (:verb intent)
      :set (cli! srv "set" t (str k "=" (:raw intent)))
      :retract (apply cli! srv "retract" t k (when (:reason intent) ["--reason" (:reason intent)]))
      :dispute (cli! srv "dispute" t k "--reason" (:reason intent))
      :attest (cli! srv "attest" t (pr-str (:claim intent)))
      :comment (cli! srv "comment" t (:text intent))
      :attach (let [f (io/file (:root srv) "log.txt")]
                (spit f (:content intent))
                (cli! srv "attach" t (str f) "--as" (:path intent)))
      :new nil)
    (if (= :new (:verb intent))
      (let [id (parse-uuid (first (str/split-lines (:out (cli! srv "new" "support-request" "--no-repo"
                                                               "--title" (:title intent))))))]
        (first (store/events s id)))
      (first (remove #(before (:event/id %)) (store/events s (:ticket intent)))))))

(defn- comparable
  "`ev` without what a direct write may differ in: :event/at, the
  parents, the id they change, and for a create the ticket id the client
  chose. A comment's path is a function of :event/at, and stands as
  `comment/<at>` when it is that function's value."
  [ev]
  (cond-> ev
    (= (compose/comment-path (:event/at ev)) (get-in ev [:event/body :artifact/path]))
    (assoc-in [:event/body :artifact/path] "comment/<at>")
    (= :ticket/create (:event/type ev)) (dissoc :event/ticket)
    :always (dissoc :event/at :event/parents :event/id)))

(def ^:private srv* (delay (server)))

(defspec ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} a-direct-write-and-a-local-write-differ-only-in-time-and-parents 30
  (prop/for-all [g gen-intent]
    (let [srv @srv*
          s (store-of srv)
          t (:ticket srv)
          intent (cond-> (dissoc g :content)
                   (not= :new (:verb g)) (assoc :ticket t)
                   (= :new (:verb g)) (assoc :ticket (random-uuid) :process :support-request
                                             :process-hash (hash-of-definition))
                   (= :attach (:verb g)) (assoc :hash (canonical/address-of-bytes (.getBytes ^String (:content g) "UTF-8"))))
          blob (case (:verb g)
                 :attach (.getBytes ^String (:content g) "UTF-8")
                 :comment (compose/comment-bytes (:text g))
                 nil)
          _ (when blob (store/put-blob! s t (canonical/address-of-bytes blob) blob))
          {:keys [status body]} (prepare! srv intent)
          bs (get body "event")
          direct (when (bytes? bs) (canonical/parse (String. ^bytes bs "UTF-8")))
          local (local! srv (assoc g :ticket t))]
      (and (= 200 status)
           (nil? (prepare/refusal intent "alice" bs (Instant/now)))
           (or (not= :new (:verb g)) (= (:ticket intent) (:event/ticket direct)))
           (= (comparable local) (comparable direct))
           (empty? (set/difference (set (keys direct)) (set (keys local))))))))
