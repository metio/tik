;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.read-model-test
  "What a long-running server keeps between requests answers as a server
  that keeps nothing: the trust inputs it remembers (tik.trust-memory)
  follow every change of their files, and a status answered from warm
  records shows its linked tickets under the store's current trust."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.dag :as dag]
            [tik.derivation-cache :as dc]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.explain :as explain]
            [tik.harness :as h]
            [tik.mcp-auth :as auth]
            [tik.serve :as serve]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.sync-wire :as wire]
            [tik.trust-memory :as trust-memory])
  (:import (java.io File InputStream)
           (java.nio.file Files LinkOption)
           (java.time Duration Instant)))

(use-fixtures :each (fn [f] (dc/clear!) (trust-memory/clear!) (f) (dc/clear!) (trust-memory/clear!)))

(def ^:private url "http://127.0.0.1:7777/s/t")

(def ^:private reviewed
  "A ticket is approved once a member of :approver signed [:ok]."
  {:process/id :reviewed :process/version 1 :process/guard-vocab 2
   :process/roles {:approver {:members ["alice"]}}
   :process/facts {[:ok] :any}
   :process/stages [{:stage/id :open}
                    {:stage/id :approved :after [:open] :stage/sticky? true
                     :guards [[:signed-by :approver [:ok]]]}]})

(defn- server
  "Store t of a multi-store router, with alice and srv registered: :up, a
  `reviewed` ticket alice approved, and :down, which depends on it."
  []
  (let [{:keys [root store]} (h/temp-store!)
        ks (into {} (for [n ["alice" "srv"]] [n (str (:file (h/composite-key! (str "rm-" n))))]))
        [up down] (repeatedly 2 random-uuid)
        at #(Instant/parse (str "2026-12-0" % "T00:00:00Z"))
        write! #(h/sign-event! store (store/append! store %))]
    (spit (io/file root "actors")
          (str/join (for [n ["alice" "srv"]] (str (h/composite-actors-line n (str "rm-" n)) "\n"))))
    (h/signs-no-definitions! root)
    (let [hash (binding [core/*root* (str root)] (core/archive-process! reviewed))]
      (write! (event/create-ticket {:ticket up :actor "alice" :at (at 1) :title "upstream"
                                    :process :reviewed :process-hash hash})))
    (write! (event/assert-fact {:ticket up :actor "alice" :at (at 2) :path [:ok] :value true
                                :parents (dag/heads (store/events store up))}))
    (h/seed-ticket! store {:ticket down :actor "alice" :at (at 3) :title "downstream"})
    (write! (event/assert-fact {:ticket down :actor "alice" :at (at 4) :path [:link :depends-on] :value (str up)
                                :parents (dag/heads (store/events store down))}))
    {:root (str root) :keys ks :up up :down down
     :router (serve/store-router {:host "127.0.0.1" :port 7777
                                  :stores {"t" {:ctx {:name "t" :root (str root) :actor "srv"}
                                                :origin url :board? false}}})}))

(defn- ask
  "GET `path` below the store's v1/ as `actor`; the status and the decoded
  body."
  [srv actor path]
  (let [[p q] (str/split path #"\?" 2)
        r ((:router srv) {:request-method :get :uri (str "/s/t/v1/" p) :query-string q
                          :headers {"host" "127.0.0.1:7777"
                                    "authorization" (auth/mint {:key (get-in srv [:keys actor]) :actor actor
                                                                :origin url :now (Instant/now)
                                                                :ttl (Duration/ofMinutes 5)})}})
        b (:body r)
        bs (cond (instance? InputStream b) (.readAllBytes ^InputStream b)
                 (string? b) (.getBytes ^String b "UTF-8")
                 :else (byte-array 0))]
    {:status (:status r)
     :body (try (wire/decode bs) (catch clojure.lang.ExceptionInfo _ (String. ^bytes bs "UTF-8")))}))

(defn- status-of
  "The data of GET status/<id> as alice."
  [srv id]
  (let [{:keys [status body]} (ask srv "alice" (str "status/" id))]
    (is (= 200 status) (pr-str body))
    (edn/read-string {:default (fn [_ v] v)} (get body "edn"))))

(def ^:private no-options (make-array LinkOption 0))

(def ^:private tick-ms
  "Longer than a timestamp tick of the file systems the suite runs on."
  50)

(defn- settle!
  "Wait until a file written just now is older than a timestamp tick."
  []
  (Thread/sleep (long tick-ms)))

(defn- call-remembering
  "Call `f` with every trust input older than a timestamp tick vouched
  for by its stamp, where a server waits dc/racy-ms."
  [f]
  (with-redefs [dc/racy-ms 0]
    (settle!)
    (f)))

(defn- trust-reads
  "[result n]: f's result and how often it read a trust input's bytes or
  parsed an `actors` text meanwhile."
  [f]
  (let [n (atom 0)
        read-bytes fstore/trust-file-bytes
        registry event-signature/registry]
    (with-redefs [fstore/trust-file-bytes (fn [& args] (swap! n inc) (apply read-bytes args))
                  event-signature/registry (fn [& args] (swap! n inc) (apply registry args))]
      [(f) @n])))

(defn- on-sqlite
  "`srv` after its store moved into a SQLite database beside its trust
  inputs."
  [srv]
  (let [r (h/with-cli-root (:root srv) #(cli/run-argv ["store" "migrate" "--to" "sqlite"]))]
    (is (zero? (:exit r)) (:err r))
    (is (.isFile (io/file (:root srv) "tik.db")))
    srv))

(defn- reads-unchanged-trust-inputs-once
  "The assertions that server `srv` reads its trust inputs once while
  their files stay the same."
  [srv]
  (call-remembering
   (fn []
     (let [paths ["trust" "heads" (str "status/" (:up srv)) (str "explain/" (:up srv))]]
       ;; the first answer of each also derives, and derivation credit
       ;; reads `actors` once for itself
       (doseq [path paths]
         (is (= 200 (:status (ask srv "alice" path))) path))
       (doseq [path paths]
         (let [[{:keys [status]} n] (trust-reads #(ask srv "alice" path))]
           (is (= 200 status) path)
           (is (zero? n) (str path " reads no trust input again")))))))
  (testing "an input younger than the racy window is read again"
    (is (= 200 (:status (ask srv "alice" "trust"))))
    (spit (io/file (:root srv) "pq-signers") "\n")
    (let [[_ n] (trust-reads #(do (ask srv "alice" "trust") (ask srv "alice" "trust")))]
      (is (pos? n)))))

(deftest unchanged-trust-inputs-are-read-once
  (reads-unchanged-trust-inputs-once (server)))

(deftest unchanged-trust-inputs-are-read-once-on-a-sqlite-store
  (reads-unchanged-trust-inputs-once (on-sqlite (server))))

(defn- refuses-a-removed-key-at-the-next-request
  "The assertions that server `srv` refuses alice at the first request
  after her key left `actors`, with the size and modification time of the
  file kept."
  [srv]
  (let [f (io/file (:root srv) "actors")
        without-alice (fn [text]
                        (str/join (for [line (str/split-lines text)]
                                    (str (if (str/starts-with? line "alice ")
                                           (apply str "#" (repeat (dec (count line)) "x"))
                                           line)
                                         "\n"))))]
    (call-remembering
     (fn []
       (is (= 200 (:status (ask srv "alice" "heads"))))
       (is (= 200 (:status (ask srv "alice" "heads"))) "answered from memory")
       (testing "rewritten in place with its size and modification time kept"
         (let [before (slurp f)
               stat (fn [] [(.length ^File f) (Files/getLastModifiedTime (.toPath ^File f) no-options)])
               [_ mtime :as kept] (stat)]
           (spit f (without-alice before))
           (Files/setLastModifiedTime (.toPath ^File f) mtime)
           (is (= kept (stat)))
           (is (= 401 (:status (ask srv "alice" "heads"))))
           (is (= 200 (:status (ask srv "srv" "heads"))) "the key that stayed still proves its actor")))))))

(deftest a-key-removed-from-actors-is-refused-at-the-next-request
  (refuses-a-removed-key-at-the-next-request (server)))

(deftest a-key-removed-from-actors-is-refused-at-the-next-request-on-a-sqlite-store
  (refuses-a-removed-key-at-the-next-request (on-sqlite (server))))

(deftest every-trust-input-changes-the-trust-digest
  (let [srv (server)
        digest #(get-in (ask srv "srv" "heads") [:body "trust"])
        names (concat (sort store/trust-input-files)
                      ["jwks/issuer.example.json" "anchors/2026-12-01T00:00:00Z.edn"])]
    (call-remembering
     (fn []
       (doseq [n names
               :let [f (io/file (:root srv) n)
                     before (digest)]]
         (is (= before (digest)) n)
         (io/make-parents f)
         ;; a comment line: `actors` stays readable, and no other request
         ;; of this test parses the other inputs
         (spit f "# changed\n" :append true)
         (let [after (digest)]
           (is (not= before after) (str n " is part of the digest"))
           (settle!)
           (is (= after (digest)) (str n " answers the same once remembered"))))
       (testing "an input that leaves"
         (let [before (digest)]
           (io/delete-file (io/file (:root srv) "jwks/issuer.example.json"))
           (is (not= before (digest)))))))))

(deftest a-changed-role-register-shows-at-the-next-read-and-moves-no-cursor
  (let [srv (server)]
    (call-remembering
     (fn []
       (is (= [:approved] (:current (status-of srv (:up srv)))))
       (let [{:strs [cursor trust]} (:body (ask srv "alice" "heads"))]
         (spit (io/file (:root srv) "roles.edn") (pr-str {:approver {:members ["srv"]}}))
         (is (= [:open] (:current (status-of srv (:up srv)))) "alice no longer signs as an approver")
         (let [{:keys [status body]} (ask srv "alice" (str "changes?since=" cursor))]
           (is (= 200 status) (pr-str body))
           (is (= [] (get body "tickets")) "no ticket's events changed")
           (is (not= trust (get body "trust")) "the trust digest says what did")))))))

(deftest status-shows-a-linked-ticket-under-the-current-roles
  (let [srv (server)
        link #(first (:links (status-of srv (:down srv))))]
    (call-remembering
     (fn []
       (is (= [:approved] (:current (status-of srv (:up srv)))) "the upstream's record is warm")
       (is (= "(approved)" (:stage (link))))
       (is (= [] (:blocked (status-of srv (:down srv)))))
       (spit (io/file (:root srv) "roles.edn") (pr-str {:approver {:members ["srv"]}}))
       (is (= "(open)" (:stage (link))) "the linked record is derived again before it is shown")
       (is (= [(:up srv)] (map :tid (:blocked (status-of srv (:down srv))))))))))

(deftest a-ticket-whose-explain-fails-answers-no-empty-frontier
  (let [srv (server)
        id (str (:down srv))
        boom (fn [& _] (throw (ex-info "boom" {})))]
    (doseq [lens ["status" "explain"]]
      (is (= 200 (:status (ask srv "alice" (str lens "/" id)))) (str lens " answers while explain does")))
    (dc/clear!)
    (with-redefs [explain/explain boom]
      (doseq [lens ["status" "explain"]]
        (testing lens
          (let [r (h/with-cli-root (:root srv) #(cli/run-argv [lens id "--edn"]))]
            (is (not (zero? (:exit r))) "the one-shot command fails")
            (is (str/includes? (:err r) "boom")))
          (doseq [round ["derived for the request" "asked again"]]
            (testing round
              (is (= {:status 500 :body "tik: boom\n"} (ask srv "alice" (str lens "/" id)))
                  "and so does the server"))))))))
