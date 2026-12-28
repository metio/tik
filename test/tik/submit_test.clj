;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.submit-test
  "prepare and submit (ADR 0038 point 3) with real keys: a client signs
  the bytes the server composed, the server stores them only once the
  admission gate admits them for the actor the connection proved, and
  every way a submit can be refused stores nothing."
  (:require [briko.skill-manifest :as sm]
            [briko.ssh-sign :as ssh-sign]
            [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.context :as context]
            [tik.dag :as dag]
            [tik.composite-key :as ck]
            [tik.event :as event]
            [tik.event-signature :as es]
            [tik.harness :as h]
            [tik.mcp :as mcp]
            [tik.mcp-auth :as auth]
            [tik.sign :as sign]
            [tik.store.protocol :as store])
  (:import (java.time Duration Instant)
           (java.util Base64)))

(def ^:private origin "http://127.0.0.1:7777")

(defn- fixture
  "A file store holding one :track ticket, whose actors file grants
  alice's and srv's composite keys tik-event; eve's key lies beside it,
  granted to nobody."
  []
  (let [{:keys [root store]} (h/temp-store!)
        keyf (fn [n] (:file (h/composite-key! (str "submit-" n))))
        alice (keyf "alice")
        srv (keyf "srv")
        eve (keyf "eve")
        id (random-uuid)]
    (spit (io/file root "actors")
          (str (h/composite-actors-line "alice" "submit-alice") "\n"
               (h/composite-actors-line "srv" "submit-srv") "\n"))
    (h/seed-ticket! store {:ticket id :at (Instant/parse "2026-12-01T00:00:00Z") :title "submitted"})
    {:root root :store store :id id :alice alice :srv srv :eve eve}))

(defn- ctx [{:keys [root]}] {:name "t" :root (str root) :actor "srv"})

(defn- run
  "tik `argv` run in process against the fixture's store."
  [fx & argv]
  (context/with-store (ctx fx) (cli/run-argv (mapv str argv))))

(defn- b64 [^bytes b] (.encodeToString (Base64/getEncoder) b))

(defn- unb64 ^bytes [^String s] (.decode (Base64/getDecoder) s))

(defn- prepare
  "The parsed JSON `tik prepare set <id> outcome=… --actor actor` prints."
  [fx actor]
  (let [{:keys [exit out err]} (run fx "prepare" "set" (:id fx) "outcome=shipped it"
                                    "--actor" actor "--format" "json")]
    (is (zero? exit) err)
    (json/parse-string out)))

(defn- sign-bytes
  "The composite event signature of `bs` by the key file `key`."
  ^bytes [key ^bytes bs]
  (:signature (es/signed key (canonical/address-of-bytes bs) bs)))

(defn- signature
  "The base64 of `key`'s composite event signature over the prepared
  bytes."
  [key prepared]
  (b64 (sign-bytes key (unb64 (get prepared "event-base64")))))

(defn- fpr [key] (ck/fingerprint (ck/public-key-of key)))

(defn- ids [fx] (set (map :event/id (store/events (:store fx) (:id fx)))))

;; ------------------------------------------------------------ prepare

(deftest prepare-composes-the-event-agent-set-would-append-and-writes-nothing
  (let [fx (fixture)
        before (ids fx)
        p (prepare fx "alice")
        bs (unb64 (get p "event-base64"))
        e (canonical/parse (String. bs "UTF-8"))]
    (is (= before (ids fx)) "nothing was written")
    (is (= (get p "id") (canonical/address-of-bytes bs)) "the id is the hash of the bytes")
    (is (= (get p "event") (String. bs "UTF-8")))
    (is (= "tik-event" (get p "context")))
    (is (= {:event/type :fact/assert :event/actor "alice" :event/ticket (:id fx)
            :event/parents (dag/heads (store/events (:store fx) (:id fx)))}
           (select-keys e [:event/type :event/actor :event/ticket :event/parents])))
    (is (= {:fact/path [:outcome] :fact/value "shipped it"} (select-keys (:event/body e) [:fact/path :fact/value])))))

(deftest prepare-refuses-what-the-frontier-does-not-admit
  (let [fx (fixture)
        {:keys [exit err]} (run fx "prepare" "set" (:id fx) "sev=high" "--actor" "alice" "--format" "json")]
    (is (= 3 exit))
    (is (= [["set" ["sev"]]] [(get (json/parse-string err) "refused")]) err)))

(deftest prepare-needs-an-actor-and-an-intent
  (let [fx (fixture)]
    (is (= 1 (:exit (run fx "prepare" "set" (:id fx) "outcome=shipped it"))))
    (is (= 1 (:exit (run fx "prepare" "delete" (:id fx) "--actor" "alice"))))))

;; ------------------------------------------------------------ submit

(deftest a-signed-prepared-event-is-stored-with-its-signature
  (let [fx (fixture)
        p (prepare fx "alice")
        sig (signature (:alice fx) p)
        {:keys [exit out err]} (run fx "submit" (:id fx) (get p "event-base64") sig "--as" "alice" "--format" "json")
        r (json/parse-string out)]
    (is (zero? exit) err)
    (is (= ["admitted"] (map #(get % "verdict") (get r "events"))))
    (is (= ["admitted"] (map #(get % "verdict") (get r "sidecars"))))
    (is (contains? (ids fx) (get p "id")))
    (is (= [(es/sidecar-name (get p "id") (fpr (:alice fx)))]
           (filter #(str/starts-with? % (get p "id")) (store/sidecar-names (:store fx) (:id fx)))))
    (testing "the stage derives from it: the ticket is done"
      (is (str/includes? (:out (run fx "status" (:id fx))) "stage:   done")))
    (testing "a retry after a lost answer is harmless"
      (let [{:keys [exit out]} (run fx "submit" (:id fx) (get p "event-base64") sig "--as" "alice" "--format" "json")
            r (json/parse-string out)]
        (is (zero? exit))
        (is (= ["present"] (map #(get % "verdict") (get r "events"))))
        (is (= ["present"] (map #(get % "verdict") (get r "sidecars"))))))))

(deftest every-refused-submit-stores-nothing
  (let [fx (fixture)
        p (prepare fx "alice")
        ev (get p "event-base64")
        before (ids fx)
        tampered (b64 (.getBytes (str/replace (get p "event") "shipped it" "shipped it!") "UTF-8"))]
    (doseq [[why argv expected reason]
            [["the connection proved somebody else"
              [ev (signature (:alice fx) p) "--as" "srv"] 3 "actor/not-authenticated"]
             ["a key the actors file does not grant the event's actor"
              [ev (signature (:eve fx) p) "--as" "alice"] 1 "no composite signature"]
             ["another actor's key"
              [ev (signature (:srv fx) p) "--as" "alice"] 1 "no composite signature"]
             ["bytes other than the ones signed"
              [tampered (signature (:alice fx) p) "--as" "alice"] 1 "no composite signature"]
             ["a signature that is no composite signature"
              [ev (b64 (.getBytes "not a signature" "UTF-8")) "--as" "alice"] 1 "no composite signature"]
             ["an event that is not base64"
              ["%%%" (signature (:alice fx) p) "--as" "alice"] 1 "not base64"]]]
      (testing why
        (let [{:keys [exit out err]} (apply run fx "submit" (:id fx) (concat argv ["--format" "json"]))]
          (is (= expected exit))
          (is (str/includes? (str out err) reason) (str out err))
          (is (= before (ids fx)) "nothing was stored")
          (is (= #{} (set (filter #(str/includes? % (get p "id")) (store/sidecar-names (:store fx) (:id fx)))))))))))

(deftest a-submit-for-another-ticket-is-refused
  (let [fx (fixture)
        p (prepare fx "alice")
        other (random-uuid)]
    (h/seed-ticket! (:store fx) {:ticket other :at (Instant/parse "2026-12-01T00:00:00Z") :title "other"})
    (let [{:keys [exit out]} (run fx "submit" other (get p "event-base64") (signature (:alice fx) p)
                                  "--as" "alice" "--format" "json")]
      (is (= 3 exit))
      (is (str/includes? out "bytes/wrong-ticket"))
      (is (not (contains? (ids fx) (get p "id")))))))

;; ------------------------------------------------------------ public-key signing

(deftest a-public-key-file-names-its-key-without-ssh-keygen
  (let [k (io/file (h/temp-dir! "tik-submit-ssh") "alice_ed25519")
        _ (h/keygen! k)
        pub (io/file (str k ".pub"))]
    (is (= (sign/pubkey k) (sign/pubkey pub)))
    (with-redefs [ssh-sign/pubkey (fn [& _] (throw (ex-info "ssh-keygen ran" {})))]
      (is (str/starts-with? (sign/pubkey pub) "ssh-ed25519 AAAA")))))

;; ------------------------------------------------------------ over /mcp

(defn- endpoint
  "/mcp of the fixture's store as srv, answering for assertions on
  `origin`, running the real CLI."
  [fx]
  (mcp/http-endpoint {:origin origin :port 7777 :ctx (ctx fx)}
                     {:sign (constantly (sm/unsigned "test"))}))

(defn- call
  "The tool result of tools/call of `tool` with `args` as `auth`."
  [handler auth tool args]
  (let [{:keys [status body]}
        (handler {:request-method :post
                  :headers {"mcp-protocol-version" "2026-07-28" "mcp-method" "tools/call"
                            "mcp-name" tool "authorization" auth}
                  :body (json/generate-string
                         {"jsonrpc" "2.0" "id" 1 "method" "tools/call"
                          "params" {"name" tool "arguments" args
                                    "_meta" {"io.modelcontextprotocol/protocolVersion" "2026-07-28"
                                             "io.modelcontextprotocol/clientCapabilities" {}}}})})]
    (is (= 200 status))
    (get (json/parse-string body) "result")))

(defn- fresh [key actor]
  (auth/mint {:key key :actor actor :origin origin :now (Instant/now) :ttl (Duration/ofMinutes 5)}))

(deftest an-agent-writes-through-a-server-that-holds-no-key-of-its-own
  (let [fx (fixture)
        handler (endpoint fx)
        alice (fresh (:alice fx) "alice")
        prepared (call handler alice "tik_prepare" {"ticket" (str (:id fx)) "key" "outcome" "value" "shipped it"})
        p (json/parse-string (get-in prepared ["content" 0 "text"]))]
    (is (false? (get prepared "isError")) (pr-str prepared))
    (is (= "alice" (get p "actor")) "prepared for the connection's actor")
    (testing "a submit on a connection proven as somebody else is refused"
      (let [r (call handler (fresh (:srv fx) "srv") "tik_submit"
                    {"ticket" (str (:id fx)) "event" (get p "event-base64")
                     "signature" (signature (:alice fx) p)})]
        (is (true? (get r "isError")))
        (is (str/includes? (get-in r ["content" 0 "text"]) "actor/not-authenticated"))
        (is (not (contains? (ids fx) (get p "id"))))))
    (testing "alice's signature on alice's connection is stored"
      (let [r (call handler alice "tik_submit"
                    {"ticket" (str (:id fx)) "event" (get p "event-base64")
                     "signature" (signature (:alice fx) p)})]
        (is (false? (get r "isError")) (pr-str r))
        (is (contains? (ids fx) (get p "id")))))))

(deftest tik-prepare-takes-one-intent
  (let [argv #(mcp/tool-argv "tik_prepare" % "alice")]
    (is (= ["prepare" "--actor=alice" "--format=json" "--" "set" "t" "k=v"]
           (vec (argv {"ticket" "t" "key" "k" "value" "v"}))))
    (is (= ["prepare" "--actor=alice" "--format=json" "--" "attest" "t" "{:x 1}"]
           (vec (argv {"ticket" "t" "claim" "{:x 1}"}))))
    (is (:refused (argv {"ticket" "t"})))
    (is (:refused (argv {"ticket" "t" "key" "k" "value" "v" "claim" "{:x 1}"})))
    (is (:refused (argv {"ticket" "t" "key" "k"})))
    (is (= ["submit" "--as=alice" "--format=json" "--" "t" "e" "s" "q"]
           (vec (mcp/tool-argv "tik_submit" {"ticket" "t" "event" "e" "signature" "s" "pq_signature" "q"} "alice"))))))

(deftest a-client-holding-a-replica-may-compose-the-bytes-itself
  (let [fx (fixture)
        e (event/assert-fact {:ticket (:id fx) :actor "alice" :at (Instant/now)
                              :parents (dag/heads (store/events (:store fx) (:id fx)))
                              :path [:outcome] :value "shipped it"})
        bs (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8")
        {:keys [exit out]} (run fx "submit" (:id fx) (b64 bs) (b64 (sign-bytes (:alice fx) bs))
                                "--as" "alice" "--format" "json")]
    (testing "a client holding a replica may compose the bytes itself"
      (is (zero? exit) out)
      (is (contains? (ids fx) (:event/id e))))))

(deftest tik-key-sign-makes-the-signature-a-submit-takes
  (let [fx (fixture)
        p (prepare fx "alice")
        ev (io/file (h/temp-dir! "tik-key-sign") "event")
        _ (io/copy (unb64 (get p "event-base64")) ev)
        {:keys [exit out err]} (cli/run-argv ["key" "sign" (str ev) "--key" (str (:alice fx))])]
    (is (zero? exit) err)
    (is (str/includes? err (str "fingerprint " (fpr (:alice fx)))))
    (let [{:keys [exit err]} (run fx "submit" (:id fx) (get p "event-base64") (str/trim out)
                                  "--as" "alice" "--format" "json")]
      (is (zero? exit) err)
      (is (contains? (ids fx) (get p "id"))))
    (testing "a key file that holds no key, or no event file, is refused"
      (is (= 1 (:exit (cli/run-argv ["key" "sign" (str ev) "--key" (str ev)]))))
      (is (= 1 (:exit (cli/run-argv ["key" "sign" "--key" (str (:alice fx))])))))))
