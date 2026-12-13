;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.mcp-auth-test
  "The signed connection assertion of ADR 0038 point 4 with real keys:
  one assertion that holds, a negative case for every refusal, and /mcp
  answering identity-dependent reads for the actor an assertion proves
  and for no actor a tool argument names."
  (:require [briko.skill-manifest :as sm]
            [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.actor-proof :as actor-proof]
            [tik.canonical :as canonical]
            [tik.cli :as cli]
            [tik.composite-key :as ck]
            [tik.context :as context]
            [tik.event-signature :as es]
            [tik.harness :as h]
            [tik.mcp :as mcp]
            [tik.mcp-auth :as auth])
  (:import (java.time Duration Instant)
           (java.util Base64)))

(def ^:private origin "http://127.0.0.1:7777")

(def ^:private ^Instant t0 (Instant/parse "2026-12-11T10:00:00Z"))

(defn- fixture
  "A store root with an actors file granting alice's and srv's composite
  keys tik-event, carol's key only tik-witness, and eve's key beside
  them, granted to nobody."
  []
  (let [dir (h/temp-dir! "tik-mcp-auth")
        keyf (fn [n] (:file (h/composite-key! (str "mcp-" n))))]
    (spit (io/file dir "actors")
          (str (h/composite-actors-line "alice" "mcp-alice") "\n"
               (h/composite-actors-line "srv" "mcp-srv") "\n"
               (h/composite-actors-line "carol" "mcp-carol" ["tik-witness"]) "\n"))
    {:root dir :alice (keyf "alice") :srv (keyf "srv") :eve (keyf "eve") :carol (keyf "carol")
     :registry (es/registry (slurp (io/file dir "actors")))}))

(def ^:private fx (delay (fixture)))

(defn- claims
  "Claims of an assertion for `actor` issued at t0, valid five minutes,
  with `extra` merged over them."
  ([actor] (claims actor nil))
  ([actor extra]
   (merge (auth/claims {:actor actor :origin origin :now t0
                        :ttl (Duration/ofMinutes 5) :nonce (auth/nonce)})
          extra)))

(defn- signed
  "The Authorization value of `c` signed with the composite key file
  `key` as an actor proof."
  [key c]
  (auth/header-value c (actor-proof/sign key (auth/claims-bytes c))))

(defn- verdict
  "check of `v` at `now` (t0 plus one minute unless given) against the
  fixture's actors."
  ([v] (verdict v (.plusSeconds t0 60)))
  ([v now] (auth/check v {:origin origin :now now :registry (:registry @fx)})))

(defn- b64 [^bytes b] (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) b))

(deftest an-assertion-signed-by-the-actors-key-proves-the-actor
  (is (= {:actor "alice"} (verdict (signed (:alice @fx) (claims "alice")))))
  (testing "the scheme is case-insensitive, as RFC 9110 has it"
    (is (= {:actor "alice"} (verdict (str/replace-first (signed (:alice @fx) (claims "alice")) "tik-mcp-auth" "TIK-MCP-AUTH")))))
  (testing "mint makes one that holds now"
    (let [v (auth/mint {:key (:alice @fx) :actor "alice" :origin origin
                        :now (Instant/now) :ttl (Duration/ofMinutes 15)})]
      (is (= {:actor "alice"} (verdict v (Instant/now)))))))

(deftest a-missing-or-unreadable-value-is-refused
  (is (= {:refused :mcp-auth/missing} (verdict nil)))
  (is (= {:refused :mcp-auth/malformed} (verdict "Bearer abc")))
  (is (= {:refused :mcp-auth/malformed} (verdict "tik-mcp-auth")))
  (is (= {:refused :mcp-auth/malformed} (verdict "tik-mcp-auth not.base64!")))
  (is (= {:refused :mcp-auth/malformed} (verdict "tik-mcp-auth a.b.c")))
  (is (= {:refused :mcp-auth/malformed} (verdict (str "tik-mcp-auth " (str/join (repeat 13000 "A")) ".AA"))))
  (testing "claims that are no EDN"
    (is (= {:refused :mcp-auth/malformed}
           (verdict (str "tik-mcp-auth " (b64 (.getBytes "{:a" "UTF-8")) ".AAAA"))))))

(deftest claims-in-a-second-spelling-are-refused-before-the-signature
  (let [c (claims "alice")
        text (str " " (canonical/emit c))
        bs (.getBytes text "UTF-8")
        v (str "tik-mcp-auth " (b64 bs) "." (b64 (actor-proof/sign (:alice @fx) bs)))]
    (is (= {:refused :mcp-auth/not-canonical} (verdict v)))))

(deftest claims-of-the-wrong-shape-are-refused
  (doseq [[why c] [["an extra key" (assoc (claims "alice") :mcp-auth/scope :all)]
                   ["a missing key" (dissoc (claims "alice") :mcp-auth/nonce)]
                   ["a short nonce" (claims "alice" {:mcp-auth/nonce "abc"})]
                   ["an actor pattern" (claims "*" nil)]
                   ["a string for an instant" (claims "alice" {:mcp-auth/not-after "2026-12-11T10:05:00Z"})]
                   ["not-after before issued-at" (claims "alice" {:mcp-auth/not-after (.minusSeconds t0 1)})]
                   ["a vector, not a map" [:alice]]]]
    (testing why
      (is (= {:refused :mcp-auth/bad-claims} (verdict (signed (:alice @fx) c)))))))

(deftest an-assertion-for-another-server-is-refused
  (is (= {:refused :mcp-auth/wrong-origin}
         (verdict (signed (:alice @fx) (claims "alice" {:mcp-auth/origin "http://127.0.0.1:8888"})))))
  (is (= {:refused :mcp-auth/wrong-origin}
         (verdict (signed (:alice @fx) (claims "alice" {:mcp-auth/origin (str origin "/s/other")}))))))

(deftest validity-is-at-most-fifteen-minutes-with-a-minute-of-skew
  (testing "fifteen minutes holds, one millisecond more does not"
    (is (= {:actor "alice"}
           (verdict (signed (:alice @fx) (claims "alice" {:mcp-auth/not-after (.plus t0 (Duration/ofMinutes 15))})))))
    (is (= {:refused :mcp-auth/too-long-lived}
           (verdict (signed (:alice @fx) (claims "alice" {:mcp-auth/not-after (.plusMillis (.plus t0 (Duration/ofMinutes 15)) 1)}))))))
  (let [v (signed (:alice @fx) (claims "alice"))
        ^Instant not-after (.plus t0 (Duration/ofMinutes 5))]
    (is (= {:actor "alice"} (verdict v (.minusSeconds t0 60))) "a server clock a minute behind")
    (is (= {:refused :mcp-auth/not-yet-valid} (verdict v (.minusSeconds t0 61))))
    (is (= {:actor "alice"} (verdict v (.plusSeconds not-after 60))) "a server clock a minute ahead")
    (is (= {:refused :mcp-auth/expired} (verdict v (.plusSeconds not-after 61))))))

(deftest only-a-key-granted-to-the-claimed-actor-proves-it
  (testing "a key granted to nobody"
    (is (= {:refused :mcp-auth/unverified} (verdict (signed (:eve @fx) (claims "alice"))))))
  (testing "another actor's key"
    (is (= {:refused :mcp-auth/unverified} (verdict (signed (:srv @fx) (claims "alice"))))))
  (testing "a key granted the actor without tik-event"
    (is (= {:refused :mcp-auth/unverified} (verdict (signed (:carol @fx) (claims "carol"))))))
  (testing "the right key in another context, an event signature say"
    (let [c (claims "alice")]
      (is (= {:refused :mcp-auth/unverified}
             (verdict (auth/header-value c (es/sign-bytes (ck/load-private-key (:alice @fx))
                                                          (auth/claims-bytes c))))))))
  (testing "claims altered after signing"
    (let [v (signed (:alice @fx) (claims "alice"))
          [_ sig] (str/split (subs v (count "tik-mcp-auth ")) #"\.")
          other (b64 (auth/claims-bytes (claims "srv")))]
      (is (= {:refused :mcp-auth/unverified} (verdict (str "tik-mcp-auth " other "." sig))))))
  (testing "a store with nothing to verify against"
    (is (= {:refused :mcp-auth/unverified}
           (auth/check (signed (:alice @fx) (claims "alice"))
                       {:origin origin :now (.plusSeconds t0 60) :registry nil})))))

(deftest an-origin-is-an-http-url-with-a-host
  (is (auth/origin? "http://127.0.0.1:7777"))
  (is (auth/origin? "https://tik.example.org/s/metio"))
  (doseq [bad [nil "" "127.0.0.1:7777" "ftp://x" "http://" "http://x?y" "http://x#y" "http://x y"]]
    (is (not (auth/origin? bad)) (pr-str bad))))

;; ------------------------------------------------------------ over /mcp

(defn- endpoint
  "/mcp of the fixture's store as `srv`, answering for assertions on
  `origin`, its CLI runs recorded in `calls` and answered with `[]`."
  [calls cfg]
  (mcp/http-endpoint (merge {:origin origin :port 7777
                             :ctx {:name "t" :root (str (:root @fx)) :actor "srv"}}
                            cfg)
                     {:sign (constantly (sm/unsigned "test"))
                      :run (fn [argv _] (swap! calls conj (vec argv)) {:exit 0 :out "[]" :err ""})}))

(defn- call
  "The response of `handler` to tools/call of `tool` with `args`, sent
  with the Authorization value `auth` in the 2026-07-28 form."
  [handler auth tool args]
  (handler {:request-method :post
            :headers (cond-> {"mcp-protocol-version" "2026-07-28" "mcp-method" "tools/call" "mcp-name" tool}
                       auth (assoc "authorization" auth))
            :body (json/generate-string
                   {"jsonrpc" "2.0" "id" 1 "method" "tools/call"
                    "params" {"name" tool "arguments" args
                              "_meta" {"io.modelcontextprotocol/protocolVersion" "2026-07-28"
                                       "io.modelcontextprotocol/clientCapabilities" {}}}})}))

(defn- fresh
  "A fresh assertion for `actor` signed with `key`, valid now."
  [key actor]
  (auth/mint {:key key :actor actor :origin origin :now (Instant/now) :ttl (Duration/ofMinutes 5)}))

(defn- actor-flag [argv] (some #(when (str/starts-with? % "--actor=") (subs % 8)) argv))

(deftest identity-dependent-reads-answer-for-the-proven-actor
  (let [calls (atom [])
        handler (endpoint calls nil)
        alice (fresh (:alice @fx) "alice")]
    (doseq [[tool args] [["tik_next" {}] ["tik_explain" {"ticket" "t"}] ["tik_actions" {"ticket" "t"}]]]
      (reset! calls [])
      (let [{:keys [status body]} (call handler alice tool args)]
        (is (= 200 status) tool)
        (is (false? (get-in (json/parse-string body) ["result" "isError"])) tool)
        (is (= ["alice"] (map actor-flag @calls)) (str tool " runs for the connection's actor"))))
    (testing "the inbox runs tik next for the actor"
      (reset! calls [])
      (call handler alice "tik_next" {})
      (is (= [["next" "--actor=alice" "--format=json"]] @calls)))))

(deftest a-tool-argument-cannot-name-the-actor
  (let [calls (atom [])
        handler (endpoint calls nil)
        alice (fresh (:alice @fx) "alice")
        {:keys [body]} (call handler alice "tik_next" {"actor" "srv"})]
    (is (true? (get-in (json/parse-string body) ["result" "isError"])) "tik_next takes no argument")
    (is (empty? @calls))))

(deftest a-refused-assertion-answers-401-naming-the-reason
  (let [calls (atom [])
        handler (endpoint calls nil)]
    (doseq [[why v reason] [["none" nil "missing"]
                            ["a key granted to nobody" (fresh (:eve @fx) "alice") "unverified"]
                            ["another server's" (auth/mint {:key (:alice @fx) :actor "alice" :origin "http://127.0.0.1:8888"
                                                            :now (Instant/now) :ttl (Duration/ofMinutes 5)}) "wrong-origin"]
                            ["an expired one" (auth/mint {:key (:alice @fx) :actor "alice" :origin origin
                                                          :now (.minus (Instant/now) (Duration/ofMinutes 20))
                                                          :ttl (Duration/ofMinutes 5)}) "expired"]]]
      (testing why
        (let [{:keys [status headers body]} (call handler v "tik_next" {})]
          (is (= 401 status))
          (is (= "tik-mcp-auth" (get headers "WWW-Authenticate")))
          (is (str/includes? body reason)))))
    (is (empty? @calls) "nothing ran")))

(deftest writes-run-only-for-the-servers-own-actor
  (let [calls (atom [])
        handler (endpoint calls nil)]
    (testing "alice may read through the server but it cannot sign as her"
      (let [{:keys [body]} (call handler (fresh (:alice @fx) "alice") "tik_assert" {"ticket" "t" "key" "k" "value" "v"})
            result (get (json/parse-string body) "result")]
        (is (true? (get result "isError")))
        (is (str/includes? (get-in result ["content" 0 "text"]) "signs only as srv"))
        (is (empty? @calls))))
    (testing "a connection proven as the server's actor writes as it"
      (call handler (fresh (:srv @fx) "srv") "tik_assert" {"ticket" "t" "key" "k" "value" "v"})
      (is (= ["srv"] (map actor-flag @calls))))))

(deftest the-bearer-token-still-answers-for-the-servers-actor
  (let [calls (atom [])
        token "0123456789abcdef0123456789abcdef"
        handler (endpoint calls {:token token})]
    (is (= 200 (:status (call handler (str "Bearer " token) "tik_next" {}))))
    (is (= ["srv"] (map actor-flag @calls)))
    (is (= 401 (:status (call handler "Bearer wrong" "tik_next" {}))))
    (testing "an assertion is judged as one even beside a token"
      (is (= 401 (:status (call handler (fresh (:eve @fx) "alice") "tik_next" {})))))))

(deftest without-an-origin-an-assertion-is-no-credential
  (let [calls (atom [])
        token "0123456789abcdef0123456789abcdef"
        handler (endpoint calls {:token token :origin nil})]
    (is (= 401 (:status (call handler (fresh (:alice @fx) "alice") "tik_next" {}))))
    (is (empty? @calls))))

(deftest an-endpoint-needs-a-credential-and-a-valid-origin
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"needs a bearer token"
                        (mcp/http-endpoint {:port 7777})))
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"not an origin"
                        (mcp/http-endpoint {:port 7777 :origin "127.0.0.1:7777"}))))

;; ------------------------------------------------------------ the verb

(defn- mcp-auth-run
  "tik mcp-auth with `argv`, run in process as alice with her key."
  [& argv]
  (context/with-store {:name "t" :root (str (:root @fx)) :key (str (:alice @fx)) :actor "alice"}
    (cli/run-argv (into ["mcp-auth"] argv))))

(deftest mcp-auth-prints-the-headers-a-helper-returns
  (let [{:keys [exit out]} (mcp-auth-run "--origin" origin)
        v (get (json/parse-string out) "Authorization")]
    (is (zero? exit))
    (is (= {:actor "alice"} (verdict v (Instant/now))))
    (testing "--ttl shortens it"
      (let [v (get (json/parse-string (:out (mcp-auth-run "--origin" origin "--ttl" "PT1M"))) "Authorization")]
        (is (= {:refused :mcp-auth/expired} (verdict v (.plus (Instant/now) (Duration/ofMinutes 3)))))))))

(deftest mcp-auth-refuses-what-it-cannot-sign
  (doseq [[why argv expect] [["no origin" [] "needs --origin"]
                             ["not an origin" ["--origin" "127.0.0.1"] "needs --origin"]
                             ["a ttl over fifteen minutes" ["--origin" origin "--ttl" "PT16M"] "at most PT15M"]
                             ["a ttl that is no duration" ["--origin" origin "--ttl" "soon"] "at most PT15M"]
                             ["an actor pattern" ["--origin" origin "--actor" "a,*"] "needs an actor"]]]
    (testing why
      (let [{:keys [exit err]} (apply mcp-auth-run argv)]
        (is (= 1 exit))
        (is (str/includes? err expect) err)))))
