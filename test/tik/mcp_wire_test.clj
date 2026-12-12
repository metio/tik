;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.mcp-wire-test
  "The JSON-RPC wire of tik's MCP server: what every message answers,
  through briko.mcp with and without HTTP headers, over stdio and over
  /mcp."
  (:require [briko.mcp :as bm]
            [briko.mcp.stdio :as stdio]
            [briko.mcp.stdio.fake :as stdio-fake]
            [briko.skill-manifest :as sm]
            [cheshire.core :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.harness :as h]
            [tik.mcp :as mcp])
  (:import (java.io ByteArrayInputStream)))

(def ^:private modern-meta
  {"io.modelcontextprotocol/protocolVersion" "2026-07-28"
   "io.modelcontextprotocol/clientInfo" {"name" "test" "version" "1"}
   "io.modelcontextprotocol/clientCapabilities" {}})

(def ^:private limit mcp/max-message-bytes)

(defn- test-options
  "The server options of a test: the real ones with an unsigned
  manifest and the CLI run in process, and `overrides` over them."
  [overrides]
  (merge (mcp/options nil) {:sign (constantly (sm/unsigned "test")) :run h/in-process-cli} overrides))

(def ^:private server (delay (mcp/server (test-options nil))))

(defn- handle-message
  "{:response :status} for one message `line`, with HTTP `headers`."
  ([line] (handle-message line nil))
  ([line headers] (handle-message @server line headers))
  ([srv line headers]
   (bm/handle-line srv line {:headers headers :max-message-bytes limit})))

(defn- wire
  "The response to `line` as a client reads it: written, then parsed."
  ([line] (wire @server line))
  ([srv line] (some-> (:response (handle-message srv line nil)) bm/write-response json/parse-string)))

(defn- msg
  "The JSON text of the message m."
  [m] (json/generate-string m))

(defn- request-map
  "A request to `method` with `params` and `id`, as a map."
  [method params id]
  (cond-> {"jsonrpc" "2.0" "id" id "method" method} (some? params) (assoc "params" params)))

(defn- request
  "A request to method with params, as JSON text."
  [method params & [id]]
  (msg (request-map method params (or id 1))))

(defn- with-store
  "f run with the CLI's store root in a fresh temporary directory."
  [f] (h/with-cli-root (h/temp-dir! "tik-mcp-wire") f))

(defn- counting-run
  "A CLI runner that answers every run with `answer` and counts the runs
  in the atom `calls`."
  [calls answer]
  (fn [_ _] (swap! calls inc) answer))

;; --------------------------------------------- behaviour that stays

(deftest initialize-answers-the-handshake
  (let [r (get (wire (request "initialize" {"protocolVersion" "2025-03-26"})) "result")]
    (is (= "2025-03-26" (get r "protocolVersion")))
    (is (= {"name" "tik" "version" "1"} (get r "serverInfo")))
    (doseq [c ["tools" "prompts" "completions" "logging" "resources"]]
      (is (= {} (get-in r ["capabilities" c])) c))
    (is (str/includes? (get r "instructions") "skill://tik/SKILL.md")))
  (is (string? (get-in (wire (request "initialize" {"protocolVersion" "1999-01-01"})) ["result" "protocolVersion"]))
      "an unknown revision gets one the server speaks"))

(deftest ping-answers-an-empty-result-in-the-legacy-era
  (is (= {"jsonrpc" "2.0" "id" 7 "result" {}} (wire (request "ping" nil 7)))))

(deftest tools-list-names-the-nine-tools-and-nothing-else
  (let [tools (get-in (wire (request "tools/list" nil)) ["result" "tools"])]
    (is (= ["tik_board" "tik_explain" "tik_actions" "tik_next" "tik_new" "tik_assert" "tik_attest"
            "tik_prepare" "tik_submit"]
           (mapv #(get % "name") tools)))
    (is (every? #(= #{"name" "description" "inputSchema" "annotations"} (set (keys %))) tools))
    (is (every? #(false? (get-in % ["inputSchema" "additionalProperties"])) tools)
        "the listed schema states that an unknown parameter is refused")
    (is (= {"tik_board" true "tik_explain" true "tik_actions" true "tik_next" true
            "tik_new" false "tik_assert" false "tik_attest" false
            "tik_prepare" true "tik_submit" false}
           (into {} (map (fn [t] [(get t "name") (get-in t ["annotations" "readOnlyHint"])])) tools)))))

(deftest a-tool-answers-in-its-result
  (with-store
    (fn []
      (let [r (get (wire (request "tools/call" {"name" "tik_board" "arguments" {}})) "result")]
        (is (false? (get r "isError")))
        (is (= "text" (get-in r ["content" 0 "type"]))))
      (testing "a blank required argument is refused by tik"
        (let [r (get (wire (request "tools/call" {"name" "tik_explain" "arguments" {"ticket" " "}})) "result")]
          (is (true? (get r "isError")))
          (is (= "missing required argument(s): ticket" (get-in r ["content" 0 "text"])))))
      (testing "a missing, mistyped or unknown argument by briko, before the tool runs"
        (doseq [args [{} {"ticket" 5} {"ticket" "x" "bogus" "y"}]]
          (let [r (get (wire (request "tools/call" {"name" "tik_explain" "arguments" args})) "result")]
            (is (true? (get r "isError")) (pr-str args))))))))

(deftest a-tool-call-passes-the-agents-text-behind-a-lone-double-dash
  (is (= ["new" "--title=--x" "--repo=tik" "--published-only" "--actor=agent-x" "--format=json" "--" "--edn"]
         (vec (mcp/tool-argv "tik_new" {"process" "--edn" "title" "--x" "repo" "tik"} "agent-x"))))
  (is (= ["agent" "--actor=a" "--format=json" "--" "set" "t" "k=v"]
         (vec (mcp/tool-argv "tik_assert" {"ticket" "t" "key" "k" "value" "v"} "a"))))
  (is (some #{"--no-repo"} (mcp/tool-argv "tik_new" {"process" "p" "title" "t"} "a"))))

(deftest server-discover-answers-a-modern-client
  (let [r (get (wire (request "server/discover" {"_meta" modern-meta})) "result")]
    (is (some #{"2026-07-28"} (get r "supportedVersions")))
    (is (= 300000 (get r "ttlMs")))
    (is (= "public" (get r "cacheScope")))
    (is (= "complete" (get r "resultType")))
    (is (str/includes? (get r "instructions") "skill://tik/SKILL.md"))))

(deftest modern-refusals-carry-their-status
  (testing "an unknown method"
    (let [{:keys [response status]} (handle-message (request "nope/nothing" {"_meta" modern-meta}))]
      (is (= 404 status))
      (is (= -32601 (get-in response [:error :code])))
      (is (= 1 (:id response)))))
  (testing "an unsupported revision"
    (let [{:keys [response status]} (handle-message
                                     (request "tools/list" {"_meta" (assoc modern-meta "io.modelcontextprotocol/protocolVersion" "2099-01-01")}))]
      (is (= 400 status))
      (is (= -32022 (get-in response [:error :code])))
      (is (= "2099-01-01" (get-in response [:error :data :requested])))))
  (testing "headers that differ from the body"
    (let [line (request "tools/list" {"_meta" modern-meta})
          headers {"mcp-protocol-version" "2026-07-28" "mcp-method" "tools/call"}
          {:keys [response status]} (handle-message line headers)]
      (is (= 400 status))
      (is (= -32020 (get-in response [:error :code])))))
  (testing "matching headers, the name mirrored in the Base64 sentinel form"
    (let [line (request "resources/read" {"_meta" modern-meta "uri" "skill://tik/SKILL.md"})
          b64 (.encodeToString (java.util.Base64/getEncoder) (.getBytes "skill://tik/SKILL.md" "UTF-8"))
          headers {"mcp-protocol-version" "2026-07-28" "mcp-method" "resources/read"
                   "mcp-name" (str "=?base64?" b64 "?=")}
          {:keys [response status]} (handle-message line headers)]
      (is (= 200 status))
      (is (seq (get-in response [:result :contents]))))))

(deftest a-legacy-notification-writes-nothing
  (is (nil? (:response (handle-message (msg {"jsonrpc" "2.0" "method" "notifications/initialized"}))))))

(deftest a-message-up-to-one-mebibyte-is-read
  (let [head "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"p\":\""
        tail "\"}"
        pad (- limit (count head) (count tail))
        exact (str head (str/join (repeat pad "a")) tail)
        over (str head (str/join (repeat (inc pad) "a")) tail)]
    (is (= limit (count (.getBytes exact "UTF-8"))))
    (is (= {} (:result (:response (handle-message exact)))) "exactly the limit is read")
    (is (= -32700 (get-in (handle-message over) [:response :error :code])) "one byte more is refused")))

(defn- stdio-lines
  "What the stdio server writes for `input`, parsed, in the order it
  wrote them, with `overrides` over the test options."
  [input overrides]
  (let [port (stdio-fake/port input)]
    (mcp/serve-stdio (assoc (test-options overrides) :port port))
    (mapv json/parse-string (stdio-fake/written port))))

(defn- stdio-dialogue
  "What the stdio server writes, parsed, when a client sends each of the
  message maps `msgs` in turn and waits for the answer of each request
  before it sends the next, as a client does whose next request depends
  on the last answer. `overrides` go over the test options."
  [msgs overrides]
  (let [port (stdio-fake/pipe)
        done (future (mcp/serve-stdio (assoc (test-options overrides) :port port)))]
    (doseq [m msgs]
      (stdio-fake/feed! port (msg m))
      (when (contains? m "id")
        (stdio-fake/await-written port (fn [w] (some #(= (get m "id") (get (json/parse-string %) "id")) w)) 5000)))
    (stdio-fake/end! port)
    (deref done 5000 ::timeout)
    (mapv json/parse-string (stdio-fake/written port))))

(deftest stdio-answers-one-line-per-request-and-survives-garbage
  (with-store
    (fn []
      (let [lines (stdio-lines (str (request "initialize" {} 1) "\n"
                                    "not json {{{\n"
                                    (msg {"jsonrpc" "2.0" "method" "notifications/initialized"}) "\n"
                                    (request "tools/list" nil 99) "\n")
                               nil)
            by-id (group-by #(get % "id") lines)]
        (is (= 3 (count lines)) "the notification writes nothing")
        (is (= #{1 nil 99} (set (keys by-id))))
        (is (= -32700 (get-in (first (by-id nil)) ["error" "code"])))))))

(deftest stdio-refuses-an-over-long-line-and-reads-the-next
  (let [[first-line second-line] (stdio-lines (str "{\"p\":\"" (str/join (repeat (+ limit 10) "a")) "\"}\n"
                                                   (request "ping" nil 2) "\n")
                                              nil)]
    (is (= -32700 (get-in first-line ["error" "code"])))
    (is (= "too-large" (get-in first-line ["error" "data" "rule"])))
    (is (= 2 (get second-line "id")))
    (is (= {} (get second-line "result")))))

(deftest a-refusal-reaches-the-client-as-a-log-message-at-the-level-it-set
  (let [run (constantly {:exit 1 :out "" :err "refused: not admitted"})
        lines (stdio-dialogue [(request-map "initialize" {"protocolVersion" "2025-11-25"} 1)
                               (request-map "logging/setLevel" {"level" "warning"} 2)
                               (request-map "tools/call" {"name" "tik_actions" "arguments" {"ticket" "t"}} 3)]
                              {:run run})
        logged (filter #(= "notifications/message" (get % "method")) lines)]
    (is (= [{"level" "warning" "logger" "tik" "data" {"tool" "tik_actions" "refused" "refused: not admitted"}}]
           (mapv #(get % "params") logged)))
    (is (true? (get-in (last lines) ["result" "isError"])))))

(deftest what-a-successful-call-printed-on-stderr-is-logged-at-notice
  (let [run (constantly {:exit 0 :out "[]" :err "note: looks like another ticket"})
        lines (stdio-dialogue [(request-map "initialize" {"protocolVersion" "2025-11-25"} 1)
                               (request-map "logging/setLevel" {"level" "debug"} 2)
                               (request-map "tools/call" {"name" "tik_board" "arguments" {}} 3)]
                              {:run run})]
    (is (= ["notice"] (keep #(get-in % ["params" "level"]) (filter #(= "notifications/message" (get % "method")) lines))))
    (is (= "[]" (get-in (last lines) ["result" "content" 0 "text"])))))

;; ------------------------------------------- behaviour of briko.mcp

(deftest a-notification-runs-no-tool
  (let [calls (atom 0)
        srv (mcp/server (test-options {:run (counting-run calls {:exit 0 :out "[]" :err ""})}))]
    (is (nil? (wire srv (msg {"jsonrpc" "2.0" "method" "tools/call"
                              "params" {"name" "tik_board" "arguments" {}}})))
        "a notification is never answered")
    (is (zero? @calls) "and runs nothing")))

(deftest an-unknown-method-is-not-found-in-the-legacy-era-too
  (let [r (wire (request "nope/nothing" nil 5))]
    (is (= 5 (get r "id")))
    (is (= -32601 (get-in r ["error" "code"])))
    (is (nil? (get r "result")))))

(deftest an-unknown-tool-or-non-object-arguments-are-invalid-params
  (let [calls (atom 0)
        srv (mcp/server (test-options {:run (counting-run calls {:exit 0 :out "" :err ""})}))
        r (wire srv (request "tools/call" {"name" "no_such_tool"}))]
    (is (= -32602 (get-in r ["error" "code"])))
    (is (str/includes? (get-in r ["error" "message"]) "no_such_tool"))
    (is (zero? @calls)))
  (is (= -32602 (get-in (wire (request "tools/call" {"name" "tik_explain" "arguments" "x"})) ["error" "code"])))
  (is (= -32602 (get-in (wire (request "tools/call" {"arguments" {}})) ["error" "code"]))))

(deftest a-malformed-envelope-is-an-invalid-request
  (testing "a JSON value that is not an object"
    (doseq [line ["[1,2,3]" "5" "null" "\"s\""]]
      (let [r (wire line)]
        (is (= -32600 (get-in r ["error" "code"])) line)
        (is (nil? (get r "id")) line))))
  (testing "no jsonrpc 2.0"
    (is (= -32600 (get-in (wire (msg {"id" 1 "method" "ping"})) ["error" "code"]))))
  (testing "a method that is not a string"
    (is (= -32600 (get-in (wire (msg {"jsonrpc" "2.0" "id" 1 "method" 9})) ["error" "code"]))))
  (testing "an id that is neither string nor integer is answered with a null id"
    (let [r (wire (msg {"jsonrpc" "2.0" "id" true "method" "ping"}))]
      (is (= -32600 (get-in r ["error" "code"])))
      (is (contains? r "id"))
      (is (nil? (get r "id")))))
  (testing "params that are not an object"
    (is (= -32602 (get-in (wire (msg {"jsonrpc" "2.0" "id" 1 "method" "ping" "params" [1]})) ["error" "code"])))))

(deftest a-parse-error-names-the-rule-and-quotes-no-input
  (let [marker (str "m" (random-uuid))]
    (doseq [[line rule] [[(str "{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":2,\"method\":\"" marker "\"}") "duplicate-key"]
                         [(str "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" marker "\"} {}") "trailing-value"]
                         [(str "{\"" marker "\"") "malformed"]]]
      (let [r (wire line)]
        (is (= -32700 (get-in r ["error" "code"])) line)
        (is (= rule (get-in r ["error" "data" "rule"])) line)
        (is (str/starts-with? (get-in r ["error" "message"]) "parse error: ") line)
        (is (not (str/includes? (json/generate-string r) marker)) line)))))

;; ------------------------------------------------------------ over /mcp

(def ^:private config {:token (str/join (repeat 2 (str/replace (str (random-uuid)) "-" ""))) :port 7777})

(def ^:private endpoint (delay (mcp/http-endpoint config {:sign (constantly (sm/unsigned "test"))})))

(defn- post
  "The response of /mcp to a POST of body with the bearer token and headers."
  [body & [headers]]
  (@endpoint {:request-method :post
              :headers (merge {"authorization" (str "Bearer " (:token config))} headers)
              :body body}))

(deftest an-http-body-over-the-limit-is-refused-without-reading-it-whole
  (let [bytes-read (atom 0)
        body (proxy [java.io.InputStream] []
               (read
                 ([] (swap! bytes-read inc) (int \a))
                 ([^bytes b] (java.util.Arrays/fill b (byte (int \a))) (swap! bytes-read + (alength b)) (alength b))
                 ([^bytes b off len]
                  (java.util.Arrays/fill b (int off) (int (+ off len)) (byte (int \a)))
                  (swap! bytes-read + len)
                  len)))
        {:keys [status]} (post body)]
    (is (= 413 status))
    (is (<= @bytes-read (+ limit 65536)) "an endless body is read only past the limit")))

(deftest an-http-body-within-the-limit-is-answered-in-its-session
  (let [init (post (request "initialize" {"protocolVersion" "2025-11-25"} 1))
        sid (get-in init [:headers "Mcp-Session-Id"])
        {:keys [status body]} (post (ByteArrayInputStream. (.getBytes ^String (request "ping" nil 3) "UTF-8"))
                                    {"mcp-session-id" sid})]
    (is (string? sid) "initialize opens a legacy session")
    (is (= 200 status))
    (is (= {"jsonrpc" "2.0" "id" 3 "result" {}} (json/parse-string body)))
    (testing "a legacy request outside a session is refused"
      (is (= 400 (:status (post (request "ping" nil 4)))))
      (is (= 404 (:status (post (request "ping" nil 5) {"mcp-session-id" "no-such-session"})))))))

;; ------------------------------------------------------------ the prompt

(def ^:private frontier
  [{"stage" "proposed" "missing" [{"reason" "fact/missing" "path" ["pr" "url"]}] "hint" "kb/runbooks/p.md"}
   {"stage" "abandoned" "missing" [] "hint" "kb/runbooks/a.md"}])

(defn- scripted-run
  "A CLI runner answering `tik explain` with `explained` and `tik ls`
  with `listed`, recording each argv in the atom `seen`."
  [seen explained listed]
  (fn [argv _]
    (swap! seen conj (vec argv))
    (case (first argv)
      "explain" explained
      "ls" listed)))

(deftest prompts-list-names-work-ticket-and-its-argument
  (let [[p & more] (get-in (wire (request "prompts/list" nil)) ["result" "prompts"])]
    (is (empty? more))
    (is (= "work-ticket" (get p "name")))
    (is (= [{"name" "ticket" "description" "The ticket id, or a prefix naming one ticket" "required" true}]
           (get p "arguments")))))

(deftest work-ticket-hands-over-the-frontier-and-the-first-runbook
  (let [seen (atom [])
        runbooks (atom [])
        srv (mcp/server (test-options {:run (scripted-run seen {:exit 0 :out (json/generate-string frontier) :err ""} nil)
                                       :runbook (fn [root hint] (swap! runbooks conj [root hint]) "Open the pull request.")}))
        r (get (wire srv (request "prompts/get" {"name" "work-ticket" "arguments" {"ticket" "6e16dd33"}})) "result")
        text (get-in r ["messages" 0 "content" "text"])]
    (is (= [["explain" "--format=json" (str "--actor=" (or (System/getenv "TIK_ACTOR") "agent")) "--" "6e16dd33"]] @seen)
        "the frontier is the connection actor's, and the ticket travels behind a lone --")
    (is (= ["kb/runbooks/p.md"] (map second @runbooks)) "only the first stage's runbook is read")
    (is (= "user" (get-in r ["messages" 0 "role"])))
    (is (str/includes? text "Work tik ticket 6e16dd33."))
    (is (str/includes? text "\"fact/missing\""))
    (is (str/includes? text "The runbook of stage proposed (kb/runbooks/p.md):\n\nOpen the pull request."))))

(deftest work-ticket-says-when-it-cannot-read-the-runbook
  (is (str/includes? (mcp/work-ticket-text "t" frontier (constantly nil))
                     "The runbook of stage proposed is kb/runbooks/p.md, which this server cannot read."))
  (is (str/includes? (mcp/work-ticket-text "t" [{"stage" "s" "missing" []}] (constantly nil))
                     "No stage names a runbook.")))

(deftest work-ticket-refuses-a-ticket-the-cli-does-not-know
  (let [srv (mcp/server (test-options {:run (scripted-run (atom []) {:exit 1 :out "" :err "tik: no ticket matching 'zz'\n"} nil)}))
        e (get (wire srv (request "prompts/get" {"name" "work-ticket" "arguments" {"ticket" "zz"}})) "error")]
    (is (= -32602 (get e "code")))
    (is (= "tik explain: tik: no ticket matching 'zz'" (get e "message"))))
  (is (= -32602 (get-in (wire (request "prompts/get" {"name" "work-ticket" "arguments" {}})) ["error" "code"]))
      "a missing ticket is refused before the CLI runs")
  (is (= -32602 (get-in (wire (request "prompts/get" {"name" "work-ticket" "arguments" {"ticket" " "}})) ["error" "code"]))))

(deftest the-ticket-argument-completes-over-open-ticket-ids
  (let [listed [{"id" "6e16dd33-aaaa" "settled?" false} {"id" "6e99-settled" "settled?" true}
                {"id" "41ed74be-bbbb" "settled?" false} {"id" "6e00-cccc" "settled?" false}]
        complete (fn [run value]
                   (get-in (wire (mcp/server (test-options {:run run}))
                                 (request "completion/complete" {"ref" {"type" "ref/prompt" "name" "work-ticket"}
                                                                 "argument" {"name" "ticket" "value" value}}))
                           ["result" "completion" "values"]))
        run (scripted-run (atom []) nil {:exit 0 :out (json/generate-string listed) :err ""})]
    (is (= ["6e16dd33-aaaa" "6e00-cccc"] (complete run "6e")) "open tickets only, in board order")
    (is (= ["6e16dd33-aaaa" "41ed74be-bbbb" "6e00-cccc"] (complete run "")))
    (is (= [] (complete (scripted-run (atom []) nil {:exit 1 :out "" :err "no store"}) "6e"))
        "a board that cannot be read completes nothing")))

(deftest a-runbook-is-read-only-inside-the-store
  (let [root (h/temp-dir! "tik-mcp-runbook")
        outside (h/temp-dir! "tik-mcp-runbook-outside")
        dir (doto (java.io.File. (str root) "kb/runbooks") (.mkdirs))]
    (spit (java.io.File. dir "p.md") "the runbook")
    (spit (java.io.File. (str outside) "secret.md") "outside")
    (java.nio.file.Files/createSymbolicLink (.toPath (java.io.File. dir "link.md"))
                                            (.toPath (java.io.File. (str outside) "secret.md"))
                                            (make-array java.nio.file.attribute.FileAttribute 0))
    (java.nio.file.Files/createSymbolicLink (.toPath (java.io.File. (str root) "kb/out"))
                                            (.toPath (java.io.File. (str outside)))
                                            (make-array java.nio.file.attribute.FileAttribute 0))
    (is (= "the runbook" (mcp/read-runbook (str root) "kb/runbooks/p.md")))
    (doseq [hint ["kb/runbooks/missing.md" "../secret.md" "kb/runbooks/link.md" "kb/out/secret.md" "/etc/passwd" "kb/runbooks"]]
      (is (nil? (mcp/read-runbook (str root) hint)) hint))))

(deftest a-reader-port-hands-on-the-text-as-utf-8-without-splitting-a-pair
  (let [text (str "a" "😀" "ü\n" "😀")
        out (java.io.StringWriter.)
        port (mcp/reader-port (java.io.StringReader. text) out)
        buf (byte-array 8)
        read-all (loop [acc (java.io.ByteArrayOutputStream.)]
                   (let [n (stdio/read-bytes port buf)]
                     (if (neg? n)
                       (.toByteArray acc)
                       (do (.write acc buf 0 (int n)) (recur acc)))))]
    (is (= (seq (.getBytes ^String text "UTF-8")) (seq read-all))
        "an 8-byte buffer takes one char or one surrogate pair at a time, and the bytes are the text's")
    (stdio/write-line port "{\"id\":1}")
    (is (= "{\"id\":1}\n" (str out)))))
