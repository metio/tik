;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.effects-test
  "The sink armory: every adapter is a pure payload mapping (pinned
  here shape by shape), and the :command sink is the universal escape
  hatch — the webhook JSON piped to any program, tested end to end."
  (:require [tik.harness :as h]
            [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.effects]
            [briko.secret :as secret]))

(def ^:private payload #'tik.effects/effect-payload)

(def tr {:ticket #uuid "018f2f6e-7c1a-7000-8000-00000000beef"
         :title "printer on fire" :stage :escalated})

(deftest json-str-escapes-all-control-characters
  ;; a hostile title with raw CR/TAB/other control chars must produce
  ;; VALID JSON (RFC 8259 escapes U+0000–U+001F) — else a strict endpoint
  ;; 400s and, since post! ran :throw false, the effect was ledgered
  ;; as sent and never retried.
  (let [json-str #'tik.effects/json-str
        title (str "line1" \return "line2" \tab "x" (char 1))
        out (json-str {"title" title})]
    (is (map? (json/parse-string out)) "the emitted JSON parses")
    (is (not (str/includes? out (str \return))) "no raw CR in the output")
    (is (= title (get (json/parse-string out) "title")) "round-trips the value")))

(deftest post-failure-message-redacts-the-webhook-secret
  ;; a webhook path/query often IS the secret (Slack/Discord tokens live
  ;; in the URL path); the delivery-failure message is printed to stderr,
  ;; so it must carry only scheme+host, never the full URL.
  (let [redact #'tik.effects/redact-url]
    (is (= "https://hooks.slack.com"
           (redact "https://hooks.slack.com/services/T000/B000/XXXXsecretXXXX")))
    (is (= "https://host:9000" (redact "https://host:9000/hook?token=sekret")))
    (is (not (str/includes? (redact "https://x/y?token=sekret") "sekret")))))

(deftest email-message-strips-header-injection
  ;; a display title carrying CR/LF must not forge a new header (Bcc:)
  ;; that `sendmail -t` would honor (RFC 5322 header injection).
  (let [em #'tik.effects/email-message
        msg (em {:to "ops@x" :from "tik@x"}
                {:ticket "id1"
                 :title (str "Pwned" \return \newline "Bcc: evil@x") :stage :s}
                "body")
        headers (take-while (complement str/blank?) (str/split-lines msg))]
    (is (not-any? #(str/starts-with? % "Bcc:") headers)
        "the CRLF in the title cannot split off a Bcc header")))

(deftest every_adapter_speaks_its_service's_shape
  (testing "text-in-a-field family"
    (is (= "text" (-> (payload {:type :slack} tr) keys first)))
    (is (= "content" (-> (payload {:type :discord} tr) keys first)))
    (doseq [t [:mattermost :rocketchat :googlechat]]
      (is (contains? (payload {:type t} tr) "text") (str t))))
  (testing "addressed services take their addressing from the sink"
    (is (= "alerts" (get (payload {:type :ntfy :topic "alerts"} tr) "topic")))
    (is (= "42" (get (payload {:type :telegram :chat-id "42"} tr) "chat_id")))
    (is (= ["tok" "usr"]
           ((juxt #(get % "token") #(get % "user"))
            (payload {:type :pushover :token "tok" :user "usr"} tr)))))
  (testing "alerting services carry a stable dedup identity"
    (is (str/includes? (get (payload {:type :opsgenie} tr) "alias")
                       ":escalated"))
    (is (= "tik_stage_reached"
           (get-in (first (payload {:type :alertmanager} tr))
                   ["labels" "alertname"]))))
  (testing "a title cannot mention anybody or form a Slack link"
    (let [tr (assoc tr :title "<!channel> & <https://evil.example|go>")]
      (is (= "tik: \"&lt;!channel&gt; &amp; &lt;https://evil.example|go&gt;\" reached :escalated (018f2f6e)"
             (get (payload {:type :slack} tr) "text")))
      (is (= {"parse" []} (get (payload {:type :discord} tr) "allowed_mentions")))
      (is (= {} (get (payload {:type :matrix} tr) "m.mentions")))))
  (testing "a sink missing its addressing is refused before anything is sent"
    (doseq [sink [{:type :ntfy} {:type :ntfy :topic "a/b"} {:type :pushover :token "tok"} {:type :telegram}]]
      (is (thrown? clojure.lang.ExceptionInfo (payload sink tr)) (pr-str sink))))
  (testing "PagerDuty takes the sink's routing key"
    (is (= "rk" (get (payload {:type :pagerduty :routing-key "rk"} tr) "routing_key"))))
  (testing "the fallback is the stable webhook contract"
    (is (= #{"ticket" "title" "stage" "text"}
           (set (keys (payload {:type :something-new} tr)))))))

(deftest ^{:ci-full "babashka signs through openssl, and the LibreSSL of macOS has no ML-DSA"} the_command_sink_pipes_webhook_json_to_any_program
  (let [root (h/temp-dir! "tik-fx")
        outfile (io/file root "received.json")
        tik! (fn [& args]
               (:out (apply h/tik! {:root root :actor "seb"} args)))
        id (str/trim (tik! "new" "track" "--title" "command sink"))]
    (spit (io/file root "effects.edn")
          (pr-str {:sinks [{:type :command
                            :command ["sh" "-c" (str "cat >> " outfile)]}]}))
    (tik! "effects" "run" "--config" (str (io/file root "effects.edn")))
    (let [msg (json/parse-string (slurp outfile))]
      (is (= id (get msg "ticket")))
      (is (= "command sink" (get msg "title")))
      (is (= ":open" (get msg "stage"))))
    (testing "the ledger makes redelivery a no-op"
      (tik! "effects" "run" "--config" (str (io/file root "effects.edn")))
      (is (= 1 (count (str/split-lines (slurp outfile))))))))

(deftest templates_put_the_message_in_the_sink's_words
  (testing "any sink may carry a :template with {{placeholders}}"
    (is (= "🔥 printer on fire hit :escalated — tik 018f2f6e"
           (get (payload {:type :matrix
                          :template "🔥 {{title}} hit {{stage}} — tik {{short}}"}
                         tr)
                "body"))))
  (testing "addressed adapters adopt the template too"
    (is (= "printer on fire::escalated"
           (get (payload {:type :ntfy :topic "t"
                          :template "{{title}}:{{stage}}"} tr)
                "message"))))
  (testing "the full ticket id is available when needed"
    (is (str/includes?
         (get (payload {:type :slack :template "{{ticket}}"} tr) "text")
         "018f2f6e-7c1a-7000-8000-00000000beef"))))

(deftest a_title_holding_a_placeholder_arrives_as_written
  ;; the title is written by whoever writes the ticket; filling the
  ;; template in one pass keeps its text out of the other placeholders
  (let [hostile (assoc tr :title "{{stage}} {{ticket}} {{short}}")]
    (is (= "{{stage}} {{ticket}} {{short}} reached :escalated"
           (get (payload {:type :slack :template "{{title}} reached {{stage}}"} hostile) "text")))
    (is (= "tik: \"{{stage}} {{ticket}} {{short}}\" reached :escalated (018f2f6e)"
           (get (payload {:type :slack} hostile) "text"))))
  (testing "a placeholder tik does not fill stays as written"
    (is (= "printer on fire {{actor}}" (get (payload {:type :slack :template "{{title}} {{actor}}"} tr) "text")))))

(deftest a_whole_sink_resolves_its_secrets_before_firing
  ;; every secret-bearing field of a sink — not just headers — flows
  ;; through the unified resolver (briko.secret): a webhook :url, a :token,
  ;; and header values may each be a literal, {:env …}, {:command …}, or
  ;; {:file …}. The exhaustive per-source behavior lives in secret-test;
  ;; here we pin that the effects layer resolves the sink as a whole.
  (let [resolved (secret/resolve-secrets
                  {:type :opsgenie
                   :url {:command ["printf" "https://api.opsgenie.com/hook"]}
                   :headers {"Authorization" {:command ["printf" "GenieKey s3cret\nx"]}
                             "X-Env" {:env "PATH"}
                             "X-Static" "literal"}})]
    (is (= "https://api.opsgenie.com/hook" (:url resolved)))
    (is (= "GenieKey s3cret" (get-in resolved [:headers "Authorization"]))
        "{:command} takes the first stdout line, trimmed")
    (is (= (System/getenv "PATH") (get-in resolved [:headers "X-Env"])))
    (is (= "literal" (get-in resolved [:headers "X-Static"])))
    (testing "an unset variable fails loudly, naming the field"
      (is (thrown-with-msg?
           Exception #"TIK_TEST_SURELY_UNSET"
           (secret/resolve-secrets {:headers {"X-Key" {:env "TIK_TEST_SURELY_UNSET"}}}))))))
