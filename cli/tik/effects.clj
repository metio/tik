;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.effects
  "The outbound alerts bridge (ADR 0019): derived stage transitions
  fanned to slack/discord/webhook/email/command/... sinks. Each sink is a
  pure payload mapping; the :command sink pipes the webhook JSON to any
  program; secrets in any sink field resolve through briko.secret at send
  time. Delivery state is disposable — the ledger makes it at-least-once,
  and truth is never touched."
  (:require [briko.http :as http]
            [briko.notify :as notify]
            [briko.process :as proc]
            [briko.secret :as secret]
            [briko.template :as template]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [read-edn-file]]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [all-ticket-ctx die display-title exit! now
                                  root the-store]]
            [tik.explain :as explain]
            [tik.render :refer [sid]]
            [tik.stage :as stage]
            [tik.text :refer [safe-name]]))

(defn render-template
  "{{ticket}} {{short}} {{title}} {{stage}} in the sink's own words —
  every sink may carry a :template; the default reads like a log line.
  briko.template fills them in one pass, so a title holding {{stage}}
  arrives as written; any other {{name}} stays as written."
  [tpl {:keys [ticket title stage]}]
  (template/render (str tpl)
                   {:ticket (str ticket) :short (str (sid ticket)) :title (str title) :stage (str stage)}
                   {:delimiters :double :keys #{:ticket :short :title :stage} :unknown :keep}))

(defn- service-options
  "The briko.notify options of a sink of `type` for the transition: its
  addressing from the sink, the rest from the ticket and stage. nil for a
  service that takes none."
  [type sink {:keys [ticket title stage]}]
  (case type
    :ntfy {:topic (:topic sink) :title (str "tik: " title)}
    :gotify {:title (str "tik: " title)}
    :pushover {:token (:token sink) :user (:user sink)}
    :telegram {:chat-id (:chat-id sink)}
    :opsgenie {:alias (str ticket ":" stage) :source "tik"}
    :alertmanager {:labels {"alertname" "tik_stage_reached"
                            "ticket" (str ticket)
                            "stage" (str stage)}}
    :pagerduty (cond-> {:source "tik" :severity "info"}
                 (:routing-key sink) (assoc :routing-key (:routing-key sink)))
    nil))

(defn effect-payload
  "One derived transition in each service's native shape, built by
  briko.notify: Slack's text cannot form a link or a mention, Discord and
  Matrix mention nobody, and a text over a service's limit or a sink
  missing its addressing is refused (the sink counts as failed and the
  effect is retried on the next run). Credentials, addressing and message
  :template come from the sink's own config. ntfy and Gotify say \"reached
  <stage>\" under a \"tik: <title>\" title unless the sink has a template.
  A type briko.notify does not know gets the stable :webhook shape."
  [{:keys [type] :as sink} {:keys [ticket title stage] :as tr}]
  (let [text (render-template
              (or (:template sink)
                  "tik: \"{{title}}\" reached {{stage}} ({{short}})")
              tr)]
    (if (contains? notify/builders type)
      (notify/payload type
                      (if (and (#{:ntfy :gotify} type) (not (:template sink)))
                        (str "reached " stage)
                        text)
                      (service-options type sink tr))
      {"ticket" (str ticket) "title" title
       "stage" (str stage) "text" text})))

(defn email-message
  "RFC822 text asking a human for what the stage needs. Association is
  carried three ways, robust first: a tik-shaped Message-ID (the
  sender's client threads on it via In-Reply-To/References, so a plain
  reply routes back with no cooperation), an explicit X-Tik-Ticket
  header (for filters/clients), and the [tik <id>] subject tag (the
  human-visible fallback). The body renders explain and teaches the
  reply convention — the email IS a capability-scoped view of the same
  derivation."
  [{:keys [to from]} {:keys [ticket title stage]} explain-text]
  (let [;; a header value must carry no CR/LF — else a hostile title
        ;; injects a new header (Bcc: attacker@…) that `sendmail -t`
        ;; honors (RFC 5322 header injection). Collapse them.
        h #(str/replace (str %) #"[\r\n]+" " ")
        title (h title)]
   (str "To: " (h to) "\r\n"
       "From: " (h (or from "tik")) "\r\n"
       ;; the ticket id is ENCODED in the Message-ID (per stage, so each
       ;; notification is a distinct message), never a stored map — a
       ;; reply's In-Reply-To carries it straight back to ticket-ref-of
       "Message-ID: <tik." ticket "." (name stage) "@tik.local>\r\n"
       "X-Tik-Ticket: " ticket "\r\n"
       ;; loop citizenship: this IS an automatic message (RFC 3834), so a
       ;; well-behaved recipient MUST NOT auto-reply to it — and X-Tik-Loop
       ;; makes our own mail unmistakable if it ever returns to the inbox.
       "Auto-Submitted: auto-generated\r\n"
       "X-Tik-Loop: " ticket "\r\n"
       "Subject: [tik " ticket "] " title " — " stage "\r\n"
       "\r\n"
       "\"" title "\" reached " stage " and needs something only you"
       " can provide.\r\n\r\n"
       explain-text
       "\r\nReply to this email. Lines like\r\n\r\n"
       "  tik> key=value\r\n\r\n"
       "become facts on the ticket (everything else is kept as a"
       " comment), and the process moves on the moment the facts"
       " arrive.\r\n")))

(defn json-str
  "Tiny JSON emitter for the flat payloads above — no dependency."
  [x]
  (cond
    (map? x) (str "{" (str/join "," (for [[k v] x]
                                      (str (json-str (str k)) ":" (json-str v))))
                  "}")
    (sequential? x) (str "[" (str/join "," (map json-str x)) "]")
    (string? x) (str "\"" (-> x (str/replace "\\" "\\\\")
                               (str/replace "\"" "\\\"")
                               ;; RFC 8259: EVERY control char U+0000–U+001F
                               ;; must be escaped, not just \n — a raw CR/TAB
                               ;; in a hostile title else emits invalid JSON.
                               (str/replace #"[\u0000-\u001f]"
                                            (fn [c]
                                              (case c
                                                "\n" "\\n" "\r" "\\r" "\t" "\\t"
                                                (format "\\u%04x"
                                                        (int (.charAt ^String c 0)))))))
                     "\"")
    :else (str x)))

(defn redact-url
  "scheme://host[:port] of a sink URL — a webhook path/query often IS the
  secret (Slack/Discord tokens live in the path), so the full URL must
  never reach a printed error or the ledger; only the endpoint identity."
  [url]
  (try (let [u (java.net.URI/create (str url))]
         (str (.getScheme u) "://" (.getHost u)
              (when (pos? (.getPort u)) (str ":" (.getPort u)))))
       (catch Exception _ "the sink URL")))

(def ^:private post-options
  "How a webhook POST is sent through briko.http: within one minute, a
  response body of at most 16 MiB, up to five redirects (credentials
  dropped across origins), and plain http allowed, since a self-hosted
  endpoint on the local network often has no certificate."
  {:as :bytes
   :timeout-ms 60000
   :max-redirects 5
   :allow-insecure-http? true})

(defn post!
  "POST the JSON `body` to `url` through briko.http, carried by the
  briko.http Transport `transport` (the JDK client when nil). Extra
  headers come from the sink's :headers — enough for every
  token-authenticated service (opsgenie's GenieKey, gotify's
  X-Gotify-Key, bearer tokens) without tik ever storing credentials
  anywhere but the operator's own config or, via {:env \"NAME\"} values,
  the process environment.

  A non-2xx answer (429/400/5xx) is a DELIVERY FAILURE: it throws, so the
  caller counts it failed and leaves the ledger unmarked (retry next run)
  instead of ledgering it as sent (at-least-once, ADR 0019). So does a
  briko.http refusal (unreachable, timed out, too large). Every message
  carries only the redacted endpoint, because the full URL can hold a
  webhook secret and the message is printed to stderr."
  ;; `headers` arrive already secret-resolved (the whole sink is resolved
  ;; before dispatch), so this only merges the content type.
  ([url body headers] (post! url body headers nil))
  ([url body headers transport]
   (let [r (try (http/request :post (str url)
                              (assoc post-options
                                     :headers (merge {"Content-Type" "application/json"} headers)
                                     :body body
                                     :transport transport))
                (catch clojure.lang.ExceptionInfo e
                  (if (http/refusal? e)
                    (throw (ex-info (str "POST " (redact-url url) " failed ("
                                         (name (:type (ex-data e))) ")")
                                    {:host (redact-url url) :type (:type (ex-data e))}))
                    (throw e))))]
     (when-not (<= 200 (long (:status r)) 299)
       (throw (ex-info (str "POST " (redact-url url) " → HTTP " (:status r))
                       {:status (:status r) :host (redact-url url)})))
     r)))

(def sink-timeout-ms
  "How long an :email or :command sink's program may run before it and its
  process tree are killed: one minute, briko.process's default. A wedged
  sendmail then counts as one failed delivery instead of holding the run."
  60000)

(defn- sink-problem
  "Why the briko.process result `r` of a sink program is a failed
  delivery, or nil when it exited 0."
  [r]
  (cond
    (:timed-out? r) (str "ran longer than " (quot (long sink-timeout-ms) 1000) " s and was stopped")
    (not (zero? (long (:exit r)))) (str/trim (str "exit " (:exit r) " " (:err r)))
    :else nil))

(defn cmd-effects
  "effects run [--config effects.edn] [--dry-run]
  Fire configured sinks for every newly derived stage transition.
  Config: {:sinks [{:type :slack :url \"…\"} …] :stages #{:landed}}
  (:stages optional — default every transition). Idempotent via
  content-hashed effect keys in .effects-sent; at-least-once on ledger
  loss, exactly what ADR 0019 promises.

  The key is (ticket, stage, sink identity) and deliberately carries NO
  head: a head moves with every appended event, so keying on it would
  re-notify the same stage on every later write. The ledger it is
  checked against is LOCAL, so the dedup is per-runner — run one effect
  runner per estate, or give it the per-pipeline delivery lease ADR 0021
  admits as its one coordination exception.

  Every program a sink or a {:command} secret names runs through the
  briko.process Runner `runner` (the local one when nil), and every
  webhook goes through the briko.http Transport `transport` (the JDK
  client when nil)."
  [{:keys [pos opts runner transport]}]
  (when-not (= "run" (first pos))
    (die "usage: tik effects run [--config effects.edn] [--dry-run]"))
  (let [cfg-file (or (:config opts) (str (io/file (root) "effects.edn")))
        _ (when-not (.exists (io/file cfg-file))
            (die "no effects config:" cfg-file))
        {:keys [sinks stages]} (read-edn-file (io/file cfg-file))
        ledger-file (io/file (root) ".effects-sent")
        sent (if (.exists ledger-file)
               (set (str/split-lines (slurp ledger-file)))
               #{})
        s (the-store)
        fired (atom 0)
        failed (atom 0)]
    (doseq [{:keys [id events state process roles]} (all-ticket-ctx s)
            :let [t (now)
                  folded (stage/evolve process events roles t)
                  ;; the timeline holds one entry per event, each derived
                  ;; at that event's own :at; a stage reached because time
                  ;; alone passed since the last event (:elapsed-since)
                  ;; appears in none of them, so the frontier at `t` joins
                  ;; as one final entry
                  timeline (conj (:timeline folded)
                                 {:reached (stage/reached-set
                                            process (:state folded) t roles
                                            (:sticky-ever folded))})
                  transitions
                  (distinct
                   (for [[prev entry] (map vector (cons nil timeline) timeline)
                         stage-id (sort-by str (remove (:reached prev #{})
                                                       (:reached entry)))
                         :when (or (nil? stages) (contains? stages stage-id))]
                     {:ticket id :title (display-title state) :stage stage-id}))]
            tr transitions
            sink sinks
            :let [key (canonical/sha256-hex
                       (pr-str [(:ticket tr) (:stage tr)
                                (:type sink) (:url sink) (:to sink)
                                (:command sink) (:topic sink)
                                (:chat-id sink)]))]
            :when (not (contains? sent key))]
      (if (:dry-run opts)
        (println "would send" (safe-name (:type sink)) "<-"
                 (str (sid (:ticket tr)) " " (:stage tr)))
        ;; one dead endpoint must not abandon the other sinks: failures
        ;; report and count, the ledger stays unmarked (retry next run),
        ;; the loop continues — at-least-once, per sink
        (try
          ;; resolve secrets ONLY now, at real send: any sink field (a
          ;; webhook :url, pushover :token/:user, a header value) may be a
          ;; {:env}/{:command}/{:file} spec (briko.secret). The dedup key
          ;; above hashes the UNRESOLVED sink, so a rotated secret keeps
          ;; the same effect identity and a dry-run never calls `pass`.
          (let [sink (secret/resolve-secrets nil sink {:runner runner})]
          (case (:type sink)
              ;; sendmail-compatible: the :command reads RFC822 on stdin
              ;; (default sendmail -t); MTA-agnostic like the inbound
              ;; bridge — procmail in, sendmail out, tik stays porcelain
              :email
              (let [text (email-message
                          sink tr
                          (explain/render
                           (explain/explain process events (now) roles)))
                    cmdv (or (:command sink) ["sendmail" "-t"])
                    r (proc/run cmdv {:in text :timeout-ms sink-timeout-ms :runner runner})]
                ;; throw, don't die: die -> System/exit would abort the
                ;; WHOLE run (remaining sinks/tickets) on the native binary;
                ;; the catch below counts this one failed and continues
                (when-let [problem (sink-problem r)]
                  (throw (ex-info (str "email sink failed: " problem)
                                  {:sink :email}))))
              ;; the universal escape hatch: the webhook JSON on stdin
              ;; to ANY program — notify-send wrappers, SMS gateways,
              ;; syslog, a shop's existing paging script
              :command
              (let [r (proc/run (:command sink)
                                {:in (json-str
                                      (effect-payload
                                       (assoc sink :type :webhook)
                                       tr))
                                 :timeout-ms sink-timeout-ms
                                 :runner runner})]
                (when-let [problem (sink-problem r)]
                  (throw (ex-info (str "command sink failed: " problem)
                                  {:sink :command}))))
              (post! (:url sink) (json-str (effect-payload sink tr))
                     (:headers sink) transport)))
              (spit ledger-file (str key "\n") :append true)
              (swap! fired inc)
              (println "sent" (safe-name (:type sink)) "<-"
                       (str (sid (:ticket tr)) " "
                            (:stage tr)))
          (catch Exception e
            (swap! failed inc)
            (binding [*out* *err*]
              (println (str "failed " (safe-name (:type sink)) " <- "
                            (sid (:ticket tr)) " " (:stage tr)
                            ": " (ex-message e)
                            " — will retry next run")))))))
    (when-not (:dry-run opts)
      (println @fired "effect(s) fired — delivery state is disposable,"
               "truth untouched")
      (when (pos? @failed)
        (println @failed "delivery failure(s) — unmarked in the ledger,"
                 "next run retries")
        (exit! 1)))))

(declare verify-roots)
