;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.bridge-ingest-test
  "Email ingestion must be atom-bomb proof: loop-safe (our own mail and
  auto-replies never provoke another reply — the Odoo failure mode),
  idempotent (re-polling a message is a no-op), and TOTAL over hostile
  input (every message is attacker-controlled; a bad one skips with a
  clean message, never a crash or a cascade).

  Example tests pin each guard; the property tests hammer the invariants
  over thousands of synthetic emails. Scale the soak with
  TIK_MAIL_FUZZ_N (default 200) — set it to 40000 for a real pounding."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [clojure.test.check :as tc]
            [tik.bridge :as bridge]
            [tik.cli]
            [tik.cli-core :as core]
            [tik.harness :as h]
            [tik.imap]
            [tik.pop3]
            [tik.replica-store :as replica]
            [tik.mail :as mail]
            [tik.reduce :as reduce]
            [tik.stage :as stage]
            [tik.store.protocol :as store])
  (:import (java.time Duration Instant ZoneOffset)
           (java.time.format DateTimeFormatter)
           (java.time.temporal ChronoUnit)))

(defn- fuzz-n []
  (or (some-> (System/getenv "TIK_MAIL_FUZZ_N") parse-long) 200))

(def ^:private cfg {:process :track :default-actor "inbound"})
(def ^:private dkim-cfg
  {:process :track :default-actor "inbound"
   :dkim {:require true :authserv-id "mx.example"}})

(defn- ingest [root store config raw]
  (h/with-cli-root root (fn [] (bridge/ingest-message! store config raw {}))))

(defn- event-count [store]
  (reduce + 0 (map #(count (store/events store %)) (store/ticket-ids store))))

(defn- artifacts-for [root store id]
  (h/with-cli-root root #(:artifacts (:state (tik.cli-core/ticket-ctx store id)))))

;; ---------------------------------------------------------------- fixtures

(def ^:private our-mid "<tik.12af5062-fe68-44e2-9727-da6e33cbee52.received@tik.local>")

(defn- email
  "Assemble a raw RFC822 message from named parts (nil parts are omitted).
  `:received` is a vector of Received values. A message that names neither
  it nor `:date` gets a fresh Received; `[]` leaves it without any time."
  [{:keys [from subject msgid date received irt xtik ar body loop-hdrs ctype cte]}]
  (str/join "\r\n"
            (concat
             (if (or date received)
               (map #(str "Received: " %) received)
               [(h/received-header)])
             (when from [(str "From: " from)])
             (when subject [(str "Subject: " subject)])
             (when msgid [(str "Message-ID: " msgid)])
             (when date [(str "Date: " date)])
             (when irt [(str "In-Reply-To: " irt)])
             (when xtik [(str "X-Tik-Ticket: " xtik)])
             (when ar [(str "Authentication-Results: " ar)])
             (when ctype [(str "Content-Type: " ctype)])
             (when cte [(str "Content-Transfer-Encoding: " cte)])
             (or loop-hdrs [])
             ["" (or body "")])))

;; ---------------------------------------------------------------- examples

(deftest own_mail_returned_is_dropped
  (let [{:keys [root store]} (h/temp-store!)
        r (ingest root store cfg
                  (email {:from "desk@example.com" :msgid our-mid :body "loop?"}))]
    (is (= :own (:outcome r)))
    (is (zero? (event-count store)) "nothing is written for our own returned mail")))

(deftest auto_reply_is_recorded_but_sets_no_facts
  (doseq [hdr [["Auto-Submitted: auto-replied"]
               ["Precedence: bulk"]
               ["List-Id: <list.example.com>"]
               ["X-Auto-Response-Suppress: All"]
               ["Return-Path: <>"]]]
    (let [{:keys [root store]} (h/temp-store!)
          r (ingest root store cfg
                    (email {:from "bot@vacation.example" :subject "Out of office"
                            :loop-hdrs hdr
                            :body "I am away.\ntik> sev=high\ntik> category=urgent"}))]
      (is (= :auto (:outcome r)) (str "auto signal " hdr))
      (is (zero? (:facts r 0)) (str "no facts cascade from " hdr))
      (let [id (:id r)]
        (is (= 1 (count (artifacts-for root store id))) "the message is still recorded for a human")))))

(deftest a_genuine_reply_with_the_same_lines_DOES_set_facts
  ;; the control for the auto test: identical tik> lines, no auto header
  (let [{:keys [root store]} (h/temp-store!)
        r (ingest root store cfg
                  (email {:from "alice@customer.example" :subject "help"
                          :body "please\ntik> sev=high\ntik> category=urgent"}))]
    (is (= :ticket (:outcome r)))
    (let [r2 (ingest root store cfg
                     (email {:from "alice@customer.example"
                             :subject "more" :xtik (str (:id r))
                             :body "update\ntik> sev=low"}))]
      (is (= :comment (:outcome r2)))
      (is (= 1 (:facts r2)) "a real reply's tik> line becomes a fact"))))

(deftest redelivery_is_deduplicated
  (let [{:keys [root store]} (h/temp-store!)
        msg (email {:from "alice@customer.example" :subject "help"
                    :msgid "<abc-123@customer.example>" :body "first"})
        r1 (ingest root store cfg msg)
        n1 (event-count store)
        r2 (ingest root store cfg msg)]
    (is (= :ticket (:outcome r1)))
    (is (= :dup (:outcome r2)) "the very same message re-fetched is a no-op")
    (is (= n1 (event-count store)) "no second event written on redelivery")))

(defn- rfc1123
  "The Date: header value of the instant `t`."
  [^Instant t]
  (.format DateTimeFormatter/RFC_1123_DATE_TIME (.atOffset t ZoneOffset/UTC)))

(deftest two_independent_stores_mint_identical_events
  ;; leaderless ingest: two backends polling the same mailbox mint
  ;; byte-identical events for the same message (deterministic id + a
  ;; Date-derived :at), so a union merge keeps ONE ticket.
  (let [msg (email {:from "alice@customer.example" :subject "cannot log in"
                    :msgid "<xyz-9@customer.example>"
                    :date (rfc1123 (.minus ^Instant (core/now) (Duration/ofMinutes 5)))
                    :body "help please"})
        fp (fn []
             (let [{:keys [root store]} (h/temp-store!)]
               (ingest root store cfg msg)
               ;; deterministic identity (asserts one ticket, sorts events) —
               ;; never `(first (.list …))`, whose order is filesystem-defined.
               (h/sole-ticket-fingerprint root)))]
    (is (= (fp) (fp)) "same message -> identical ticket id and event ids across nodes")))

(deftest routing_reaches_the_right_ticket_every_way
  (let [{:keys [root store]} (h/temp-store!)
        r (ingest root store cfg
                  (email {:from "alice@customer.example" :subject "bug"
                          :msgid "<orig@customer.example>" :body "first report"}))
        id (:id r)]
    (testing "X-Tik-Ticket header routes back"
      (is (= id (:id (ingest root store cfg
                             (email {:from "alice@customer.example" :subject "re"
                                     :msgid "<a@x>" :xtik (str id) :body "more"}))))))
    (testing "a tik-shaped In-Reply-To threads back"
      (is (= id (:id (ingest root store cfg
                             (email {:from "alice@customer.example" :subject "re"
                                     :msgid "<b@x>"
                                     :irt (str "<tik." id ".received@tik.local>")
                                     :body "even more"}))))))
    (testing "the [tik <id>] subject tag is the human fallback"
      (is (= id (:id (ingest root store cfg
                             (email {:from "alice@customer.example"
                                     :msgid "<c@x>"
                                     :subject (str "Re: [tik " id "] bug")
                                     :body "still here"}))))))))

(deftest html_email_becomes_a_readable_comment
  (let [{:keys [root store]} (h/temp-store!)
        b64 (.encodeToString (java.util.Base64/getEncoder)
                             (.getBytes "<div>Please <b>approve</b> the release.</div>" "UTF-8"))
        r (ingest root store cfg
                  (email {:from "alice@customer.example" :subject "approve"
                          :ctype "multipart/alternative; boundary=B"
                          :body (str "--B\r\nContent-Type: text/html; charset=UTF-8\r\n"
                                     "Content-Transfer-Encoding: base64\r\n\r\n"
                                     b64 "\r\n--B--\r\n")}))
        id (:id r)
        [path {:keys [hash]}] (first (artifacts-for root store id))
        blob (slurp (io/file (str root "/tickets/" id "/blobs") hash))]
    (is (str/starts-with? path "mail/"))
    (is (str/includes? blob "Please approve the release.") "the HTML part is decoded to text")
    (is (not (str/includes? blob "<div>")) "no raw HTML in the comment")))

(deftest unknown_sender_without_default_is_refused
  (let [{:keys [root store]} (h/temp-store!)]
    (is (thrown-with-msg?
         clojure.lang.ExceptionInfo #"unknown sender"
         (ingest root store {:process :track}                ; no :default-actor
                 (email {:from "stranger@nowhere.example" :body "hi"}))))
    (is (zero? (event-count store)))))

(deftest dkim_gate_refuses_at_ingest
  (let [{:keys [root store]} (h/temp-store!)]
    (is (thrown-with-msg?
         clojure.lang.ExceptionInfo #"no dkim=pass"
         (ingest root store dkim-cfg
                 (email {:from "alice@customer.example" :subject "x" :body "b"}))))
    (is (zero? (event-count store)) "an unverified sender writes nothing")))

(deftest batch_isolation_one_bad_message_never_stops_the_poll
  ;; the IMAP command ingests each fetched message in isolation: a
  ;; refusal/crash skips ONE and the batch continues. Drive it with a
  ;; stubbed fetch so no network is touched.
  (let [{:keys [root store]} (h/temp-store!)
        ar "mx.example; dkim=pass header.d=customer.example"
        good1 (email {:from "alice@customer.example" :subject "one"
                      :ar ar :msgid "<g1@x>" :body "hello"})
        bad   (email {:from "alice@customer.example" :subject "boom"  ; no Authentication-Results
                      :msgid "<b@x>" :body "boom"})
        good2 (email {:from "alice@customer.example" :subject "two"
                      :ar ar :msgid "<g2@x>" :body "world"})]
    (spit (io/file (str root) "imap.edn")
          (pr-str {:imap {:host "127.0.0.1" :tls false :user "desk" :password "unused"}
                   :process :track :default-actor "inbound"
                   :dkim {:require true :authserv-id "mx.example"}}))
    (with-redefs [tik.imap/fetch-messages
                  (fn [_] [{:uid 1 :raw good1} {:uid 2 :raw bad} {:uid 3 :raw good2}])]
      (let [r (h/with-cli-root root
                #(tik.cli/run-argv ["bridge" "imap"
                                    "--config" (str (io/file (str root) "imap.edn"))]))]
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:err r) "skip uid 2") "the bad message is skipped with a clean line")
        (is (= 2 (count (store/ticket-ids store))) "both good messages ingested despite the bad one")))))

(deftest pop3_ingests_through_the_shared_core_and_signals_delete
  ;; `bridge pop3` drives the same isolated ingest as imap: a good message
  ;; ingests (handler returns truthy -> caller may delete it), a bad one
  ;; is skipped (handler returns falsey -> kept on the server).
  (let [{:keys [root store]} (h/temp-store!)
        ar "mx.example; dkim=pass header.d=customer.example"
        good (email {:from "alice@customer.example" :subject "hi" :ar ar
                     :msgid "<g@x>" :body "hello"})
        bad  (email {:from "alice@customer.example" :subject "no-auth"  ; no A-R -> DKIM refusal
                     :msgid "<b@x>" :body "boom"})
        results (atom [])]
    (spit (io/file (str root) "pop3.edn")
          (pr-str {:pop3 {:host "pop.example.org" :user "u" :password "p"}
                   :process :track :default-actor "inbound"
                   :dkim {:require true :authserv-id "mx.example"}}))
    (with-redefs [tik.pop3/process-mailbox
                  (fn [_conn handle]
                    (swap! results conj (handle "AAA" good))
                    (swap! results conj (handle "BBB" bad)))]
      (let [r (h/with-cli-root root
                #(tik.cli/run-argv ["bridge" "pop3"
                                    "--config" (str (io/file (str root) "pop3.edn"))]))]
        (is (zero? (:exit r)) (:err r))
        (is (= [true false] @results) "handled -> deletable; refused -> kept on server")
        (is (str/includes? (:err r) "skip uid BBB"))
        (is (= 1 (count (store/ticket-ids store))) "only the good message became a ticket")))))

;; ---------------------------------------------------------------- generators

(def ^:private g-from
  (gen/one-of [(gen/return nil)
               (gen/return "alice@customer.example")
               (gen/return "\"Bob\" <bob@corp.example>")
               (gen/return "garbage-no-at")
               (gen/fmap #(str % "@x.example") gen/string-alphanumeric)]))

(def ^:private g-msgid
  (gen/one-of [(gen/return nil)
               (gen/return our-mid)                                  ; our own -> :own
               (gen/fmap #(str "<" % "@ex.example>") gen/string-alphanumeric)]))

(def ^:private g-loop
  (gen/vector (gen/elements ["Auto-Submitted: auto-replied" "Auto-Submitted: no"
                             "Precedence: bulk" "Precedence: list" "List-Id: <l@x>"
                             "Return-Path: <>" "X-Auto-Response-Suppress: All"])
              0 3))

(def ^:private g-body
  (gen/one-of [gen/string
               (gen/return "plain body")
               (gen/return "reply\ntik> sev=high\ntik> category=urgent")
               (gen/fmap #(str "--B\r\nContent-Type: text/plain\r\n\r\n" % "\r\n--B--") gen/string)
               (gen/return "=C3=A9 partial =")]))

(def ^:private g-email
  (gen/fmap email
            (gen/hash-map
             :from g-from
             :subject (gen/one-of [(gen/return nil) gen/string-alphanumeric])
             :msgid g-msgid
             :date (gen/elements [nil "Tue, 14 Jul 2026 09:00:00 +0000" "not-a-date"
                                  "Tue, 14 Jul 2026 09:00:00 +0000 (UTC)" "14 Jul 2026 09:00 EST"
                                  "14 Jul 26 09:00:00 GMT"])
             :received (gen/elements [nil [] ["from a by b; Tue, 14 Jul 2026 09:00:09 +0000 (UTC)"]
                                      ["from a by b; garbage" "no date"]])
             :irt (gen/elements [nil "<x@y>" "<tik.deadbeef@tik.local>"])
             :ar (gen/elements [nil "mx.example; dkim=pass header.d=customer.example"])
             :loop-hdrs g-loop
             :body g-body)))

;; ---------------------------------------------------------------- properties

(defn- check [prop] (:pass? (tc/quick-check (fuzz-n) prop)))

(deftest ingest_is_total_over_hostile_mail
  ;; a value with a valid outcome, or a clean ex-info refusal — NEVER a
  ;; raw Throwable, over thousands of attacker-shaped messages.
  (let [{:keys [root store]} (h/temp-store!)
        valid #{:own :dup :auto :comment :ticket}]
    (is (check
         (prop/for-all [raw g-email]
           (try
             (contains? valid (:outcome (ingest root store cfg raw)))
             (catch clojure.lang.ExceptionInfo _ true)          ; refusal is allowed
             (catch Throwable _ false)))))))                     ; a raw throw is not

(deftest ingest_is_idempotent_over_generated_mail
  ;; ingesting any genuine message twice is a no-op the second time — the
  ;; second call reports :dup on the same message id. O(1) per trial so
  ;; the soak scales to tens of thousands.
  (let [{:keys [root store]} (h/temp-store!)]
    (is (check
         (prop/for-all [raw (gen/such-that
                             #(not (mail/own-message? (mail/parse-rfc822 %)))
                             g-email 100)]
           (let [r1 (try (ingest root store cfg raw)
                         (catch clojure.lang.ExceptionInfo _ ::refused))]
             (or (= ::refused r1)                                ; refused -> nothing to dedup
                 (let [r2 (ingest root store cfg raw)]
                   (and (= :dup (:outcome r2))
                        (= (:msgid r1) (:msgid r2)))))))))))

(deftest loop_guards_hold_over_generated_mail
  (let [{:keys [root store]} (h/temp-store!)]
    (is (check
         (prop/for-all [raw g-email]
           (let [msg (mail/parse-rfc822 raw)]
             (cond
               (mail/own-message? msg)
               (= :own (:outcome (ingest root store cfg raw)))    ; own -> dropped
               (mail/auto-generated? msg)
               (try (zero? (:facts (ingest root store cfg raw) 0)) ; auto -> never cascades facts
                    (catch clojure.lang.ExceptionInfo _ true))
               :else true)))))))

(deftest imap_reader_is_total_over_garbage_bytes
  ;; the transport must not hang or throw on a hostile/truncated server;
  ;; a session over random bytes yields a response map and terminates.
  (is (check
       (prop/for-all [bytes gen/bytes]
         (let [in (java.io.ByteArrayInputStream. bytes)
               out (java.io.ByteArrayOutputStream.)]
           (try
             (let [s (tik.imap/session in out)]
               (map? (tik.imap/cmd s "UID SEARCH UNSEEN")))
             (catch java.io.IOException _ true)
             (catch Throwable _ false)))))))

(deftest a-future-dated-sender-clock-is-not-repeated
  (testing "we sign the event, so we do not claim a time we disbelieve"
    (let [^java.time.Instant n (core/now)
          far (.plus n (java.time.Duration/ofDays 3650))
          signed (core/claimed-at far n)]
      (is (not= far signed)
          "a forward-dated foreign claim is not the time we sign")
      (is (not (.isAfter ^java.time.Instant signed
                         (.plus ^java.time.Instant (core/now)
                                core/future-skew-tolerance)))
          "what we sign sits within tolerance of our own clock")
      (is (not (.isBefore ^java.time.Instant signed n))
          "and is not backdated either — it is simply now"))))

(deftest ordinary-clock-skew-and-backdating-pass-through
  (let [^java.time.Instant n (core/now)]
    (testing "a minute of drift is drift, not an attack"
      (let [near (.plus n (java.time.Duration/ofMinutes 1))]
        (is (= near (core/claimed-at near n)))))
    (testing "an old authenticated time passes"
      (let [old (.minus n (java.time.Duration/ofDays 30))]
        (is (= old (core/claimed-at old n)))))
    (testing "a missing or unparseable date falls back"
      (is (= n (core/claimed-at nil n)))
      (is (= n (core/claimed-at "not-an-instant" n))))))

;; ------------------------------------------------- backdated Date: headers

(def ^:private stale-date "Mon, 01 Jan 2001 00:00:00 +0000")

(def ^:private ^Instant noon-ish (Instant/parse "2026-12-21T12:34:56Z"))

(defn- with-now
  "Run f with the bridge's clock standing at the instant `t`."
  [t f]
  (with-redefs [core/now (constantly t)] (f)))

(defn- ats
  "The :event/at of every event of ticket `id`, as a set."
  [store id]
  (set (map :event/at (store/events store id))))

(def ^:private support-cfg {:process :support-request :default-actor "inbound"})

(defn- support-store!
  "A temp store that holds the shipped support-request process."
  []
  (let [{:keys [root] :as st} (h/temp-store!)
        f (io/file root "processes" "support-request.edn")]
    (io/make-parents f)
    (io/copy (io/file "processes/support-request.edn") f)
    st))

(defn- derived
  "What ticket `id` derives at the instant `t`: its stages and the value of fact `path`."
  [{:keys [root store]} id t path]
  (h/with-cli-root root
    #(let [{:keys [process events roles state]} (core/ticket-ctx store id)]
       {:reached (stage/effective-reached process events t roles)
        :value (reduce/fact-value state path)})))

(defn- minutes-ago
  "The Date: header of a mail written `m` minutes before noon-ish."
  [m]
  (rfc1123 (.minus noon-ish (Duration/ofMinutes m))))

(defn- mail-in
  "Ingest the mail `m` under a fresh Message-ID with the clock at `t`; answers its ticket's id."
  [{:keys [root store]} t m]
  (let [raw (email (merge {:from "stranger@evil.example" :subject "help" :body "now"
                           :msgid (str "<" (random-uuid) "@evil.example>")} m))]
    (:id (with-now t #(ingest root store support-cfg raw)))))

(deftest a_backdated_mail_does_not_reach_a_timed_stage_at_ingest
  (let [{:keys [store] :as st} (support-store!)
        now ^Instant (core/now)
        reached #(:reached (derived st % now [:category]))
        id (mail-in st now {:date stale-date})
        create (first (filter #(= :ticket/create (:event/type %)) (store/events store id)))]
    (is (= #{:received} (reached id)))
    (is (not (.isBefore ^Instant (:event/at create)
                        (.minus now (.plusHours mail/default-max-date-age 1))))
        "the create is backdated by at most the age plus the truncated hour")
    (is (= #{:received} (reached (mail-in st now {:date (rfc1123 now)}))) "a fresh mail is no different")))

(deftest stale_replies_take_effect_in_the_order_they_were_written
  ;; one ticket would pass by luck half the time if the event id decided
  (let [st (support-store!)
        standing (fn [_]
                   (let [id (mail-in st noon-ish {:date (minutes-ago 300)})]
                     (doseq [[m v] [[290 "billing"] [280 "abuse"]]]
                       (mail-in st noon-ish {:xtik (str id) :date (minutes-ago m) :body (str "tik> category=" v)}))
                     (:value (derived st id noon-ish [:category]))))]
    (is (= {:abuse 24} (frequencies (map standing (range 24)))))))

(deftest a_reply_dated_before_a_floored_create_counts_like_a_later_one
  (let [st (support-store!)
        outcome (fn [reply-date]
                  (let [id (mail-in st noon-ish {:date (minutes-ago 300)})]
                    (when reply-date
                      (mail-in st noon-ish {:xtik (str id) :date reply-date :body "tik> category=technical"}))
                    (for [hours [0 49]]
                      (derived st id (.plus noon-ish (Duration/ofHours hours)) [:category]))))
        categorized {:reached #{:received} :value :technical}]
    (is (= [categorized categorized] (outcome (minutes-ago 290)) (outcome (minutes-ago 0))))
    (is (= [#{:received} #{:received :escalated}] (map :reached (outcome nil)))
        "without the fact the ticket escalates 48 hours on, and not at ingest")))

(deftest the_floor_warns_only_when_it_signs
  (let [{:keys [root store]} (h/temp-store!)
        msg (email {:from "a@b.example" :subject "s" :msgid "<w@b.example>" :date stale-date :body "b"})
        poll (fn []
               (let [err (java.io.StringWriter.)
                     r (binding [*err* err] (ingest root store cfg msg))]
                 [(:outcome r) (str/includes? (str err) "older than :max-date-age") (str/blank? (str err))]))]
    (is (= [:ticket true false] (poll)))
    (is (= [:dup false true] (poll)))))

(deftest the_floor_replaces_only_a_date_older_than_the_age
  (let [floor #(mail/floor-date % noon-ish mail/default-max-date-age)
        at-floor (Instant/parse "2026-12-21T11:00:00Z")]
    (is (nil? (floor nil)))
    (is (= (.minusSeconds noon-ish 300) (floor (.minusSeconds noon-ish 300))))
    (is (= at-floor (floor at-floor)) "a date at the floor is not older than it")
    (is (= at-floor (floor (.minusMillis at-floor 1))))
    (is (= at-floor (floor (Instant/parse "2001-01-01T00:00:00Z"))))
    (is (= (.plusSeconds noon-ish 86400) (floor (.plusSeconds noon-ish 86400)))
        "the future is not the floor's to bound")
    (is (= (Instant/parse "2026-12-21T06:00:00Z")
           (mail/floor-date Instant/EPOCH noon-ish (Duration/ofHours 6))))))

(deftest the_configured_age_and_the_clock_bound_what_is_signed
  (doseq [[why config date expected]
          [["the default age" cfg stale-date "2026-12-21T11:00:00Z"]
           ["a configured age" (assoc cfg :max-date-age "PT6H") stale-date "2026-12-21T06:00:00Z"]
           ["a date within a configured age" (assoc cfg :max-date-age "PT6H")
            "Mon, 21 Dec 2026 07:00:00 +0000" "2026-12-21T07:00:00Z"]
           ["a date within the clock skew" cfg "Mon, 21 Dec 2026 12:38:00 +0000" "2026-12-21T12:38:00Z"]]]
    (let [{:keys [root store]} (h/temp-store!)
          {:keys [id]} (with-now noon-ish
                         #(ingest root store config (email {:from "a@b.example" :subject "s"
                                                            :date date :body "b"})))]
      (is (= #{(Instant/parse expected)} (ats store id)) why))))

(deftest every_event_of_an_ingest_carries_one_time
  (let [{:keys [root store]} (h/temp-store!)
        outside (h/temp-dir! "tik-floor")
        key-file (io/file outside "reporter.key")
        _ (spit key-file (str (str/join (repeat 4 "0123456789abcdef")) "\n"))
        _ (io/make-parents (io/file root "processes" "x"))
        _ (spit (io/file root "processes" "reported.edn")
                (pr-str {:process/id :reported
                         :process/version 1
                         :process/guard-vocab 2
                         :process/purpose "a report mailed to a desk"
                         :process/facts {[:reporter :id] [:re "^hmac-sha256:[0-9a-f]{64}$"]
                                         [:sev] :string}
                         :process/stages [{:stage/id :reported :guards [[:fact [:reporter :id]]]}]}))
        config (h/with-cli-root root
                 #(bridge/prepare-reporter
                   (assoc dkim-cfg :process :reported
                          :reporter {:key {:file (str key-file)}
                                     :table (str (io/file outside "reporters"))})
                   (str root) (atom {})))
        send! (fn [now m]
                (with-now now
                  #(ingest root store config
                           (email (merge {:from "alice@customer.example" :date stale-date
                                          :ar "mx.example; dkim=pass header.d=customer.example"}
                                         m)))))
        opened (send! noon-ish {:subject "help" :body "first"})
        id (:id opened)
        floor (Instant/parse "2026-12-21T11:00:00Z")]
    (is (= :ticket (:outcome opened)))
    (is (= 3 (count (store/events store id))) "create, reporter fact and artifact")
    (is (= #{floor} (ats store id)))
    (let [reply (send! (.plus noon-ish 3 ChronoUnit/HOURS)
                       {:subject "more" :xtik (str id) :body "update\ntik> sev=high"})]
      (is (= [:comment 1] ((juxt :outcome :facts) reply)))
      (is (= 5 (count (store/events store id))) "the reply adds an artifact and a fact")
      (is (= #{floor (Instant/parse "2001-01-01T00:00:00Z")} (ats store id))
          "both events of the reply carry its own Date"))))

(deftest stores_ingesting_a_stale_mail_within_one_hour_mint_identical_events
  (let [msg (email {:from "alice@customer.example" :subject "old" :msgid "<old-1@customer.example>"
                    :date stale-date :body "sent long ago"})
        fp (fn [t]
             (let [{:keys [root store]} (h/temp-store!)]
               (with-now t #(ingest root store cfg msg))
               (h/sole-ticket-fingerprint root)))]
    (is (= (fp noon-ish) (fp (.plus noon-ish 20 ChronoUnit/MINUTES))))
    (is (not= (fp noon-ish) (fp (.plus noon-ish 1 ChronoUnit/HOURS)))
        "the floor moves with the hour")))

;; ------------------------------------------------- the time a mail states

(defn- ago
  "The Date: header of a mail written `m` minutes before now, or ahead of it for a negative `m`."
  [m]
  (rfc1123 (.minus ^Instant (core/now) (Duration/ofMinutes m))))

(defn- relayed
  "The Received value a relay stamps `m` minutes before now."
  [m]
  (str "from relay.example by mx.example; " (ago m) " (UTC)"))

(defn- stated
  "The instant a Date: header made by `rfc1123` names."
  [header]
  (Instant/from (.parse DateTimeFormatter/RFC_1123_DATE_TIME header)))

(defn- fingerprint-and-times
  "Ingest `raw` into a fresh store; answers its ticket's fingerprint and the times of its events."
  [raw]
  (let [{:keys [root store]} (h/temp-store!)
        {:keys [id]} (ingest root store cfg raw)]
    [(h/sole-ticket-fingerprint root) (ats store id)]))

(defn- refusal
  "The :reason the ingest `f` is refused with, or what it answered."
  [f]
  (try (f) (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

(deftest replicas_sign_the_time_a_mail_states_however_it_is_written
  (let [date (ago 10)
        two-digit-year (.format (DateTimeFormatter/ofPattern "dd MMM yy HH:mm:ss Z" java.util.Locale/ENGLISH)
                                (.atOffset ^Instant (stated date) ZoneOffset/UTC))]
    (doseq [[why parts] [["no Date, one Received" {:received [(str "from a by b; " date)]}]
                         ["a commented Date" {:date (str date " (UTC)")}]
                         ["a two-digit year" {:date two-digit-year}]
                         ["an unreadable Date" {:date "yesterday" :received [(str "from a by b; " date)]}]
                         ["the oldest of two stamps" {:received [(relayed 1) (str "from a by b; " date)]}]
                         ["a Date two hours after the oldest stamp"
                          {:date (ago -110) :received [(str "from a by b; " date)]}]]]
      (let [raw (email (merge {:from "alice@customer.example" :subject "help"
                               :msgid "<stated-1@customer.example>" :body "b"} parts))
            [one two] (binding [*err* (java.io.StringWriter.)]
                        [(fingerprint-and-times raw) (fingerprint-and-times raw)])]
        (is (= one two) why)
        (is (= #{(stated date)} (second one)) why)))))

(deftest a_date_past_its_oldest_stamp_is_warned_about
  (let [{:keys [root store]} (h/temp-store!)
        err (java.io.StringWriter.)]
    (binding [*err* err]
      (ingest root store cfg (email {:from "a@b.example" :date (ago -110) :received [(relayed 10)] :body "b"})))
    (is (str/includes? (str err) "more than 5 minutes after the oldest Received"))))

(deftest a_mail_ahead_of_the_clock_waits_until_the_clock_reaches_it
  (let [now ^Instant (core/now)
        date (rfc1123 (.plus now (Duration/ofHours 1)))
        raw (email {:from "alice@customer.example" :subject "early" :date date
                    :msgid "<early@customer.example>" :body "b"})
        attempt (fn [{:keys [root store]} t] (with-now t #(refusal (fn [] (ingest root store cfg raw)))))
        stores [(h/temp-store!) (h/temp-store!)]]
    (doseq [{:keys [store] :as st} stores]
      (is (= :mail/deferred (attempt st now)))
      (is (zero? (event-count store)))
      (let [{:keys [outcome id]} (attempt st (.plus now (Duration/ofHours 1)))]
        (is (= :ticket outcome))
        (is (= #{(stated date)} (ats store id)))))
    (is (apply = (map (comp h/sole-ticket-fingerprint :root) stores)))))

(deftest a_mail_that_states_no_time_is_refused_and_skipped
  (let [{:keys [root store]} (h/temp-store!)
        raw (email {:from "alice@customer.example" :subject "when" :received [] :body "b"})
        tally (atom {})
        err (java.io.StringWriter.)]
    (is (= :mail/no-date (refusal #(ingest root store cfg raw))))
    (is (= :skip (binding [*err* err]
                   (h/with-cli-root root #(bridge/ingest-isolated! store cfg {} 7 raw tally)))))
    (is (= {:skip 1} @tally))
    (is (str/includes? (str err) "no usable Date: or Received:"))
    (is (zero? (event-count store)))))

(deftest a_refused_reply_writes_nothing
  (let [{:keys [root store]} (h/temp-store!)
        {:keys [id]} (ingest root store cfg (email {:from "a@b.example" :subject "s" :body "b"}))
        before (event-count store)
        reply #(refusal (fn [] (ingest root store cfg (email (merge {:from "a@b.example" :xtik (str id)
                                                                     :body "tik> sev=high"} %)))))]
    (is (= [:mail/no-date :mail/deferred] (map reply [{:received []} {:date (ago -60)}])))
    (is (= before (event-count store)))))

(deftest mail_on_record_answers_dup_whatever_its_headers_say
  (let [{:keys [root store]} (h/temp-store!)
        parts {:from "alice@customer.example" :subject "help" :msgid "<seen@customer.example>" :body "b"}
        {:keys [id]} (ingest root store cfg (email parts))
        reply (assoc parts :msgid "<seen-2@customer.example>" :xtik (str id))
        _ (ingest root store cfg (email reply))
        before (event-count store)]
    (is (= [:dup :dup] (map #(:outcome (ingest root store cfg (email (assoc % :received [])))) [parts reply])))
    (is (= before (event-count store)))))

(deftest a_fact_from_an_undated_reply_supersedes_an_earlier_one
  (let [{:keys [root store]} (h/temp-store!)
        send! #(ingest root store (assoc cfg :from->actor {"bob@corp.example" "bob"})
                       (email (merge {:subject "s"} %)))
        {:keys [id]} (send! {:from "a@b.example" :date (ago 20) :body "b"})
        received (ago 2)]
    (send! {:from "bob@corp.example" :xtik (str id) :date (ago 10) :body "tik> sev=low"})
    (send! {:from "a@b.example" :xtik (str id) :received [(str "from a by b; " received)] :body "tik> sev=high"})
    (is (= :high (:value (derived {:root root :store store} id (core/now) [:sev]))))
    (is (contains? (ats store id) (stated received)))))

(deftest the_stdin_bridge_asks_the_mta_to_retry_only_a_deferred_mail
  (doseq [[why parts status words] [["ahead of the clock" {:date (ago (* -60 24 3650))} 75 #"tik: mail .* deferred"]
                                    ["without a time" {:received []} 1 #"no usable Date"]]]
    (let [{:keys [root store]} (h/temp-store!)
          _ (spit (io/file root "bridge.edn") (pr-str cfg))
          r (h/run-tik! {:root root :in (email (merge {:from "a@b.example" :subject "s" :body "b"} parts))}
                        "bridge" "email")]
      (is (= status (:exit r)) why)
      (is (re-find words (:err r)) why)
      (is (zero? (event-count store)) why))))

(deftest an_unsound_max_date_age_is_refused_before_any_mail_is_read
  (let [prepare #(bridge/prepare-reporter (assoc cfg :max-date-age %) "." (atom {}))]
    (doseq [bad ["1h" "PT0S" "-PT1H" "PT9000000000000H" "" 3600 nil]]
      (is (= :mail/max-date-age
             (try (prepare bad) :accepted
                  (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))
          (pr-str bad)))
    (is (= "PT2H" (:max-date-age (prepare "PT2H"))))))

(deftest a_reused_message_id_with_other_content_is_refused_not_swallowed
  ;; A Message-ID is chosen by the sender. Treating a second, DIFFERENT
  ;; message bearing a known id as a re-poll would drop it silently —
  ;; which is how a crafted duplicate id suppresses somebody else's mail.
  (let [{:keys [root store]} (h/temp-store!)
        mid "<shared-id@customer.example>"
        r1 (ingest root store cfg (email {:from "alice@customer.example"
                                          :subject "help" :msgid mid
                                          :body "the real one"}))
        n1 (event-count store)]
    (is (= :ticket (:outcome r1)))
    (testing "the identical message re-fetched is still an ordinary no-op"
      (is (= :dup (:outcome (ingest root store cfg
                                    (email {:from "alice@customer.example"
                                            :subject "help" :msgid mid
                                            :body "the real one"})))))
      (is (= n1 (event-count store))))
    (testing "a different message under the same id is a loud refusal"
      (let [e (is (thrown-with-msg?
                   clojure.lang.ExceptionInfo #"different content"
                   (ingest root store cfg
                           (email {:from "mallory@evil.example"
                                   :subject "help" :msgid mid
                                   :body "the impostor"}))))]
        (is (= :mail/msgid-collision (:reason (ex-data e)))))
      (is (= n1 (event-count store)) "and nothing was written either way"))))

(deftest mail_ticket_ids_do_not_come_from_md5
  ;; ADR 0006 keeps one hash per store, and the input here is chosen by
  ;; the sender — a derivation whose collisions are constructible is the
  ;; wrong tool for an identifier somebody else supplies.
  (let [{:keys [root store]} (h/temp-store!)
        mid "<fresh@customer.example>"
        r (ingest root store cfg (email {:from "alice@customer.example"
                                         :subject "hi" :msgid mid
                                         :body "x"}))
        legacy (java.util.UUID/nameUUIDFromBytes
                (.getBytes (str "tik/mail " mid) "UTF-8"))]
    (is (= :ticket (:outcome r)))
    (is (not= legacy (:id r)))
    (is (= 8 (.version ^java.util.UUID (:id r))) "a well-formed UUIDv8")))

(deftest a_replica_outbox_names_the_blob_of_each_message
  ;; a replica submits only what its outbox names, so a message's blob
  ;; has to be written through the store that marks it
  (let [{:keys [root store]} (h/temp-store!)
        rs (replica/replica-store root store)
        r (ingest root rs cfg
                  (email {:from "alice@customer.example" :subject "help"
                          :msgid "<blob-1@customer.example>" :body "first"}))
        id (:id r)
        hashes (set (store/blob-hashes store id))]
    (is (= :ticket (:outcome r)))
    (is (= 1 (count hashes)))
    (is (= (into #{} (map #(str "blob." %)) hashes)
           (into #{} (filter #(str/starts-with? % "blob."))
                 (get (replica/pending root) id))))))
