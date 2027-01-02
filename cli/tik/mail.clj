;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.mail
  "Inbound-mail parsing for the email bridge: a minimal RFC822 reader,
  the sender's true addr-spec, robust ticket association, and the DKIM
  gate. Pure over the message text — tik does not re-implement DKIM's
  fragile canonicalization; it CONSUMES the standard Authentication-
  Results verdict of the MTA it runs behind (RFC 8601): the topmost
  header only, stamped by a trusted authserv-id. A leaf: no store, no process control (the DKIM
  refusal throws an ex-info dispatch-guarded turns into `tik: …` + exit 1)."
  (:require [clojure.string :as str]
            [tik.authserv :as authserv]
            [tik.mime :as mime])
  (:import (java.time DateTimeException Duration Instant OffsetDateTime ZoneOffset)
           (java.time.temporal ChronoUnit)))

(defn strip-phrases
  "A header value with its RFC 5322 quoted-strings and (nesting) comments
  removed, backslash escapes honored. Both constructs are free-form and
  entirely sender-chosen, and both may contain angle brackets — so an
  address search that runs before this one reads the SENDER'S CHOICE of
  address out of the display name (`\"<victim@corp>\" <me@evil>`) or out
  of a comment (`(<victim@corp>) me@evil`). Removing them first is what
  makes the remaining angle brackets the real routable address."
  [^String s]
  (let [n (count s)
        out (StringBuilder.)]
    (loop [i 0 quoted? false comment-depth 0]
      (if (>= i n)
        (str out)
        (let [c (.charAt s i)]
          (cond
            quoted?
            (case c
              \\ (recur (+ i 2) true comment-depth)
              \" (recur (inc i) false comment-depth)
              (recur (inc i) true comment-depth))

            (pos? comment-depth)
            (case c
              \\ (recur (+ i 2) false comment-depth)
              \( (recur (inc i) false (inc comment-depth))
              \) (recur (inc i) false (dec comment-depth))
              (recur (inc i) false comment-depth))

            (= c \") (recur (inc i) true comment-depth)
            (= c \() (recur (inc i) false 1)
            :else (do (.append out c) (recur (inc i) false comment-depth))))))))

(defn addr-spec
  "The RFC 5322 addr-spec of a From/To header value: the address inside
  the angle brackets when present, else the bare address — NEVER an
  address harvested from the display-name phrase or a comment, both of
  which the sender fully controls (`\"admin@corp.com\" <bob@corp.com>` is
  bob, not admin, and so is `\"<admin@corp.com>\" <bob@corp.com>`).

  nil when the value carries MORE THAN ONE routable address — a group
  address, or the two-bracket spoof `<victim@corp> <me@evil>`. A header
  with no single sender has no actor to attribute to, and guessing which
  one an upstream verifier authenticated is exactly the ambiguity that
  gets exploited; the caller's unknown-sender path is the right answer."
  [header-value]
  (when header-value
    (let [addr #"[\w.+-]+@[\w.-]+"
          bare (strip-phrases header-value)
          bracketed (map second (re-seq #"<([^>]*)>" bare))]
      (cond
        ;; `<a@x> <b@y>` — two routable addresses, no way to tell which
        (< 1 (count bracketed)) nil
        (= 1 (count bracketed)) (some-> (re-find addr (first bracketed))
                                        str/lower-case)
        ;; unbracketed: a bare address is fine, a group list is not
        :else (let [addrs (re-seq addr bare)]
                (when (= 1 (count addrs))
                  (str/lower-case (first addrs))))))))

(defn parse-rfc822
  "Minimal RFC822: headers to the first blank line, body after.
  Header folding (continuation lines) honored. From/Subject drive the
  human path; In-Reply-To/References/X-Tik-Ticket drive robust
  ticket association (see ticket-ref-of)."
  [text]
  (let [lines (str/split-lines text)
        head (take-while #(not (str/blank? %)) lines)
        headers (loop [hs [] [l & more] head]
                  (cond
                    (nil? l) hs
                    (and (seq hs) (re-matches #"^[ \t].*" l))
                    (recur (conj (pop hs) (str (peek hs) " " (str/trim l))) more)
                    :else (recur (conj hs l) more)))
        header-vals (fn [k]
                      (keep #(when-let [[_ v] (re-matches
                                               (re-pattern (str "(?i)^" k ":\\s*(.*)$")) %)]
                               (str/trim v))
                            headers))
        header (fn [k] (first (header-vals k)))]
    {;; RFC 5322 permits EXACTLY ONE From. A message carrying two is
     ;; malformed, and verifiers disagree about which one they
     ;; authenticate — the classic way a DKIM-passing message is made to
     ;; display, and here to ATTRIBUTE, as somebody else. With no single
     ;; sender there is nobody to attribute to, so the ingest falls to
     ;; its unknown-sender path (and the DKIM gate, which reads the same
     ;; nil domain, refuses).
     :from (let [from-headers (vec (header-vals "From"))]
             (when (= 1 (count from-headers)) (addr-spec (first from-headers))))
     :subject (or (header "Subject") "")
     :message-id (some->> (header "Message-ID")
                          (re-find #"<([^>]+)>")
                          second)
     ;; RFC 5322 permits exactly one Date too; of two, neither is the
     ;; message's time
     :date (let [dates (header-vals "Date")]
             (when (= 1 (count dates)) (first dates)))
     ;; every Received header in message order: each relay prepends its
     ;; own, so the oldest stamp is the last
     :received (vec (header-vals "Received"))
     :in-reply-to (header "In-Reply-To")
     :references (header "References")
     :x-tik-ticket (header "X-Tik-Ticket")
     ;; loop-prevention signals (RFC 3834 and de-facto): an auto-reply,
     ;; a bulk/list send, or a null return-path must never provoke another
     ;; auto-reply — the ingest records them but sets no cascading facts.
     :auto-submitted (header "Auto-Submitted")
     :precedence (header "Precedence")
     :list-id (header "List-Id")
     :auto-response-suppress (header "X-Auto-Response-Suppress")
     :return-path (header "Return-Path")
     ;; every Authentication-Results header (there can be several) — the
     ;; DKIM verdict tik's own MTA stamped; the actor gate reads these
     :auth-results (vec (header-vals "Authentication-Results"))
     ;; the readable body: MIME-decoded (multipart/alternative, base64,
     ;; quoted-printable, HTML→text). A plain message passes through.
     :body (mime/best-text text)}))

(def ^:private months
  (zipmap ["jan" "feb" "mar" "apr" "may" "jun" "jul" "aug" "sep" "oct" "nov" "dec"]
          (range 1 13)))

(def ^:private obs-zone-hours
  "The named zones of RFC 5322 §4.3, as hours from UTC."
  {"UT" 0 "GMT" 0 "EST" -5 "EDT" -4 "CST" -6 "CDT" -5 "MST" -7 "MDT" -6 "PST" -8 "PDT" -7})

(def ^:private date-time-pattern
  (re-pattern (str "(?i)(?:[a-z]+ ?, ?)?"
                   "(\\d{1,2}) (" (str/join "|" (keys months)) ") (\\d{2,4})"
                   " (\\d{1,2}) ?: ?(\\d{2})(?: ?: ?(\\d{2}))?"
                   " ?(?:([+-])(\\d{2})(\\d{2})|(" (str/join "|" (keys obs-zone-hours)) "|[a-ik-z]))")))

(defn- full-year
  "The year its digits mean under RFC 5322 §4.3."
  [digits]
  (let [y (parse-long digits)]
    (case (count digits)
      2 (+ y (if (< y 50) 2000 1900))
      3 (+ y 1900)
      y)))

(defn- zone-offset
  "The offset of a numeric zone, or of a named one when `sign` is nil. A
  military letter reads as UTC, as RFC 5322 §4.3 directs."
  ^ZoneOffset [sign hours minutes zone-name]
  (if sign
    (let [n (if (= "-" sign) - +)]
      (ZoneOffset/ofHoursMinutes (int (n (parse-long hours))) (int (n (parse-long minutes)))))
    (ZoneOffset/ofHours (int (get obs-zone-hours (str/upper-case zone-name) 0)))))

(defn parse-date
  "The instant an RFC 5322 date-time names, or nil when `date-header` is
  nil or names none. A pure function of the text, so every replica that
  reads one message signs one time.

  Lenient where real mail is: comments and folding white space may stand
  between the parts, the day name is optional and never checked against
  the date, seconds are optional and a leap second reads as 59, and the
  obsolete years and zones of §4.3 are understood. A date without a zone
  names no instant."
  [date-header]
  (when date-header
    (let [text (str/trim (str/replace (strip-phrases date-header) #"\s+" " "))]
      (when-let [[_ day month year hour minute sec sign zh zm zone-name]
                 (re-matches date-time-pattern text)]
        (try
          (.toInstant (OffsetDateTime/of (int (full-year year))
                                         (int (months (str/lower-case month)))
                                         (int (parse-long day))
                                         (int (parse-long hour))
                                         (int (parse-long minute))
                                         (int (case sec nil 0 "60" 59 (parse-long sec)))
                                         (int 0)
                                         (zone-offset sign zh zm zone-name)))
          (catch DateTimeException _ nil))))))

(defn received-date
  "The time of the oldest Received header of the parsed message `msg` that
  carries a readable one, or nil.

  Each relay prepends its stamp, so the oldest is the bottom one. It is
  the one that every delivery of a message shares; the topmost differs
  between two mailboxes that received the same mail. The sender can write
  it as freely as the Date header, so the same bounds apply to it."
  [{:keys [received]}]
  (some (fn [value]
          (let [text (strip-phrases value)]
            (when-let [i (str/last-index-of text ";")]
              (parse-date (subs text (inc (long i)))))))
        (rseq (vec received))))

(defn message-date
  "The time the parsed message `msg` states, as {:at :source}, or nil when
  it states none. `:source` says where it comes from:

  - :date           — its Date header;
  - :received       — its oldest Received header, for want of a usable Date;
  - :received-clamp — its oldest Received header, because Date lies more
                      than the Duration `tol` after it. Mail is written
                      before a relay receives it, so that sender's clock
                      runs ahead.

  A pure function of the message."
  [msg ^Duration tol]
  (let [^Instant date (parse-date (:date msg))
        ^Instant received (received-date msg)]
    (cond
      (and date received (.isAfter date (.plus received tol))) {:at received :source :received-clamp}
      date {:at date :source :date}
      received {:at received :source :received})))

(def ^Duration default-max-date-age
  "How old the time a mail states may be before the bridge declines to repeat it,
  unless a config's `:max-date-age` says otherwise. One hour is above a
  poll interval plus ordinary queueing and greylisting delay, and below
  every `:elapsed-since` window of the shipped processes."
  (Duration/ofHours 1))

(defn floor-date
  "The Instant `date` a mail states, or the floor when it is older:
  `now` minus `max-age`, truncated to the hour. nil stays nil.

  The sender chooses the headers it comes from, and `:elapsed-since` measures from a
  create event's `:at`, so an unbounded past date would reach a timed
  stage the moment the mail lands. With the floor a sender backdates by
  at most `max-age` plus one hour.

  A date at or after the floor passes unchanged, so the event minted from
  it is a pure function of the message. The floor's dependence on the
  clock is the one remaining non-determinism of the mail path: replicas
  that ingest the same stale mail within one clock hour mint identical
  events, and replicas on two sides of an hour boundary mint two creates
  under one ticket id. A floor derived from the message's Received stamps
  instead of from `now` would be its deterministic successor."
  [date ^Instant now ^Duration max-age]
  (when date
    (let [floor (.truncatedTo (.minus now max-age) ChronoUnit/HOURS)]
      (if (.isBefore ^Instant date floor) floor date))))

(def ^:private our-message-id
  ;; our outbound sink stamps Message-ID `<tik.<ticket>.<stage>@…>`; an
  ;; inbound message whose OWN id matches is our mail returned to us.
  #"^tik\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.")

(defn own-message?
  "Is this inbound message one WE sent, come back to us (a bounce, a
  self-subscribed list, a misrouted copy)? The hardest loop stop: our
  outbound Message-ID shape is unmistakable, and a genuine human reply
  never reuses it as its OWN id (it threads on it via In-Reply-To)."
  [{:keys [message-id]}]
  (boolean (and message-id (re-find our-message-id message-id))))

(defn auto-generated?
  "Is this an automatic message that must NOT trigger an auto-reply?
  RFC 3834 `Auto-Submitted` (anything but `no`), a bulk/list/junk
  `Precedence`, a mailing-list `List-Id`, a Microsoft
  `X-Auto-Response-Suppress`, or a null `Return-Path: <>` (bounces and
  auto-responders). Recording such a message is fine; replying to it is
  how a loop is born."
  [{:keys [auto-submitted precedence list-id auto-response-suppress return-path]}]
  (boolean
   (or (and auto-submitted (not (re-matches #"(?i)\s*no\s*" auto-submitted)))
       (and precedence (re-matches #"(?i)\s*(bulk|list|junk)\s*" precedence))
       (not (str/blank? list-id))
       (not (str/blank? auto-response-suppress))
       (and return-path (contains? #{"" "<>"} (str/trim return-path))))))

(defn ticket-ref-of
  "Which ticket an inbound message is about, most reliable source first:
  the explicit `X-Tik-Ticket` header, then a tik-shaped Message-ID the
  reply threads on (`In-Reply-To`/`References` — set automatically by the
  sender's mail client from what the outbound sink stamped), then the
  `[tik <id>]` subject tag as the human-visible fallback. The id is
  ENCODED in the Message-ID, never stored in a lookup table — the
  association is derived, like everything else."
  [{:keys [x-tik-ticket in-reply-to references subject]}]
  (or (some-> x-tik-ticket str/trim not-empty)
      (some->> (str in-reply-to " " references)
               (re-find #"tik\.([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")
               second)
      (second (re-find #"\[tik ([0-9a-f-]+)\]" (str subject)))))

(defn authserv-id-of
  "The authserv-id of one Authentication-Results value, lower-cased: the
  first whitespace token before the first `;` (RFC 8601 allows a version
  token after it). nil for a blank or all-`;` header."
  [ar]
  (some-> (first (str/split (str ar) #";")) str/trim (str/split #"\s+")
          first not-empty str/lower-case))

(defn dkim-passing-domains
  "The domains that pass DKIM per the TOPMOST `Authentication-Results`
  header of the message, when its authserv-id is trusted (`trusted?`, a
  predicate over the lower-cased id; a set of ids works as one).

  Only the topmost header counts, the first in header order: the MTA
  that delivered the message prepended it after every header the sender
  wrote, so a sender cannot place one above it. A header lower down may
  claim any id, including ours, and is never read; when the topmost one
  is not trusted the message has no verdict, whatever sits below it.
  This holds only when the receiving MTA stamps every message it
  delivers; one that delivers some mail without a header of its own
  leaves the sender's forgery on top."
  [{:keys [auth-results]} trusted?]
  (let [top (first auth-results)
        authserv (authserv-id-of top)]
    (if-not (and authserv (trusted? authserv))
      #{}
      (set
       (for [method (rest (str/split (str top) #";"))
             :when (re-find #"(?i)\bdkim\s*=\s*pass\b" method)
             :let [d (second (re-find #"(?i)header\.d\s*=\s*([\w.-]+)" method))]
             :when d]
         (str/lower-case d))))))

(defn dkim-aligned?
  "Is `from-domain` authenticated by one of the `passing` DKIM domains —
  exact, or a subdomain (relaxed DMARC-style alignment)? Total over a nil
  from-domain (a From with no @domain). NOTE: relaxed alignment trusts
  `header.d` as a registered domain — it does not consult the public
  suffix list, which is sound here because `header.d` comes from a DKIM
  signature the MTA actually verified (nobody can sign as a bare TLD)."
  [from-domain passing]
  (boolean (when from-domain
             (some #(or (= from-domain %) (str/ends-with? from-domain (str "." %)))
                   passing))))

(defn require-dkim!
  "When `bridge.edn` carries `:dkim {:require true :authserv-id …}`, gate
  the sender BEFORE its From→actor mapping is trusted: the From domain
  must be DKIM-authenticated by the topmost Authentication-Results header,
  stamped by a trusted verifier, else refuse — the sender→actor binding
  becomes cryptographic, not header-trusting."
  [{:keys [dkim]} {:keys [from] :as msg}]
  (when (:require dkim)
    (let [trusted? (authserv/authserv-matcher (:authserv-id dkim))
          from-domain (some-> from (str/split #"@") second str/lower-case)]
      (when-not trusted?
        (throw (ex-info ":dkim {:require true} needs :authserv-id (your MTA's verifier id)"
                        {:reason :dkim/no-authserv-id})))
      (let [passing (dkim-passing-domains msg trusted?)
            top (authserv-id-of (first (:auth-results msg)))]
        (when-not (and from-domain (dkim-aligned? from-domain passing))
          (throw (ex-info (str "refusing " (or from "an unsigned sender") ": no dkim=pass"
                               " for " (or from-domain "its domain")
                               " in the topmost Authentication-Results from a trusted verifier "
                               (pr-str (:authserv-id dkim))
                               (cond
                                 (nil? top) " (the message has none)"
                                 (not (trusted? top)) (str " (the topmost is stamped by " top ")")
                                 (seq passing) (str " (passing: " passing ")")))
                          {:reason :dkim/unaligned :from from})))))))
