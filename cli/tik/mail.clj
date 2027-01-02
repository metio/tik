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
  (:import (java.time Duration Instant)
           (java.time.format DateTimeFormatter)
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
     :date (header "Date")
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

(defn parse-date
  "The message's Date header as an Instant (RFC 1123 / 2822), or nil when
  absent or unparsable — a deterministic `:at` for content-addressed
  ingest, so re-polling the same message re-mints the same event."
  [date-header]
  (when date-header
    (try
      (Instant/from (.parse DateTimeFormatter/RFC_1123_DATE_TIME (str/trim date-header)))
      (catch Exception _ nil))))

(def ^Duration default-max-date-age
  "How old a Date: header may be before the bridge declines to repeat it,
  unless a config's `:max-date-age` says otherwise. One hour is above a
  poll interval plus ordinary queueing and greylisting delay, and below
  every `:elapsed-since` window of the shipped processes."
  (Duration/ofHours 1))

(defn floor-date
  "The Instant `date` of a Date: header, or the floor when it is older:
  `now` minus `max-age`, truncated to the hour. nil stays nil, so the
  caller's fallback for a missing date applies.

  The sender chooses the header, and `:elapsed-since` measures from a
  create event's `:at`, so an unbounded past date would reach a timed
  stage the moment the mail lands. With the floor a sender backdates by
  at most `max-age` plus one hour.

  A date at or after the floor passes unchanged, so the event minted from
  it is a pure function of the message. The floor itself depends on the
  clock: replicas that ingest the same stale mail within one clock hour
  mint identical events, and replicas on two sides of an hour boundary
  mint two creates under one ticket id, as they do for undated mail."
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
