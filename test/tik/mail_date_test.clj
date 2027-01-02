;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.mail-date-test
  "The time a mail states, read from its Date and Received headers: a pure
  function of the message, lenient over what RFC 5322 mailers write and
  total over what anybody else does."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.mail :as mail])
  (:import (java.time Duration Instant)))

(def ^:private ten (Instant/parse "2026-12-01T10:00:00Z"))

(deftest one_instant_has_many_spellings
  (doseq [date ["Tue, 01 Dec 2026 10:00:00 +0000"
                "Tue, 01 Dec 2026 10:00:00 +0000 (UTC)"
                "Tue, 01 Dec (a (b) c) 2026 10:00:00 +0000"
                "Tue, 01 Dec 2026 10:00:00(c)+0000"
                "Tue, 01 Dec 2026 10:00:00 UT"
                "Tue, 01 Dec 2026 10:00:00 GMT"
                "Tue, 01 Dec 2026 10:00:00 gmt"
                "Tue, 01 Dec 2026 10:00:00 Z"
                "Tue, 01 Dec 2026 10:00:00 a"
                "Tue, 01 Dec 2026 05:00:00 EST"
                "Tue, 01 Dec 2026 03:00:00 PDT"
                "Tue, 01 Dec 2026 15:30:00 +0530"
                "Tue, 01 Dec 2026 06:30:00 -0330"
                "Tue,  1 Dec 2026 10:00:00 +0000"
                "Tue,\t1 Dec 2026\t10:00:00 +0000 "
                "01 Dec 2026 10:00:00 +0000"
                "Wed, 01 Dec 2026 10:00:00 +0000"
                "1 DEC 2026 10:00 +0000"]]
    (is (= ten (mail/parse-date date)) date)))

(deftest a_leap_second_reads_as_the_second_before_it
  (is (= (Instant/parse "2016-12-31T23:59:59Z") (mail/parse-date "31 Dec 2016 23:59:60 +0000"))))

(deftest obsolete_years_are_read_as_rfc_5322_directs
  (doseq [[digits year] {"26" 2026 "00" 2000 "49" 2049 "50" 1950 "99" 1999 "126" 2026 "2026" 2026}]
    (is (= (Instant/parse (str year "-12-01T10:00:00Z"))
           (mail/parse-date (str "01 Dec " digits " 10:00:00 +0000")))
        digits)))

(deftest what_names_no_instant_is_nil
  (doseq [date [nil "" "not-a-date" "(UTC)" "("
                "32 Dec 2026 10:00:00 +0000"
                "30 Feb 2026 10:00:00 +0000"
                "01 Dec 2026 25:00:00 +0000"
                "01 Dec 2026 10:00:61 +0000"
                "01 Dec 2026 10:00:00 +9900"
                "01 Dec 2026 10:00:00 +0099"
                "01 Dec 2026 10:00:00"
                "01 Dec 2026 10:00:00 J"
                "01 Dec 2026 10:00:00 CEST"
                "01 Foo 2026 10:00:00 +0000"]]
    (is (nil? (mail/parse-date date)) (pr-str date))))

(defn- stamp
  "A Received value stamped `minutes` after ten."
  [minutes]
  (str "from a.example by b.example; Tue, 1 Dec 2026 10:" (format "%02d" minutes) ":00 +0000"))

(deftest the_oldest_readable_stamp_is_the_bottom_one
  (let [at #(.plus ^Instant ten (Duration/ofMinutes %))
        bottom "from \"x; 1 Jan 2001 00:00:00 +0000\" (y; z) by b; Tue, 1 Dec 2026 10:01:00 +0000 (UTC)"]
    (is (= (at 1) (mail/received-date {:received [(stamp 9) (stamp 5) bottom]})))
    (is (= (at 5) (mail/received-date {:received [(stamp 9) (stamp 5) "from a by b" "from a by b; soon"]})))
    (is (nil? (mail/received-date {:received ["from a by b"]})))
    (is (nil? (mail/received-date {:received []})))))

(defn- time-of
  "What the message with the header lines `headers` states, as [minutes after ten, source]."
  [& headers]
  (when-let [{:keys [at source]} (mail/message-date (mail/parse-rfc822 (str (str/join "\r\n" headers) "\r\n\r\nb"))
                                                    (Duration/ofMinutes 5))]
    [(.toMinutes (Duration/between ten at)) source]))

(deftest a_message_states_its_date_or_its_oldest_stamp
  (let [date #(str "Date: Tue, 1 Dec 2026 " % ":00 +0000")
        received #(str "Received: " (stamp %))]
    (is (= [0 :date] (time-of (date "10:00"))))
    (is (= [7 :received] (time-of (received 9) (received 7))))
    (is (= [7 :received] (time-of "Date: soon" (received 7))))
    (testing "a Date past the oldest stamp is that sender's wrong clock"
      (is (= [0 :received-clamp] (time-of (date "12:00") (received 0))))
      (is (= [0 :received-clamp] (time-of (date "10:06") (received 0)))))
    (testing "five minutes of drift are not"
      (is (= [5 :date] (time-of (date "10:05") (received 0)))))
    (testing "a draft sent later keeps its Date"
      (is (= [-60 :date] (time-of (date "09:00") (received 0)))))
    (testing "of two Dates neither is the message's"
      (is (= [7 :received] (time-of (date "10:00") (date "10:01") (received 7))))
      (is (nil? (time-of (date "10:00") (date "10:00")))))
    (testing "a folded stamp is read"
      (is (= [0 :received] (time-of "Received: from a by b;" "\tTue, 1 Dec 2026 10:00:00 +0000"))))
    (is (nil? (time-of "Subject: when")))))

(def ^:private tokens ["Tue," "01" "Dec" "2026" "10:00:00" "+0000" "(UTC)"])

(defspec parse_date_is_total 500
  (prop/for-all [text (gen/one-of
                       [gen/string
                        (gen/fmap (fn [[i copies]]
                                    (str/join " " (concat (take i tokens)
                                                          (repeat copies (nth tokens i))
                                                          (drop (inc i) tokens))))
                                  (gen/tuple (gen/choose 0 (dec (count tokens))) (gen/elements [0 2])))
                        (gen/fmap #(str/join " " %) (gen/vector (gen/elements (into tokens ["99" "-9999" "EST" ";" "("]))))])]
    (let [t (mail/parse-date text)]
      (or (nil? t) (instance? Instant t)))))
