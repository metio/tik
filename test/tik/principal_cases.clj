;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.principal-cases
  "Names tik.identity/principal? must accept or refuse, for the tests of the
  kernel predicate and of the function verify.sh states the same grammar
  in. Each is [why name]."
  (:require [clojure.string :as str]))

(defn- text
  "`n` times the character `c`."
  [n c]
  (str/join (repeat n c)))

(defn spiffe-of-length
  "A canonical SPIFFE ID of exactly `n` bytes."
  [n]
  (let [prefix "spiffe://td/"]
    (str prefix (text (- n (count prefix)) \a))))

(def accepted
  "Names that are principals."
  [["a plain name" "seb"]
   ["a plain name with every special character" "Ci_bot-1.x+y@example.org"]
   ["a plain name of 1022 bytes" (text 1022 \a)]
   ["a SPIFFE ID" "spiffe://metio.business/agent/worker"]
   ["a SPIFFE ID with one segment" "spiffe://td/a"]
   ["uppercase in the path" "spiffe://td/Agent_1/x-Y.z"]
   ["a trust domain of 255 characters" (str "spiffe://" (text 255 \d) "/a")]
   ["a SPIFFE ID of 1022 bytes" (spiffe-of-length 1022)]
   ["as many segments as fit" (str "spiffe://td" (text 505 "/a"))]
   ["a segment of three dots" "spiffe://td/..."]
   ["a segment starting with a dot" "spiffe://td/.a"]
   ["a segment ending with dots" "spiffe://td/a../b"]])

(def refused
  "Names that are not principals."
  [["nothing" ""]
   ["an uppercase scheme" "SPIFFE://td/a"]
   ["another scheme" "https://td/a"]
   ["one slash after the scheme" "spiffe:/td/a"]
   ["an uppercase trust domain" "spiffe://Metio.business/a"]
   ["no path" "spiffe://td"]
   ["an empty path" "spiffe://td/"]
   ["an empty trust domain" "spiffe:///x"]
   ["the scheme alone" "spiffe://"]
   ["an empty first segment" "spiffe://td//a"]
   ["an empty inner segment" "spiffe://td/a//b"]
   ["a trailing slash" "spiffe://td/a/"]
   ["a first segment of one dot" "spiffe://td/."]
   ["a first segment of two dots" "spiffe://td/.."]
   ["a leading dot segment" "spiffe://td/./a"]
   ["a leading dot-dot segment" "spiffe://td/../a"]
   ["an inner dot segment" "spiffe://td/a/./b"]
   ["a last dot-dot segment" "spiffe://td/a/.."]
   ["percent-encoding" "spiffe://td/a%2Fb"]
   ["userinfo" "spiffe://user@td/a"]
   ["a port" "spiffe://td:8443/a"]
   ["a query" "spiffe://td/a?q"]
   ["a fragment" "spiffe://td/a#f"]
   ["a plus in the path" "spiffe://td/a+b"]
   ["an at sign in the path" "spiffe://td/a@b"]
   ["a colon in the path" "spiffe://td/a:b"]
   ["a trust domain of 256 characters" (str "spiffe://" (text 256 \d) "/a")]
   ["a plain name of 1023 bytes" (text 1023 \a)]
   ["a SPIFFE ID of 1023 bytes" (spiffe-of-length 1023)]
   ["a star" "spiffe://td/*"]
   ["a star in a plain name" "se*"]
   ["a comma" "spiffe://td/a,seb"]
   ["a negation" "!spiffe://td/a"]
   ["non-ASCII in the trust domain" "spiffe://tüd/a"]
   ["non-ASCII in the path" "spiffe://td/ä"]
   ["non-ASCII in a plain name" "zoë"]
   ["a space" "spiffe://td/a b"]
   ["a leading space" " spiffe://td/a"]
   ["a trailing space" "spiffe://td/a "]
   ["a tab" "spiffe://td/a\tb"]
   ["a double quote" "spiffe://td/a\"b"]
   ["a backslash" "spiffe://td/a\\b"]
   ["a slash in a plain name" "agent/worker"]
   ["a colon in a plain name" "agent:worker"]])
