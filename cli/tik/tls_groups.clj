;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.tls-groups
  "Whether the TLS named groups an operator asks for with
  -Djdk.tls.namedGroups are the ones this process offers.

  JSSE reads the property once. A native image did so when it was built
  and ignores the property at run time, and a JDK without a named group
  drops its name, both silently. An operator who sets the list to require
  or to forbid a group has to hear that it has no effect."
  (:require [clojure.string :as str])
  (:import (javax.net.ssl SSLContext TrustManager)))

(def property
  "The system property JSSE reads the named groups from."
  "jdk.tls.namedGroups")

(defn- asked
  "The names `value` lists, read as JSSE reads them: one pair of quotes
  around the list removed, split at commas, trimmed, blank entries
  dropped. nil when it asks for nothing."
  [value]
  (let [v (str value)
        v (if (and (< 1 (count v)) (str/starts-with? v "\"") (str/ends-with? v "\""))
            (subs v 1 (dec (count v)))
            v)]
    (when (seq v)
      (into [] (comp (map str/trim) (remove str/blank?)) (str/split v #",")))))

(defn- default-groups
  "The named groups a TLS connection of this process offers, in order.
  The context gets no trust managers, so a trust store that cannot be
  read does not fail the question."
  []
  (let [ctx (doto (SSLContext/getInstance "TLS")
              (.init nil (make-array TrustManager 0) nil))]
    (vec (.getNamedGroups (.getDefaultSSLParameters ctx)))))

(def ^:private remedy
  "a native binary's list is fixed when it is built, so remove the property or run tik.jar on JDK 25.0.5 or later")

(defn problem
  "One sentence saying that the list asked for is not the list in effect,
  or nil. The whole ordered list counts: a native image given a narrower
  or reordered list keeps its own, which offers groups the operator left
  out. `value` is the property's value and `effective` a function
  returning the groups in effect, called only when `value` names a list;
  without arguments both come from this process."
  ([] (problem (System/getProperty property) default-groups))
  ([value effective]
   (when-let [want (asked value)]
     (let [[have failure]
           ;; JSSE refuses a list with a repeated name or without any name
           ;; it supports, the latter as an Error from a class initializer.
           (try [(effective) nil]
                (catch Throwable t [nil (or (ex-message (or (ex-cause t) t)) (str (class t)))]))
           says (str property " asks for " (str/join "," want))]
       (cond
         failure (str says ", which this process cannot use (" failure "); " remedy)
         (not= (map str/lower-case want) (map str/lower-case have))
         (str says " but this process offers " (str/join "," have) "; " remedy))))))
