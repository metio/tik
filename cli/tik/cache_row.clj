;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.cache-row
  "The entries a lens needs from the derivation cache file, read in one
  pass without building the others. The file is one JSON object keyed by ticket id; a lens that
  shows one ticket and its links needs a few of its entries, while
  parsing all of them costs more than deriving those tickets. Jackson's
  streaming parser skips the other entries' values without decoding
  them. The JVM and the native binary carry Jackson; babashka does not,
  so tik.cli-core reaches this namespace through requiring-resolve and
  reads the whole file where it cannot load."
  (:require [cheshire.core :as json]
            [cheshire.factory :as factory])
  (:import (com.fasterxml.jackson.core JsonFactory JsonGenerator JsonParser JsonToken)
           (java.io File StringWriter)))

(defn- value-json
  "The JSON text of the value `p` stands on, consuming it."
  ^String [^JsonParser p]
  (let [w (StringWriter.)]
    (with-open [^JsonGenerator g (.createGenerator ^JsonFactory factory/json-factory w)]
      (.copyCurrentStructure g p))
    (str w)))

(defn read-entries
  "The values stored under the top-level keys `ids` of the JSON object in
  file `f`, by key, each parsed like cheshire.core/parse-string parses
  the whole file; a key the object lacks is absent from the result. One
  scan of the file answers every key, so a file the full parse refuses
  throws here too, and a key that appears twice yields its last value,
  as the full parse keeps."
  [^File f ids]
  (let [wanted (set ids)]
    (with-open [^JsonParser p (.createParser ^JsonFactory factory/json-factory f)]
      (when-not (= JsonToken/START_OBJECT (.nextToken p))
        (throw (ex-info "the derivation cache is no JSON object" {:file (str f)})))
      (loop [found {}]
        (let [token (.nextToken p)]
          (condp = token
            JsonToken/END_OBJECT (update-vals found json/parse-string)
            JsonToken/FIELD_NAME
            (let [k (.currentName p)]
              (.nextToken p)
              (if (contains? wanted k)
                (recur (assoc found k (value-json p)))
                (do (.skipChildren p)
                    (recur found))))
            (throw (ex-info "the derivation cache ends early" {:file (str f)}))))))))

(defn read-entry
  "The value stored under the top-level key `id` of the JSON object in
  file `f`, as read-entries reads it, or nil when the object holds no
  such key."
  [^File f ^String id]
  (get (read-entries f [id]) id))
