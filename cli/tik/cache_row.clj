;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.cache-row
  "One entry of the derivation cache file, read without building the
  others. The file is one JSON object keyed by ticket id; a lens that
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

(defn read-entry
  "The value stored under the top-level key `id` of the JSON object in
  file `f`, parsed like cheshire.core/parse-string parses the whole file,
  or nil when the object holds no such key. The whole object is still
  scanned, so a file the full parse refuses throws here too, and a key
  that appears twice yields its last value, as the full parse keeps."
  [^File f ^String id]
  (with-open [^JsonParser p (.createParser ^JsonFactory factory/json-factory f)]
    (when-not (= JsonToken/START_OBJECT (.nextToken p))
      (throw (ex-info "the derivation cache is no JSON object" {:file (str f)})))
    (loop [found nil]
      (let [token (.nextToken p)]
        (condp = token
          JsonToken/END_OBJECT (some-> found json/parse-string)
          JsonToken/FIELD_NAME
          (let [k (.currentName p)]
            (.nextToken p)
            (if (= id k)
              (recur (value-json p))
              (do (.skipChildren p)
                  (recur found))))
          (throw (ex-info "the derivation cache ends early" {:file (str f)})))))))
