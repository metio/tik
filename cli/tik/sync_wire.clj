;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.sync-wire
  "The envelope of the sync API (ADR 0050 part 2): how a request or an
  answer of /s/<store>/v1/ travels as bytes. Everything else in the sync
  code speaks plain values, so this namespace is the one place that
  knows the encoding.

  A message is a tree of maps with string keys, vectors, strings,
  integers, booleans, nil and byte arrays. Byte arrays carry the exact
  bytes of events, sidecars, definitions, trust inputs and blobs, which
  derivation and signatures depend on, so the envelope must hand them
  back unchanged.

  The encoding is EDN text in which a byte array is the tagged base64
  string #b64 \"…\", sent as `content-type`. ADR 0050 chose CBOR
  (RFC 8949) for its byte strings; it replaces this encoding inside
  `encode` and `decode` once a CBOR codec exists.

  `decode` reads only this shape and fails well: any other value,
  another tag, a map with a key that is not a string, or nesting deeper
  than `max-depth` is an ex-info with :reason :sync/malformed."
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [tik.canonical :as canonical])
  (:import (java.io PushbackReader StringReader)
           (java.util Base64)))

(set! *warn-on-reflection* true)

(def content-type
  "The media type of an encoded message."
  "application/edn")

(def ^:private max-depth
  "How deep a message may nest: an answer of `want` is four levels deep."
  16)

(defn- malformed [why]
  (ex-info (str "malformed sync message: " why) {:reason :sync/malformed :why why}))

(defn- emit-string [^StringBuilder sb ^String s]
  (.append sb \")
  (doseq [c s]
    (case c
      \" (.append sb "\\\"")
      \\ (.append sb "\\\\")
      \newline (.append sb "\\n")
      \return (.append sb "\\r")
      \tab (.append sb "\\t")
      (if (< (int c) 32)
        (.append sb (format "\\u%04x" (int c)))
        (.append sb c))))
  (.append sb \"))

(defn- emit [^StringBuilder sb x depth]
  (when (> (long depth) max-depth) (throw (malformed "nests too deep")))
  (cond
    (nil? x) (.append sb "nil")
    (or (boolean? x) (int? x)) (.append sb (str x))
    (string? x) (emit-string sb x)
    (bytes? x) (do (.append sb "#b64 ")
                   (emit-string sb (.encodeToString (Base64/getEncoder) ^bytes x)))
    (map? x) (do (.append sb "{")
                 ;; sorted, so one message has one encoding
                 (doseq [[i [k v]] (map-indexed vector (sort-by key x))]
                   (when-not (string? k) (throw (malformed (str "a map key is not a string: " (pr-str k)))))
                   (when (pos? (long i)) (.append sb " "))
                   (emit-string sb k)
                   (.append sb " ")
                   (emit sb v (inc (long depth))))
                 (.append sb "}"))
    (sequential? x) (do (.append sb "[")
                        (doseq [[i v] (map-indexed vector x)]
                          (when (pos? (long i)) (.append sb " "))
                          (emit sb v (inc (long depth))))
                        (.append sb "]"))
    :else (throw (malformed (str "cannot encode a " (.getName (class x)))))))

(defn encode
  "The bytes of the message `x`."
  ^bytes [x]
  (let [sb (StringBuilder.)]
    (emit sb x 0)
    (.getBytes (str sb) "UTF-8")))

(defn- b64 [s]
  (when-not (string? s) (throw (malformed "#b64 tags a string")))
  (try (.decode (Base64/getDecoder) ^String s)
       (catch IllegalArgumentException _ (throw (malformed "#b64 holds no base64")))))

(defn- check [x depth]
  (when (> (long depth) max-depth) (throw (malformed "nests too deep")))
  (cond
    (or (nil? x) (boolean? x) (int? x) (string? x) (bytes? x)) x
    (map? x) (do (doseq [[k v] x]
                   (when-not (string? k) (throw (malformed (str "a map key is not a string: " (pr-str k)))))
                   (check v (inc (long depth))))
                 x)
    (vector? x) (do (doseq [v x] (check v (inc (long depth)))) x)
    :else (throw (malformed (str "holds a " (.getName (class x)))))))

(defn- nesting-depth
  "The deepest bracket nesting of `text` outside strings, counted
  before reading, since the reader recurses once per level."
  [^String text]
  (loop [i 0 depth 0 deepest 0 in-string? false]
    (if (>= i (.length text))
      deepest
      (let [c (.charAt text i)]
        (cond
          in-string? (case c
                       \\ (recur (+ i 2) depth deepest true)
                       \" (recur (inc i) depth deepest false)
                       (recur (inc i) depth deepest true))
          (= c \") (recur (inc i) depth deepest true)
          (#{\{ \[ \(} c) (recur (inc i) (inc depth) (max deepest (inc depth)) false)
          (#{\} \] \)} c) (recur (inc i) (dec depth) deepest false)
          :else (recur (inc i) depth deepest false))))))

(defn decode
  "The message the bytes `bs` encode, or an ex-info with :sync/malformed."
  [^bytes bs]
  (when-not (bytes? bs) (throw (malformed "no bytes")))
  (let [text (String. bs "UTF-8")]
    (when (str/blank? text) (throw (malformed "empty")))
    (when (> (long (nesting-depth text)) (inc (long max-depth))) (throw (malformed "nests too deep")))
    (let [r (PushbackReader. (StringReader. text))
          x (try (edn/read {:readers {'b64 b64}
                            :default (fn [tag _] (throw (malformed (str "unknown tag #" tag))))
                            :eof ::eof}
                           r)
                 (catch clojure.lang.ExceptionInfo e
                   (if (= :sync/malformed (:reason (ex-data e))) (throw e) (throw (malformed (ex-message e)))))
                 (catch Exception e (throw (malformed (or (ex-message e) "unreadable")))))]
      (when (= ::eof x) (throw (malformed "empty")))
      (when-not (= ::eof (try (edn/read {:eof ::eof} r) (catch Exception _ nil)))
        (throw (malformed "trailing data")))
      (check x 0))))

(defn trust-digest
  "One digest over every trust input's name and digest, so a client
  tells from one value whether any of them changed."
  [inputs]
  (canonical/address-of-bytes
   (.getBytes (str/join "\n" (map #(str (get % "name") " " (get % "digest")) inputs)) "UTF-8")))

(def named-definition-re
  "The name of a named process definition, processes/<name>.edn."
  #"[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.edn")

(def archived-sidecar-re
  "The name of a signature beside an archived definition: the hash it
  signs, its kind and the signer's fingerprint."
  #"(sha256-[0-9a-f]{64})\.(sig|pqsig)\.[0-9A-Za-z_-]{1,100}")

(defn archived-sidecar-target
  "The definition hash the archived signature `name` signs, or nil."
  [name]
  (when (string? name) (second (re-matches archived-sidecar-re name))))

(defn named-definition?
  "Whether `name` names a named process definition."
  [name]
  (boolean (and (string? name) (re-matches named-definition-re name))))
