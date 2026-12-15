;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.witness-mark
  "Witness marks (ADR 0055, point 9): a dedicated witness key's composite
  signature, under the context string `tik-witness`, over a body that
  names what it observed and when.

  A mark over a ticket head signs

    {:witness/ticket #uuid \"…\" :witness/head \"sha256-…\" :witness/at #inst \"…\"}

  and a mark over a store root signs

    {:witness/root \"sha256-…\" :witness/at #inst \"…\"}

  in canonical EDN. The head's id commits to its whole ancestry (ADR 0004)
  and the root to every ticket's heads, so the body need not carry the
  bytes it observed. The instant lies inside the signed body, so a mark
  made later cannot pass as an earlier one without forging ML-DSA-87.

  The mark is a sidecar `<head-or-root>.cwitness.<fingerprint>` whose
  bytes are the canonical EDN of the body with `:witness/signature`, the
  base64 composite signature, added. A reader takes the signature out,
  emits the rest canonically and verifies it, and accepts the mark only
  when its bytes are exactly that canonical form, so one mark has one
  byte string."
  (:require [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.object-signature :as object-signature])
  (:import (java.nio.charset StandardCharsets)
           (java.time Instant)
           (java.util Base64)))

(set! *warn-on-reflection* true)

(def kind
  "The kind segment of a witness mark's sidecar name."
  "cwitness")

(def max-bytes
  "The most bytes a witness mark may hold: the body and a composite
  signature of at most 4731 bytes in base64, with room to spare."
  16384)

(defn head-body
  "The body of a mark over the head `head` of ticket `ticket` made at `at`."
  [ticket head at]
  {:witness/ticket ticket :witness/head head :witness/at (canonical/normalize-inst at)})

(defn root-body
  "The body of a mark over the store root `root` made at `at`."
  [root at]
  {:witness/root root :witness/at (canonical/normalize-inst at)})

(defn- body-bytes
  ^bytes [body]
  (.getBytes (canonical/emit body) StandardCharsets/UTF_8))

(defn sidecar-name
  "The sidecar name of the mark over `target` by the key `fingerprint`."
  ^String [target fingerprint]
  (object-signature/sidecar-name target kind fingerprint))

(defn sign
  "The mark over `body` by the composite key in the key file `key-path`:
  {:name :bytes :fingerprint}, where `target` names the head or root the
  sidecar sits beside. Refuses as tik.object-signature/sign does."
  [key-path target body]
  (let [{:keys [signature fingerprint]}
        (object-signature/sign key-path object-signature/witness-context (body-bytes body))]
    {:name (sidecar-name target fingerprint)
     :fingerprint fingerprint
     :bytes (body-bytes (assoc body :witness/signature
                               (.encodeToString (Base64/getEncoder) ^bytes signature)))}))

(def ^:private head-keys #{:witness/ticket :witness/head :witness/at :witness/signature})
(def ^:private root-keys #{:witness/root :witness/at :witness/signature})

(defn read-mark
  "The body and signature of the mark `mark-bytes`: {:body :signature},
  or nil unless the bytes are the canonical EDN of a head or root mark
  and nothing else."
  [^bytes mark-bytes]
  (when (and (bytes? mark-bytes) (<= (alength mark-bytes) max-bytes))
    (let [text (String. mark-bytes StandardCharsets/UTF_8)
          m (try (canonical/parse text) (catch Exception _ nil))
          sig (when (map? m) (:witness/signature m))]
      (when (and (map? m)
                 (contains? #{head-keys root-keys} (set (keys m)))
                 (instance? Instant (:witness/at m))
                 (string? sig)
                 (re-matches #"[A-Za-z0-9+/]+={0,2}" sig)
                 (if (contains? m :witness/head)
                   (and (uuid? (:witness/ticket m)) (string? (:witness/head m)))
                   (string? (:witness/root m)))
                 (= text (try (canonical/emit m) (catch Exception _ nil))))
        {:body (dissoc m :witness/signature)
         :signature (try (.decode (Base64/getDecoder) ^String sig)
                         (catch IllegalArgumentException _ nil))}))))

(defn judge
  "The verdict on the mark sidecar `name` with bytes `mark-bytes` over
  `target`, against `registry` (tik.event-signature/registry of
  `actors`): {:verdict v :witness actor :at instant}. `expect` is the
  part of the body the reader knows, {:witness/ticket :witness/head} for
  a head or {:witness/root} for a root. v is :verified, :malformed (not a
  mark, or one that names something other than `expect`), or a verdict of
  tik.object-signature/judge."
  [registry {:keys [name target expect mark-bytes]}]
  (let [fpr (object-signature/sidecar-fingerprint target kind name)
        {:keys [body signature]} (read-mark mark-bytes)]
    (if-not (and body signature (= expect (select-keys body (keys expect))))
      {:verdict :malformed}
      (let [{:keys [verdict actor]}
            (object-signature/judge registry object-signature/witness-context
                                    {:fingerprint fpr :message (body-bytes body)
                                     :signature signature})]
        {:verdict verdict
         :witness (when (= :verified verdict) actor)
         :at (:witness/at body)}))))

(def verdict-text
  "What each verdict of `judge` says, as a phrase after the mark."
  (assoc object-signature/verdict-text
         :malformed "is not a witness mark over this target"))

(defn mark-name?
  "Whether `name` names a witness mark."
  [name]
  (str/includes? (str name) (str "." kind ".")))
