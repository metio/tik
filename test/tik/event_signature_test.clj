;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.event-signature-test
  "Composite event signatures (ADR 0055): sidecar names, signing from a
  key file, and every verdict `judge` can give."
  (:require [briko.composite :as composite]
            [briko.process :as proc]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.composite-key :as ck]
            [tik.event-signature :as es]
            [tik.harness :as h])
  (:import (java.nio.file Files LinkOption)
           (java.nio.file.attribute PosixFilePermissions)))

(def ^:private event-id
  "sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(def ^:private event-bytes (.getBytes "{:event/actor \"alice\"}" "UTF-8"))

(defn- key-pair
  "A fresh composite key pair with its fingerprint."
  []
  (let [{:keys [private-key public-key]} (composite/generate-key ck/scheme)]
    {:sk private-key :pk public-key :fpr (ck/fingerprint public-key)}))

(def ^:private a (delay (key-pair)))
(def ^:private b (delay (key-pair)))

(defn- registry
  "The composite registry of the actors `lines`."
  [& lines]
  (es/registry (str/join (map #(str % "\n") lines))))

(defn- line
  "The actors line granting the key pair's public key to `actor` in `nss`."
  [actor nss {:keys [pk]}]
  (ck/actors-line actor nss pk))

(defn- verdict
  "The verdict of `judge` under `reg` on alice's event, with `m` merged in."
  [reg m]
  (:verdict (es/judge reg (merge {:actor "alice" :event-id event-id :event-bytes event-bytes} m))))

(deftest sidecar_names_carry_the_event_and_the_fingerprint
  (let [fpr (:fpr @a)
        n (es/sidecar-name event-id fpr)]
    (is (= (str event-id ".csig." fpr) n))
    (is (es/sidecar? n))
    (is (not (es/sidecar? (str event-id ".sig.abc"))) "an SSHSIG sidecar is no composite one")
    (is (= fpr (es/sidecar-fingerprint event-id n)))
    (testing "anything but <event-id>.csig.<64 lowercase hex> names no fingerprint"
      (doseq [bad [(str event-id ".csig." (subs fpr 1))
                   (str event-id ".csig." (str/upper-case fpr))
                   (str event-id ".csig." fpr ".tmp")
                   (str "sha256-other.csig." fpr)
                   (str event-id ".sig." fpr)]]
        (is (nil? (es/sidecar-fingerprint event-id bad)) bad)))
    (is (= [n] (es/sidecar-names [n (str event-id ".sig.x") (str "sha256-other.csig." fpr)] event-id)))
    (is (= #{event-id "sha256-other"}
           (es/event-ids [n (str "sha256-other.csig." fpr) (str event-id ".sig.x")])))))

(deftest a_signature_verifies_as_its_registered_actor
  (let [sig (es/sign-bytes (:sk @a) event-bytes)
        n (es/sidecar-name event-id (:fpr @a))
        reg (registry (line "alice" ["tik-event"] @a))]
    (is (= :verified (verdict reg {:name n :signature sig})))
    (is (= (:fpr @a) (:fingerprint (es/judge reg {:actor "alice" :event-id event-id :event-bytes event-bytes
                                                  :name n :signature sig}))))))

(deftest every_broken_rule_has_its_own_verdict
  (let [sig (es/sign-bytes (:sk @a) event-bytes)
        n-a (es/sidecar-name event-id (:fpr @a))
        n-b (es/sidecar-name event-id (:fpr @b))]
    (testing "a tampered sidecar"
      (let [t (aclone ^bytes sig)]
        (aset-byte t 100 (unchecked-byte (bit-xor (aget t 100) 1)))
        (is (= :bad-signature (verdict (registry (line "alice" ["tik-event"] @a)) {:name n-a :signature t})))))
    (testing "the ECDSA half tampered"
      (let [t (aclone ^bytes sig)
            i (dec (alength t))]
        (aset-byte t i (unchecked-byte (bit-xor (aget t i) 1)))
        (is (= :bad-signature (verdict (registry (line "alice" ["tik-event"] @a)) {:name n-a :signature t})))))
    (testing "tampered event bytes"
      (is (= :bad-signature (verdict (registry (line "alice" ["tik-event"] @a))
                                     {:name n-a :signature sig
                                      :event-bytes (.getBytes "{:event/actor \"mallory\"}" "UTF-8")}))))
    (testing "a signature made under another context"
      (let [other (composite/sign ck/scheme (:sk @a) "tik-process" event-bytes)]
        (is (= :bad-signature (verdict (registry (line "alice" ["tik-event" "tik-process"] @a))
                                       {:name n-a :signature other})))))
    (testing "a sidecar renamed to another registered key's fingerprint"
      (is (= :bad-signature (verdict (registry (line "alice" ["tik-event"] @a) (line "alice" ["tik-event"] @b))
                                     {:name n-b :signature sig}))))
    (testing "a key actors does not register"
      (is (= :unknown-key (verdict (registry (line "alice" ["tik-event"] @b)) {:name n-a :signature sig})))
      (is (= :unknown-key (verdict {} {:name n-a :signature sig}))))
    (testing "a key registered on two lines grants nothing"
      (is (= :unknown-key (verdict (registry (line "alice" ["tik-event"] @a) (line "alice" ["tik-witness"] @a))
                                   {:name n-a :signature sig}))))
    (testing "a key registered for another actor"
      (is (= :other-actor (verdict (registry (line "bob" ["tik-event"] @a)) {:name n-a :signature sig}))))
    (testing "a key registered without tik-event"
      (is (= :not-granted (verdict (registry (line "alice" ["tik-process" "tik-witness"] @a))
                                   {:name n-a :signature sig}))))
    (testing "a name that is not <event-id>.csig.<fingerprint>"
      (is (= :bad-name (verdict (registry (line "alice" ["tik-event"] @a))
                                {:name (str "sha256-other.csig." (:fpr @a)) :signature sig}))))
    (testing "an empty or truncated signature"
      (is (= :bad-signature (verdict (registry (line "alice" ["tik-event"] @a))
                                     {:name n-a :signature (byte-array 0)})))
      (is (= :bad-signature (verdict (registry (line "alice" ["tik-event"] @a))
                                     {:name n-a :signature (java.util.Arrays/copyOf ^bytes sig 4600)}))))
    (is (every? string? (vals es/verdict-text)))))

(defn- chmod!
  "Set the POSIX permissions of `f` to `perms`."
  [f perms]
  (Files/setPosixFilePermissions (.toPath (io/file f)) (PosixFilePermissions/fromString perms)))

(deftest signing_from_a_key_file
  (let [dir (h/temp-dir! "es")
        kf (str (io/file dir "key"))
        {:keys [public-key fingerprint]} (ck/generate! kf)
        {:keys [name signature] :as r} (es/signed kf event-id event-bytes)]
    (is (= (es/sidecar-name event-id fingerprint) name))
    (is (= fingerprint (:fingerprint r)))
    (is (es/verify-with-key public-key event-bytes signature))
    (testing "the signature is made under the event context only"
      (is (not (composite/verify ck/scheme public-key "tik-process" event-bytes signature))))
    (testing "a key file others may read is refused"
      (chmod! kf "rw-r--r--")
      (is (= :composite-key/not-private
             (:reason (ex-data (try (es/signed kf event-id event-bytes) (catch Exception e e))))))
      (chmod! kf "rw-------"))
    (testing "an OpenSSH key is refused with a pointer to tik key generate"
      (let [ssh (str (io/file dir "id"))
            _ (proc/run ["ssh-keygen" "-q" "-t" "ed25519" "-N" "" "-C" "" "-f" ssh] {:timeout-ms 30000})
            e (try (es/signed ssh event-id event-bytes) (catch Exception e e))]
        (is (= :composite-key/not-composite (:reason (ex-data e))))
        (is (re-find #"OpenSSH private key.*tik key generate" (ex-message e)) (ex-message e))))
    (testing "a missing file is refused"
      (is (= :composite-key/unreadable
             (:reason (ex-data (try (es/signed (str (io/file dir "nope")) event-id event-bytes)
                                    (catch Exception e e)))))))
    (is (Files/exists (.toPath (io/file kf)) (make-array LinkOption 0)))))
