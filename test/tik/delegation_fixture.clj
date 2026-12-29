;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.delegation-fixture
  "A store with seb in `actors`, an identity registry and a ticket to
  review, plus helpers that write a delegation of either form and the
  verdict it covers: a throwaway key's (ADR 0037), and one that names the
  verdict's digest, as `tik review --batch` does (ADR 0068)."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.dag :as dag]
            [tik.delegation :as delegation]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.harness :as h]
            [tik.sign :as sign]
            [tik.sk-fixture :as sk]
            [tik.store.protocol :as store]
            [tik.store.file :as fstore])
  (:import (java.time Instant)
           (java.time.temporal ChronoUnit)))

(def ^:private repo (System/getProperty "user.dir"))

(defn now
  "The current instant at millisecond precision, as events carry it."
  ^Instant [] (.truncatedTo (Instant/now) ChronoUnit/MILLIS))

(defn keygen!
  "A fresh key pair named `name` in `root`, of ssh-keygen type `key-type` (ed25519 unless given); returns the private key file."
  ([root name] (keygen! root name "ed25519"))
  ([root name key-type]
   (let [k (io/file root name)]
     (h/keygen! k {:type (keyword key-type) :comment name})
     k)))

(defn bytes-of
  "The canonical bytes of event `e` that its signature covers."
  ^bytes [e] (.getBytes (canonical/emit (dissoc e :event/id)) "UTF-8"))

(defn append-signed!
  "Append `e` to store `s` with a detached signature by `key`, unsigned when key is nil."
  [s e key]
  (store/append! s e)
  (when key
    (store/put-sidecar! s (:event/ticket e)
                        (str (:event/id e) ".sig." (sign/fingerprint (sign/pubkey key)))
                        (sign/sign-bytes key (bytes-of e)))))

(defn fixture
  "A store with seb in `actors`, a registry ticket and a ticket to review.
  Returns the pieces a case needs to write its own delegation and verdict.
  `:key-type` is the ssh-keygen type of seb's key, ed25519 by default."
  ([] (fixture {}))
  ([{:keys [key-type] :or {key-type "ed25519"}}]
   (let [root (h/temp-dir! "tik-delegation")
         seb (keygen! root "seb" key-type)
         throwaway (keygen! root "throwaway")
         env {"TIK_KEY" (h/test-key)}
         run (fn [& args] (:out (apply h/tik! {:root root :actor "seb" :env env} args)))]
     (doseq [p ["identity-registry" "support-request"]]
       (io/copy (io/file repo "processes" (str p ".edn"))
                (io/file (doto (io/file root "processes") (.mkdirs)) (str p ".edn"))))
     (run "actor" "add" "seb" (str seb ".pub"))
     (h/grant-composite! root "seb")
     (h/signs-no-definitions! root)
     (let [registry (java.util.UUID/fromString (str/trim (run "new" "identity-registry" "--title" "registry")))
           ticket (java.util.UUID/fromString (str/trim (run "new" "support-request" "--title" "review me")))
           s (fstore/file-store (str root))]
       (h/sshsig! root registry seb)
       (h/sshsig! root ticket seb)
       {:root root :s s :seb seb :throwaway throwaway
        :registry registry :ticket ticket
        :registry-head (first (dag/heads (store/events s registry)))
        :head (first (dag/heads (store/events s ticket)))}))))

(defn delegate!
  "Append seb's delegation to the throwaway key on the registry, signed with `key`, scoped to the ticket's head unless `scope` and `facts` say otherwise. `public-key` replaces the throwaway's public key line, and the map `extra` joins the claim."
  [{:keys [s registry registry-head ticket head throwaway]} key
   & {:keys [at not-after scope facts public-key extra]}]
  (let [at (or at (now))
        e (event/add-attestation
           {:ticket registry :actor "seb" :at at :parents [registry-head]
            :claim (merge {:claim :delegation
                           :delegation/public-key (or public-key (sign/pubkey throwaway))
                           :delegation/not-after (or not-after (.plusSeconds ^Instant at 240))
                           :delegation/scope (or scope #{[ticket head]})
                           :delegation/facts (or facts #{[:review :verdict]})}
                          extra)})]
    (append-signed! s e key)
    e))

(defn verdict!
  "Append a review verdict on the ticket's head signed with the throwaway key; returns the event."
  [{:keys [s ticket head throwaway]} & {:keys [at path actor]}]
  (let [e (event/assert-fact {:ticket ticket :actor (or actor "seb")
                              :at (or at (now)) :parents [head]
                              :path (or path [:review :verdict]) :value :approved})]
    (append-signed! s e throwaway)
    e))

(defn fact
  "seb's unstored assertion of `value` at `path` on the fixture's ticket,
  after its first head or the event `after`."
  [{:keys [ticket head]} path value & {:keys [actor after]}]
  (event/assert-fact {:ticket ticket :actor (or actor "seb") :at (now)
                      :parents [(or (:event/id after) head)] :path path :value value}))

(defn composite-sign!
  "Put a composite signature by the key file `key` beside the stored event `e`."
  [{:keys [s]} e key]
  (let [{:keys [name signature]} (event-signature/signed key (:event/id e) (bytes-of e))]
    (store/put-sidecar! s (:event/ticket e) name signature)))

(defn manifest!
  "Append `actor`'s (seb's) manifest delegation naming the digests of
  `events` to the registry, with a composite signature by the key file
  `key`, unsigned when it is nil; returns the delegation."
  [{:keys [s registry registry-head] :as fx} events key & {:keys [actor]}]
  (let [e (event/add-attestation
           {:ticket registry :actor (or actor "seb") :at (now) :parents [registry-head]
            :claim {:claim :delegation
                    :delegation/events (into #{} (map (comp delegation/digest bytes-of)) events)}})]
    (store/append! s e)
    (when key (composite-sign! fx e key))
    e))

(defn delegate-with-security-key!
  "Register seb's security key `signer` in actors and append a delegation it signs with the authenticator `flags`."
  [f signer flags]
  (spit (io/file (:root f) "actors")
        (str (sign/allowed-signers-line "seb" (sk/public-line signer)) "\n")
        :append true)
  (let [e (delegate! f nil)]
    (store/put-sidecar! (:s f) (:registry f) (str (:event/id e) ".sig.sk")
                        (.getBytes ^String (sk/sign signer sign/namespace-event (bytes-of e)
                                                    :flags flags)
                                   "UTF-8"))
    e))

