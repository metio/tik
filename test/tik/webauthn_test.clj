;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.webauthn-test
  (:require [clojure.test :refer [deftest is testing]]
            [tik.authenticator :as a]
            [tik.webauthn :as webauthn]))

(def ^:private origin "http://localhost:7777")

(defn- challenge
  "A fresh challenge: [bytes base64url]."
  []
  (let [bs (byte-array (map unchecked-byte (repeatedly 32 #(rand-int 256))))]
    [bs (webauthn/b64url bs)]))

(defn- expect
  "What the server expects of a ceremony for challenge bytes `c`."
  [c]
  {:challenge c :origin origin :rp-id "localhost"})

(defn- refused
  "The rule `f` refuses with, or :accepted."
  [f]
  (try (f) :accepted
       (catch clojure.lang.ExceptionInfo e (or (webauthn/refusal e) (throw e)))))

(deftest a-registration-yields-the-credential-for-both-key-types
  (doseq [alg [:eddsa :es256]]
    (let [cred (a/credential alg)
          [c c64] (challenge)
          got (webauthn/registration (a/registration cred c64 {:origin origin}) (expect c))]
      (is (= (webauthn/b64url (:id cred)) (:credential-id got)))
      (is (= (webauthn/b64url (:cose cred)) (:public-key got)))
      (is (= alg (:alg got))))))

(deftest a-registration-breaking-one-rule-is-refused-by-that-rule
  (let [cred (a/credential)
        [c c64] (challenge)
        [_ other64] (challenge)
        reg #(webauthn/registration (a/registration cred (or (:challenge %) c64) (merge {:origin origin} %)) (expect c))]
    (is (= :accepted (refused #(reg {}))))
    (is (= :origin (refused #(reg {:origin "http://localhost:8888"}))))
    (is (= :origin (refused #(reg {:origin "http://evil.example"}))))
    (is (= :origin (refused #(reg {:extra {"crossOrigin" true}}))))
    (is (= :challenge (refused #(reg {:challenge other64}))))
    (is (= :type (refused #(reg {:type "webauthn.get"}))))
    (is (= :rp-id (refused #(reg {:rp-id "evil.example"}))))
    (is (= :user-verification (refused #(reg {:flags [:up :at]}))) "a touch without PIN or biometric is not enough")
    (is (= :user-presence (refused #(reg {:flags [:uv :at]}))))
    (is (= :attestation (refused #(reg {:flags [:up :uv]}))) "a registration must carry its credential")))

(deftest an-assertion-verifies-under-the-bound-key-only
  (doseq [alg [:eddsa :es256]]
    (let [cred (a/credential alg)
          other (a/credential alg)
          pk (webauthn/b64url (:cose cred))
          [c c64] (challenge)]
      (is (= {:credential-id (webauthn/b64url (:id cred)) :sign-count 7}
             (webauthn/assertion (a/assertion cred c64 {:origin origin :count 7}) pk (expect c))))
      (is (= :signature (refused #(webauthn/assertion (a/assertion other c64 {:origin origin}) pk (expect c))))
          "another key's signature does not verify"))))

(deftest an-assertion-breaking-one-rule-is-refused-by-that-rule
  (let [cred (a/credential)
        pk (webauthn/b64url (:cose cred))
        [c c64] (challenge)
        [_ other64] (challenge)
        sign-in #(webauthn/assertion (a/assertion cred (or (:challenge %) c64) (merge {:origin origin} %)) pk (expect c))]
    (is (= :accepted (refused #(sign-in {}))))
    (is (= :challenge (refused #(sign-in {:challenge other64}))) "a replayed answer names an old challenge")
    (is (= :origin (refused #(sign-in {:origin "http://127.0.0.1:7777"}))))
    (is (= :type (refused #(sign-in {:type "webauthn.create"}))))
    (is (= :rp-id (refused #(sign-in {:rp-id "127.0.0.1"}))))
    (is (= :user-verification (refused #(sign-in {:flags [:up]}))))
    (is (= :user-presence (refused #(sign-in {:flags [:uv]}))))
    (testing "a tampered field breaks the signature"
      (let [answer (a/assertion cred c64 {:origin origin})
            ad (webauthn/unb64url (get answer "authenticatorData"))
            _ (aset-byte ad 33 (unchecked-byte 9))]
        (is (= :signature (refused #(webauthn/assertion (assoc answer "authenticatorData" (webauthn/b64url ad)) pk (expect c)))))))
    (is (= :signature (refused #(webauthn/assertion (dissoc (a/assertion cred c64 {:origin origin}) "signature") pk (expect c)))))))

(deftest only-es256-and-eddsa-keys-are-accepted
  (is (= :cose (refused #(webauthn/cose-key (a/cbor {1 3, 3 -257, -1 (byte-array 256), -2 (byte-array 3)}))))
      "an RSA key")
  (is (= :cose (refused #(webauthn/cose-key (a/cbor {1 2, 3 -7, -1 1, -2 (byte-array 31), -3 (byte-array 32)}))))
      "a short coordinate")
  (is (= :cose (refused #(webauthn/cose-key (a/concat-bytes (:cose (a/credential)) (byte-array 1)))))
      "bytes after the key"))

(deftest hostile-cbor-is-refused-with-words
  (is (= :cbor (refused #(webauthn/cbor (byte-array [(unchecked-byte 0xa2) 1 1 1 2])))) "a key named twice")
  (is (= :cbor (refused #(webauthn/cbor (byte-array (repeat 20 (unchecked-byte 0x81)))))) "nesting too deep")
  (is (= :cbor (refused #(webauthn/cbor (byte-array [(unchecked-byte 0x9f)])))) "an indefinite length")
  (is (= :cbor (refused #(webauthn/cbor (byte-array [(unchecked-byte 0x5a) 0x7f 0 0 0])))) "a length past the end")
  (is (= :cbor (refused #(webauthn/cbor (byte-array [(unchecked-byte 0xc1) 0])))) "a tag")
  (is (= :cbor (refused #(webauthn/cbor (byte-array 0)))) "nothing"))

(deftest unb64url-takes-only-base64url
  (is (nil? (webauthn/unb64url "a+b/")) "standard base64 is not base64url")
  (is (nil? (webauthn/unb64url 42)))
  (is (= [1 2 3] (vec (webauthn/unb64url (webauthn/b64url (byte-array [1 2 3])))))))

(deftest the-claimed-challenge-is-read-without-trusting-it
  (let [cred (a/credential)]
    (is (= "abc" (webauthn/claimed-challenge (a/assertion cred "abc" {:origin origin}))))
    (is (nil? (webauthn/claimed-challenge {"clientDataJSON" "not json!"})))
    (is (nil? (webauthn/claimed-challenge {})))))
