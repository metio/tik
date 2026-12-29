;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.composite-key-test
  "Composite keys (ADR 0055, points 4 and 5): key files, public key lines
  and the composite lines of `actors`."
  (:require [briko.composite :as composite]
            [briko.digest :as digest]
            [briko.process :as proc]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.composite-key :as ck]
            [tik.event-signature :as es]
            [tik.harness :as h]
            [tik.sign :as sign])
  (:import (java.nio.file Files LinkOption Path)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.security KeyPairGenerator)
           (java.security.spec ECGenParameterSpec)
           (java.util Arrays Base64)))

(def ^:private pk-a (delay (:public-key (composite/generate-key ck/scheme))))
(def ^:private pk-b (delay (:public-key (composite/generate-key ck/scheme))))

(defn- b64 [^bytes b] (.encodeToString (Base64/getEncoder) b))

(defn- line
  ([actor nss] (line actor nss @pk-a))
  ([actor nss pk] (line actor nss pk "mldsa87-p384"))
  ([actor nss pk type] (str actor " namespaces=\"" nss "\" " type " " (b64 pk))))

(defn- path ^Path [f] (.toPath (io/file f)))

(defn- chmod! [f perms]
  (Files/setPosixFilePermissions (path f) (PosixFilePermissions/fromString perms)))

(defn- perms [f]
  (PosixFilePermissions/toString (Files/getPosixFilePermissions (path f) (make-array LinkOption 0))))

(defn- private-file!
  "A file holding `text`, rw------- unless `mode` says otherwise."
  ([text] (private-file! text "rw-------"))
  ([text mode]
   (let [f (io/file (h/temp-dir! "ck") "key")]
     (spit f text)
     (chmod! f mode)
     (str f))))

(defn- reason [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (assoc (ex-data e) :message (ex-message e)))))

(defn- ssh-key!
  "An unencrypted OpenSSH key of `type` (and `bits`) made by ssh-keygen,
  rw-------; returns its path."
  [type bits]
  (let [f (io/file (h/temp-dir! "ssh") "id")
        r (proc/run (cond-> ["ssh-keygen" "-q" "-t" type "-N" "" "-C" "" "-f" (str f)]
                      bits (conj "-b" (str bits)))
                    {:timeout-ms 30000})]
    (is (zero? (:exit r)) (:err r))
    (str f)))

;; key files

(deftest a-generated-key-is-one-private-pem-file
  (let [f (str (io/file (h/temp-dir! "ck") "key"))
        {:keys [file public-key fingerprint]} (ck/generate! f)]
    (is (= f file))
    (is (= "rw-------" (perms f)))
    (is (str/starts-with? (slurp f) (str "-----BEGIN" " PRIVATE KEY-----")))
    (is (= 2689 (alength ^bytes public-key)))
    (is (re-matches #"[0-9a-f]{64}" fingerprint))
    (is (= (seq public-key) (seq (ck/public-key-of f))) "the public key is derived from the file")
    (is (= 1 (count (.list (.getParentFile (io/file f))))) "nothing but the key file is written")))

(deftest two-generated-keys-differ
  (let [d (h/temp-dir! "ck")]
    (is (not= (:fingerprint (ck/generate! (str (io/file d "a"))))
              (:fingerprint (ck/generate! (str (io/file d "b"))))))))

(deftest generate-never-replaces-anything
  (let [d (h/temp-dir! "ck")
        f (io/file d "key")
        target (io/file d "target")]
    (spit f "keep")
    (is (= :composite-key/exists (:reason (reason #(ck/generate! (str f))))))
    (is (= "keep" (slurp f)))
    (testing "a dangling symbolic link counts as something"
      (let [link (io/file d "link")]
        (Files/createSymbolicLink (path link) (path target) (make-array FileAttribute 0))
        (is (= :composite-key/exists (:reason (reason #(ck/generate! (str link))))))
        (is (not (.exists target)))))
    (is (= :composite-key/no-key (:reason (reason #(ck/generate! "")))))))

(deftest a-key-file-others-may-read-is-refused
  (let [f (str (io/file (h/temp-dir! "ck") "key"))
        _ (ck/generate! f)]
    (doseq [mode ["rw-r--r--" "rw-r-----" "rw----r--" "rw-rw----"]]
      (chmod! f mode)
      (let [r (reason #(ck/load-private-key f))]
        (is (= :composite-key/not-private (:reason r)) mode)
        (is (str/includes? (:message r) f) mode)))
    (chmod! f "rw-------")
    (is (bytes? (ck/load-private-key f)))))

(deftest a-linked-or-missing-key-file-is-refused
  (let [d (h/temp-dir! "ck")
        f (str (io/file d "key"))
        link (io/file d "link")]
    (ck/generate! f)
    (Files/createSymbolicLink (path link) (path f) (make-array FileAttribute 0))
    (is (= :composite-key/not-private (:reason (reason #(ck/load-private-key (str link))))))
    (is (= :composite-key/unreadable (:reason (reason #(ck/load-private-key (str (io/file d "none")))))))
    (is (= :composite-key/no-key (:reason (reason #(ck/load-private-key nil)))))))

(deftest openssh-keys-are-refused-with-a-pointer-to-tik-key-generate
  (doseq [[type bits] [["ed25519" nil] ["ecdsa" 384] ["ecdsa" 256] ["rsa" 2048]]]
    (let [f (ssh-key! type bits)
          r (reason #(ck/load-private-key f))
          named ({"ed25519" "ssh-ed25519" "ecdsa" (str "ecdsa-sha2-nistp" bits) "rsa" "ssh-rsa"} type)]
      (is (= :composite-key/not-composite (:reason r)) type)
      (is (str/includes? (:message r) (str "an OpenSSH private key (" named ")")) (:message r))
      (is (str/includes? (:message r) "tik key generate") type)))
  (testing "its public half, made private, is named as a public key"
    (let [pub (slurp (str (ssh-key! "ecdsa" 384) ".pub"))
          r (reason #(ck/load-private-key (private-file! pub)))]
      (is (= :composite-key/not-composite (:reason r)))
      (is (str/includes? (:message r) "an OpenSSH public key (ecdsa-sha2-nistp384)") (:message r)))))

(defn- pem [label ^bytes der]
  (str "-----BEGIN " label "-----\n"
       (str/join "\n" (map str/join (partition-all 64 (b64 der))))
       "\n-----END " label "-----\n"))

(deftest keys-of-the-wrong-type-are-refused
  (testing "a PKCS#8 P-384 key, the classical half alone"
    (let [g (doto (KeyPairGenerator/getInstance "EC") (.initialize (ECGenParameterSpec. "secp384r1")))
          der (.getEncoded (.getPrivate (.generateKeyPair g)))
          r (reason #(ck/load-private-key (private-file! (pem "PRIVATE KEY" der))))]
      (is (= :composite-key/not-composite (:reason r)))
      (is (str/includes? (:message r) "id-MLDSA87-ECDSA-P384-SHA512") (:message r))))
  (testing "an Ed25519 PKCS#8 key"
    (let [der (.getEncoded (.getPrivate (.generateKeyPair (KeyPairGenerator/getInstance "Ed25519"))))]
      (is (= :composite-key/not-composite
             (:reason (reason #(ck/load-private-key (private-file! (pem "PRIVATE KEY" der)))))))))
  (doseq [[text phrase] [[(pem "EC PRIVATE KEY" (byte-array 64)) "a PEM EC private key"]
                         [(pem "ENCRYPTED PRIVATE KEY" (byte-array 64)) "an encrypted PKCS#8 key"]
                         [(str (ck/public-key-line @pk-a) "\n") "a composite public key, not its private key"]
                         ["hello\n" "no composite key"]
                         ["" "no composite key"]]]
    (let [r (reason #(ck/load-private-key (private-file! text)))]
      (is (= :composite-key/not-composite (:reason r)) phrase)
      (is (str/includes? (:message r) phrase) (:message r)))))

(deftest a-key-file-may-not-grow-past-64-kib
  (let [r (reason #(ck/load-private-key (private-file! (str/join (repeat 70000 "A")))))]
    (is (= :composite-key/unreadable (:reason r)))))

;; public key lines

(deftest a-public-key-line-round-trips
  (let [l (ck/public-key-line @pk-a)]
    (is (str/starts-with? l "mldsa87-p384 "))
    (is (= (seq @pk-a) (seq (ck/parse-public-key-line l))))
    (is (= (seq @pk-a) (seq (ck/parse-public-key-line (str l " laptop 2026")))) "a comment is allowed")))

(deftest malformed-public-key-lines-are-not-keys
  (let [good (b64 @pk-a)
        short (b64 (byte-array 2688))
        compressed (b64 (doto (aclone ^bytes @pk-a) (aset-byte 2592 (byte 2))))]
    (doseq [s [nil "" "mldsa87-p384" (str "mldsa87-ed448 " good) (str "ssh-ed25519 " good)
               (str "mldsa87-p384 " short) (str "mldsa87-p384 " compressed)
               (str "mldsa87-p384 " (subs good 0 (dec (count good))) "B")
               (str "mldsa87-p384 " good "\nalice ssh-ed25519 AAAA")
               (str "mldsa87-p384 " good "\u0000")]]
      (is (nil? (ck/parse-public-key-line s)) (pr-str (some-> s (subs 0 (min 30 (count s)))))))))

;; golden bytes

(def ^:private golden-keys
  "Per composite key type, a fixed public key and the bytes tik writes for
  it. The key need not verify anything: byte i is i mod 251, except the
  0x04 that marks the uncompressed P-384 point. The literals come from
  shasum and base64, so they hold tik to bytes it did not compute."
  {"mldsa87-p384"
   {:public-key (doto (byte-array (map #(unchecked-byte (mod % 251)) (range 2689)))
                  (aset-byte 2592 (byte 4)))
    :fingerprint "f6d305e5af2e962d273c99fe9c0c002ac600d0e9d721ba9f681674683a854315"
    :public-key-line-sha256 "3e135ae2cadffc6554cbe665462e48d05acb68d6c1bf7be4422f58409dfcf734"
    :actors-line-sha256 "f37b9a454bbd1bc2e7c08d1c74a35eefc7ddecffc4dafad3de0e4ccb5627b488"}})

(deftest the-bytes-of-a-composite-key-are-golden
  (let [{:keys [public-key fingerprint public-key-line-sha256 actors-line-sha256]}
        (golden-keys "mldsa87-p384")
        event-id (str "sha256-" (str/join (repeat 64 "0")))
        l (ck/public-key-line public-key)]
    (is (= fingerprint (ck/fingerprint public-key)))
    (is (= fingerprint (digest/sha256-hex public-key)) "the sha256sum verify.sh takes of the raw key")
    (is (= 3601 (count l)))
    (is (= public-key-line-sha256 (digest/sha256-hex l)))
    (is (= actors-line-sha256
           (digest/sha256-hex (ck/actors-line "alice" ["tik-event" "tik-process"] public-key))))
    (is (= (str event-id ".csig." fingerprint) (es/sidecar-name event-id (ck/fingerprint public-key))))
    (is (= (seq public-key) (seq (ck/parse-public-key-line l))))))

(deftest every-type-of-the-table-has-golden-bytes-and-reads-back
  (is (= (set (keys golden-keys)) (set (map :type ck/key-types))))
  (doseq [[type {:keys [public-key fingerprint]}] golden-keys]
    (is (= {:type type :fingerprint fingerprint}
           (select-keys (ck/parse-actors-line (line "alice" "tik-event" public-key type))
                        [:type :fingerprint]))
        type)))

;; the table of key types

(def ^:private sound-row
  "A later row that keeps every clause of the fingerprint rule."
  {:type "slhdsa-x" :scheme {:public-key-bytes 64} :fingerprint :typed})

(defn- broken-clauses
  "The clauses of the fingerprint rule that the table `rows` breaks."
  [rows]
  (let [size #(get-in % [:scheme :public-key-bytes])
        [row-one & later] rows
        types (map :type rows)]
    (cond-> #{}
      (not (and (= :raw (:fingerprint row-one)) (every? #(= :typed (:fingerprint %)) later)))
      (conj :rule)
      (not (and (= (count types) (count (set types)))
                (every? #(re-matches #"[a-z0-9]+(-[a-z0-9]+)*" %) types)
                (not-any? #(re-matches @#'ck/openssh-key-type %) types)))
      (conj :type)
      (not (every? #(pos-int? (size %)) rows))
      (conj :size)
      (some #(and (size %) (= (size row-one) (+ (count (:type %)) 1 (size %)))) later)
      (conj :length))))

(deftest the-table-keeps-the-fingerprint-rule
  (is (= #{} (broken-clauses ck/key-types)))
  (is (= #{} (broken-clauses (conj ck/key-types sound-row))))
  (doseq [[clause row] [[:rule (assoc sound-row :fingerprint :raw)]
                        [:type (assoc sound-row :type "slhdsa x")]
                        [:type (assoc sound-row :type "slhdsä")]
                        [:type (assoc sound-row :type "")]
                        [:type (assoc sound-row :type "ssh-mldsa87")]
                        [:type (assoc sound-row :type ck/key-type)]
                        [:size (assoc sound-row :scheme {})]
                        [:length (assoc sound-row :scheme {:public-key-bytes 2680})]]]
    (is (= #{clause} (broken-clauses (conj ck/key-types row))) (pr-str row))))

(deftest a-later-type-is-part-of-its-fingerprint
  (let [row-fingerprint @#'ck/row-fingerprint
        row {:type "test-scheme" :scheme {:public-key-bytes 64} :fingerprint :typed}]
    (is (= "feb8070447597f54dcfe6536c4973a0d6dc3876793eda58ba08c0c61c868bf8a"
           (row-fingerprint row (byte-array (range 64)))))
    (is (= :composite-key/bad-public-key
           (:reason (reason #(row-fingerprint row (byte-array (range 63))))))))
  (testing "without the length clause a key of the first row could share it"
    (let [^bytes pk (aclone ^bytes (:public-key (golden-keys "mldsa87-p384")))
          prefix (.getBytes "slhdsa-x " "US-ASCII")]
      (System/arraycopy prefix 0 pk 0 (alength prefix))
      (is (= (ck/fingerprint pk)
             (@#'ck/row-fingerprint (assoc sound-row :scheme {:public-key-bytes 2680})
                                    (Arrays/copyOfRange pk (alength prefix) (alength pk))))))))

(deftest a-type-of-the-table-is-never-skipped
  (let [l "alice namespaces=\"tik-event\" slhdsa-x AAAA"]
    (is (false? (ck/composite-line? l)))
    (is (nil? (ck/parse-actors-line l)) "a type outside the table is no composite line")
    (with-redefs [ck/key-types (conj ck/key-types sound-row)]
      (is (true? (ck/composite-line? l)))
      (is (= {:error "unknown composite key type slhdsa-x; tik reads mldsa87-p384 or slhdsa-x only"}
             (ck/parse-actors-line l)))))
  (is (= {:error "unknown composite key type mldsa87-ed448; tik reads mldsa87-p384 only"}
         (ck/parse-actors-line "alice namespaces=\"tik-event\" mldsa87-ed448 AAAA"))))

;; actors lines

(deftest a-composite-actors-line-grants-exactly-its-namespaces
  (let [text (str (line "alice" "tik-event,tik-process") " alice@laptop\n")
        [r] (:keys (ck/read-actors text))]
    (is (= {:type "mldsa87-p384" :actor "alice" :namespaces #{"tik-event" "tik-process"} :comment "alice@laptop" :line 1}
           (dissoc r :public-key :fingerprint)))
    (is (= (ck/fingerprint @pk-a) (:fingerprint r)))
    (is (= [(seq @pk-a)] (map seq (ck/keys-for text "alice" "tik-event"))))
    (is (= [(seq @pk-a)] (map seq (ck/keys-for text "alice" "tik-process"))))
    (is (empty? (ck/keys-for text "alice" "tik-witness")) "a namespace not listed is not granted")
    (is (empty? (ck/keys-for text "alice" "tik-anchor")))
    (is (empty? (ck/keys-for text "bob" "tik-event")) "an unknown actor has no key")
    (is (empty? (ck/keys-for text "alic" "tik-event")))
    (is (empty? (ck/keys-for "" "alice" "tik-event")))
    (is (empty? (ck/keys-for nil "alice" "tik-event")))))

(deftest every-context-of-adr-0055-can-be-granted
  (doseq [c ck/contexts]
    (is (= 1 (count (ck/keys-for (line "w" c) "w" c))) c)))

(deftest namespace-patterns-are-refused
  (doseq [nss ["tik-*" "*" "tik-event,tik-*" "tik-even?" "!tik-witness" "tik-event,!tik-witness"
               "tik-[ew]vent" "tik-event,*"]]
    (let [{:keys [keys errors]} (ck/read-actors (line "alice" nss))]
      (is (empty? keys) nss)
      (is (str/includes? (:error (first errors)) "pattern") nss)
      (is (empty? (ck/keys-for (line "alice" nss) "alice" "tik-event")) nss))))

(deftest malformed-namespace-lists-are-refused
  (doseq [[nss phrase] [["" "empty"]
                        ["tik-event," "empty entry"]
                        [",tik-event" "empty entry"]
                        ["tik-event,tik-event" "twice"]
                        ["tik-evnt" "unknown namespace tik-evnt"]
                        ["git" "unknown namespace"]
                        ["tik-event, tik-process" "unknown namespace"]
                        ["TIK-EVENT" "unknown namespace"]]]
    (let [{:keys [keys errors]} (ck/read-actors (line "alice" nss))]
      (is (empty? keys) nss)
      (is (str/includes? (:error (first errors)) phrase) (str nss " -> " (:error (first errors)))))))

(deftest a-composite-line-takes-namespaces-and-no-other-option
  (let [k (b64 @pk-a)]
    (doseq [l [(str "alice mldsa87-p384 " k)
               (str "alice namespaces=tik-event mldsa87-p384 " k)
               (str "alice cert-authority,namespaces=\"tik-event\" mldsa87-p384 " k)
               (str "alice namespaces=\"tik-event\",valid-before=\"29990101\" mldsa87-p384 " k)
               "alice namespaces=\"tik-event\" mldsa87-p384"]]
      (let [{:keys [keys errors]} (ck/read-actors l)]
        (is (empty? keys) l)
        (is (= 1 (count errors)) l)))))

(deftest a-composite-line-names-one-plain-principal
  (doseq [actor ["alice,bob" "*" "al?ce" "!bob" "\"alice\""]]
    (let [{:keys [keys errors]} (ck/read-actors (line actor "tik-event"))]
      (is (empty? keys) actor)
      (is (str/includes? (:error (first errors)) "principal") actor))))

(deftest a-composite-line-carries-one-valid-key
  (doseq [[l phrase] [[(str "alice namespaces=\"tik-event\" mldsa87-ed448 " (b64 @pk-a)) "unknown composite key type"]
                      [(line "alice" "tik-event" (byte-array 100)) "canonical base64"]
                      [(line "alice" "tik-event" (doto (aclone ^bytes @pk-a) (aset-byte 2592 (byte 3)))) "canonical base64"]
                      [(str (line "alice" "tik-event") "\u0007") "control character"]]]
    (let [{:keys [keys errors]} (ck/read-actors l)]
      (is (empty? keys) phrase)
      (is (str/includes? (:error (first errors)) phrase) (:error (first errors))))))

(deftest a-key-named-twice-grants-nothing
  (testing "for two actors, so a second line cannot hand a key to somebody else"
    (let [text (str (line "alice" "tik-event") "\n" (line "mallory" "tik-event") "\n")
          {:keys [keys errors]} (ck/read-actors text)]
      (is (empty? keys))
      (is (= [1 2] (map :line errors)))
      (is (empty? (ck/keys-for text "alice" "tik-event")))))
  (testing "for one actor, so a second line cannot widen the first"
    (let [text (str (line "alice" "tik-event") "\n" (line "alice" "tik-witness,tik-anchor") "\n")]
      (is (empty? (ck/keys-for text "alice" "tik-event")))
      (is (empty? (ck/keys-for text "alice" "tik-witness")))))
  (testing "two keys for one actor both count"
    (let [text (str (line "alice" "tik-event") "\n" (line "alice" "tik-event" @pk-b) "\n")]
      (is (= 2 (count (ck/keys-for text "alice" "tik-event")))))))

(deftest a-broken-line-leaves-the-others-standing
  (let [text (str "# the registry\n\n"
                  "seb namespaces=\"tik-*\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n"
                  (line "alice" "tik-*") "\n"
                  (line "bob" "tik-event" @pk-b) "\n")
        {:keys [keys errors]} (ck/read-actors text)]
    (is (= ["bob"] (map :actor keys)))
    (is (= [4] (map :line errors)) "the OpenSSH line and the comment are not judged here")))

(deftest openssh-lines-are-not-composite-lines
  (doseq [l ["# mldsa87-p384 in a comment"
             "seb namespaces=\"tik-*\" ssh-ed25519 AAAAC3Nza mldsa87-p384 in the comment"
             "seb ssh-ed25519 AAAAC3Nza mldsa"
             "seb namespaces=\"mldsa\" ecdsa-sha2-nistp384 AAAAE2Vj"
             ""]]
    (is (nil? (ck/parse-actors-line l)) l)))

(deftest actors-line-writes-what-read-actors-reads-back
  (let [l (ck/actors-line "alice" ["tik-process" "tik-event"] @pk-a)
        [r] (:keys (ck/read-actors l))]
    (is (= (line "alice" "tik-event,tik-process") l) "namespaces are written sorted")
    (is (= #{"tik-event" "tik-process"} (:namespaces r))))
  (doseq [[actor nss] [["alice" []] ["alice" ["tik-*"]] ["alice" ["tik-event" "tik-event"]]
                       ["alice" ["tik-evnt"]] ["alice" [""]] ["a b" ["tik-event"]] ["*" ["tik-event"]]]]
    (is (#{:composite-key/bad-namespaces :composite-key/bad-line}
         (:reason (reason #(ck/actors-line actor nss @pk-a))))
        (pr-str actor nss))))

(deftest composite-lines-leave-sshsig-verification-alone
  (let [d (h/temp-dir! "sigs")
        k (io/file d "id")
        pub (h/keygen! k)
        actors (io/file d "actors")
        msg (.getBytes "an event" "UTF-8")
        sig (sign/sign-bytes (str k) msg)]
    (spit actors (str (line "bob" "tik-event") "\n"
                      (sign/allowed-signers-line "alice" pub) "\n"
                      (line "carol" "tik-*" @pk-b) "\n"))
    (is (true? (sign/verify-bytes (str actors) msg sig "alice")))
    (is (not (true? (sign/verify-bytes (str actors) msg sig "bob"))))))

(deftest composite-key-file-tells-a-composite-key-from-the-rest
  (let [f (str (io/file (h/temp-dir! "ck") "key"))
        g (doto (KeyPairGenerator/getInstance "EC") (.initialize (ECGenParameterSpec. "secp384r1")))]
    (ck/generate! f)
    (is (true? (ck/composite-key-file? f)))
    (chmod! f "rw-r--r--")
    (is (true? (ck/composite-key-file? f)) "judged regardless of its permissions")
    (is (false? (ck/composite-key-file? (ssh-key! "ed25519" nil))))
    (is (false? (ck/composite-key-file? (ssh-key! "ecdsa" 384))))
    (is (false? (ck/composite-key-file? (private-file! (pem "PRIVATE KEY" (.getEncoded (.getPrivate (.generateKeyPair g))))))))
    (is (false? (ck/composite-key-file? (private-file! (str (ck/public-key-line @pk-a) "\n")))))
    (is (false? (ck/composite-key-file? (str (io/file (h/temp-dir! "ck") "none")))))))
