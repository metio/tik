;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.write-signature-test
  "Every write signs its event with a composite key, and refuses before
  storing anything when it cannot (ADR 0055 point 3). `tik verify` and
  `tik import` judge each composite sidecar against `actors`, and fail it
  for every rule it breaks."
  (:require [briko.composite :as composite]
            [briko.process :as proc]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.composite-key :as ck]
            [tik.event-signature :as es]
            [tik.harness :as h])
  (:import (java.io File)
           (java.nio.file Files)
           (java.nio.file.attribute PosixFilePermissions)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- store!
  "A store with the track process and no actors file."
  [prefix]
  (let [root (h/temp-dir! prefix)]
    (io/copy (io/file repo "processes" "track.edn")
             (io/file (doto (io/file root "processes") (.mkdirs)) "track.edn"))
    root))

(defn- run
  "tik run with `args` against the store at `root` as alice, with `env` merged in."
  [root env & args]
  (apply h/run-tik! {:root root :dir root :actor "alice" :env (merge {"NO_COLOR" "1"} env)} args))

(defn- files-under
  "The names of every file below root/tickets."
  [root]
  (sort (for [^File f (file-seq (io/file root "tickets")) :when (.isFile f)] (.getName f))))

(defn- ticket-of
  "The ticket id on the first line of the result `r`."
  [r] (str/trim (first (str/split-lines (:out r)))))

(defn- events-dir
  "The events directory of ticket `id`."
  ^File [root id] (h/events-dir root id))

(defn- csig-files
  "The composite signature sidecars of ticket `id`."
  [root id]
  (filter #(str/includes? (.getName ^File %) ".csig.") (.listFiles (events-dir root id))))

(defn- event-files
  "The event files of ticket `id`."
  [root id]
  (filter #(str/ends-with? (.getName ^File %) ".edn") (.listFiles (events-dir root id))))

(defn- ssh-key!
  "A fresh OpenSSH ed25519 private key file in `dir`."
  [dir]
  (let [f (str (io/file dir "id_ed25519"))]
    (proc/run ["ssh-keygen" "-q" "-t" "ed25519" "-N" "" "-C" "" "-f" f] {:timeout-ms 30000})
    f))

;; refusals: nothing is stored

(deftest a_write_without_a_key_is_refused_and_stores_nothing
  (let [root (store! "ws-nokey")
        r (run root {"TIK_KEY" ""} "new" "track" "--title" "unsigned")]
    (is (= 1 (:exit r)))
    (is (re-find #"no signing key.*tik key generate.*nothing was written" (:err r)) (:err r))
    (is (empty? (files-under root)) "no event, no sidecar, no ticket directory")
    (testing "on an existing ticket too"
      (let [id (ticket-of (run root {} "new" "track" "--title" "signed"))
            before (files-under root)
            r (run root {"TIK_KEY" ""} "set" id "note=x")]
        (is (= 1 (:exit r)))
        (is (= before (files-under root)))))))

(deftest an_openssh_key_is_refused_and_stores_nothing
  (let [root (store! "ws-ssh")
        k (ssh-key! (h/temp-dir! "ws-ssh-key"))]
    (doseq [args [["new" "track" "--title" "ssh"]]
            [env-or-flag extra] [[{"TIK_KEY" k} []] [{"TIK_KEY" ""} ["--key" k]]]]
      (let [r (apply run root env-or-flag (concat args extra))]
        (is (= 1 (:exit r)))
        (is (re-find #"OpenSSH private key \(ssh-ed25519\).*tik key generate.*nothing was written" (:err r))
            (:err r))
        (is (empty? (files-under root)))))))

(deftest a_signing_failure_leaves_no_event_behind
  (let [root (store! "ws-fail")
        id (ticket-of (run root {} "new" "track" "--title" "t"))
        before (files-under root)
        dir (h/temp-dir! "ws-fail-key")]
    (testing "a key file others may read"
      (let [kf (str (io/file dir "open"))]
        (ck/generate! kf)
        (Files/setPosixFilePermissions (.toPath (io/file kf)) (PosixFilePermissions/fromString "rw-r--r--"))
        (let [r (run root {"TIK_KEY" kf} "set" id "note=x")]
          (is (= 1 (:exit r)))
          (is (str/includes? (:err r) "nothing was written") (:err r)))))
    (testing "a key file that is no key"
      (let [kf (io/file dir "garbage")]
        (spit kf "not a key\n")
        (Files/setPosixFilePermissions (.toPath kf) (PosixFilePermissions/fromString "rw-------"))
        (let [r (run root {"TIK_KEY" (str kf)} "set" id "note=x")]
          (is (= 1 (:exit r)))
          (is (str/includes? (:err r) "nothing was written") (:err r)))))
    (testing "a missing key file"
      (let [r (run root {"TIK_KEY" (str (io/file dir "missing"))} "set" id "note=x")]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "nothing was written") (:err r))))
    (testing "a composite public key line where the private key belongs"
      (let [kf (io/file dir "pub")]
        (spit kf (str (:line (h/composite-key!)) "\n"))
        (Files/setPosixFilePermissions (.toPath kf) (PosixFilePermissions/fromString "rw-------"))
        (let [r (run root {"TIK_KEY" (str kf)} "set" id "note=x")]
          (is (= 1 (:exit r)))
          (is (str/includes? (:err r) "composite public key, not its private key") (:err r)))))
    (is (= before (files-under root)) "no refused write stored an event or a sidecar")))

;; what a write stores

(deftest a_write_stores_its_event_with_one_composite_signature
  (let [root (store! "ws-ok")
        {:keys [file public-key]} (h/composite-key!)
        ;; the store grants the key to alice, so that derivation credits
        ;; both writes
        _ (spit (io/file root "actors") (str (ck/actors-line "alice" ["tik-event"] public-key) "\n"))
        _ (h/signs-no-definitions! root)
        r (run root {"TIK_KEY" file} "new" "track" "--title" "signed")
        id (ticket-of r)
        _ (is (zero? (:exit r)) (:err r))
        _ (is (zero? (:exit (run root {} "set" id "note=x"))))
        events (event-files root id)
        sigs (csig-files root id)]
    (is (= 2 (count events)))
    (is (= 2 (count sigs)) "one composite sidecar per event")
    (is (empty? (filter #(str/includes? (.getName ^File %) ".sig.") (.listFiles (events-dir root id))))
        "and no SSHSIG sidecar")
    (doseq [^File e events
            :let [eid (str/replace (.getName e) #"\.edn$" "")
                  sc (io/file (events-dir root id) (es/sidecar-name eid (ck/fingerprint public-key)))]]
      (is (.isFile sc) (str "the sidecar is named for " eid " and the key's fingerprint"))
      (is (es/verify-with-key public-key (Files/readAllBytes (.toPath e)) (Files/readAllBytes (.toPath sc)))
          "it signs the event's stored bytes under tik-event"))
    (testing "tik lint counts the events as signed"
      (is (not (str/includes? (:out (run root {} "lint")) "unsigned event"))))))

;; tik verify judges each composite sidecar against actors

(defn- verified-store!
  "A store whose actors file grants alice's composite key tik-event, with
  one ticket of two events. Returns {:root :id :key}."
  [prefix]
  (let [root (store! prefix)
        k (h/composite-key! "alice")]
    (spit (io/file root "actors") (str (h/composite-actors-line "alice" "alice") "\n"))
    (h/signs-no-definitions! root)
    (let [id (ticket-of (run root {"TIK_KEY" (:file k)} "new" "track" "--title" "t"))]
      (run root {"TIK_KEY" (:file k)} "set" id "note=x")
      {:root root :id id :key k})))

(defn- verify-out [root id] (run root {} "verify" id))

(deftest verify_passes_a_composite_signature_by_the_events_actor
  (let [{:keys [root id]} (verified-store! "ws-verify")
        r (verify-out root id)]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (= 2 (count (re-seq #"ok    sha256-[0-9a-f]{12}… signed by alice" (:out r)))) (:out r))
    (is (str/includes? (:out r) "verify: PASS"))))

(defn- first-sidecar
  "The composite sidecar of ticket `id` whose name sorts first."
  ^File [root id]
  (first (sort-by #(.getName ^File %) (csig-files root id))))

(defn- event-file-of
  "The event file the composite sidecar `sidecar` signs."
  ^File [^File sidecar]
  (io/file (.getParentFile sidecar) (str (first (str/split (.getName sidecar) #"\.csig\.")) ".edn")))

(defn- fails?
  "Whether the verify result `r` failed and names `why`."
  [r why]
  (and (pos? (:exit r))
       (str/includes? (:out r) "verify: FAIL")
       (str/includes? (:out r) why)))

(deftest verify_fails_every_broken_composite_signature
  (testing "a tampered sidecar"
    (let [{:keys [root id]} (verified-store! "ws-tamper")
          sc (first-sidecar root id)
          b (Files/readAllBytes (.toPath sc))]
      (aset-byte b 10 (unchecked-byte (bit-xor (aget b 10) 1)))
      (io/copy ^bytes b sc)
      (let [r (verify-out root id)]
        (is (fails? r "does not verify under the key it names") (:out r)))))
  (testing "a signature made under another context"
    (let [{:keys [root id key]} (verified-store! "ws-ctx")
          sc (first-sidecar root id)
          sk (ck/load-private-key (:file key))
          other (composite/sign ck/scheme sk "tik-witness" (Files/readAllBytes (.toPath (event-file-of sc))))]
      (io/copy ^bytes other sc)
      (is (fails? (verify-out root id) "does not verify under the key it names"))))
  (testing "a sidecar renamed to another registered key's fingerprint"
    (let [{:keys [root id]} (verified-store! "ws-swap")
          other (h/composite-key! "alice-2")
          _ (spit (io/file root "actors") (str (h/composite-actors-line "alice" "alice-2") "\n") :append true)
          sc (first-sidecar root id)
          eid (first (str/split (.getName sc) #"\.csig\."))]
      (.renameTo sc (io/file (.getParentFile sc) (es/sidecar-name eid (ck/fingerprint (:public-key other)))))
      (is (fails? (verify-out root id) "does not verify under the key it names"))))
  (testing "a key actors does not register"
    (let [{:keys [root id]} (verified-store! "ws-unknown")]
      (spit (io/file root "actors") (str (h/composite-actors-line "alice" "alice-2") "\n"))
      (is (fails? (verify-out root id) "names a key actors does not register"))))
  (testing "a key registered for another actor"
    (let [{:keys [root id]} (verified-store! "ws-other")]
      (spit (io/file root "actors") (str (h/composite-actors-line "bob" "alice") "\n"))
      (is (fails? (verify-out root id) "names a key actors registers for another actor"))))
  (testing "a key registered without tik-event"
    (let [{:keys [root id]} (verified-store! "ws-ns")]
      (spit (io/file root "actors") (str (h/composite-actors-line "alice" "alice" ["tik-process" "tik-witness"]) "\n"))
      (is (fails? (verify-out root id) "names a key actors does not grant tik-event")))))

;; import judges composite sidecars against the importing store's actors

(defn- source-dir!
  "A store with one signed ticket exported as a file store; returns the
  export directory and the ticket id."
  [prefix]
  (let [{:keys [root id]} (verified-store! prefix)
        out (h/temp-dir! (str prefix "-export"))
        r (run root {} "export" (str out))]
    (is (zero? (:exit r)) (:err r))
    {:dir out :id id :src root}))

(defn- dest!
  "An importing store whose actors file holds `actors` (none when nil)."
  [prefix actors]
  (let [root (store! prefix)]
    (when actors (spit (io/file root "actors") actors))
    (h/signs-no-definitions! root)
    root))

(defn- import! [dest dir] (run dest {} "import" (str dir)))

(defn- export-sidecar
  "The composite sidecar of ticket `id` in the exported store `dir` whose name sorts first."
  ^File [dir id]
  (first (sort-by #(.getName ^File %)
                  (filter #(str/includes? (.getName ^File %) ".csig.")
                          (.listFiles (h/events-dir dir id))))))

(defn- refused-and-empty?
  "Whether the import result `r` was refused and left `dest` without files."
  [r dest]
  (and (pos? (:exit r))
       (str/includes? (:err r) "nothing imported")
       (empty? (files-under dest))))

(deftest import_takes_events_whose_composite_signatures_verify
  (let [{:keys [dir id]} (source-dir! "wi-ok")
        dest (dest! "wi-ok-dest" (str (h/composite-actors-line "alice" "alice") "\n"))
        r (import! dest dir)]
    (is (zero? (:exit r)) (str (:out r) (:err r)))
    (is (re-find #"imported 2 event" (:out r)) (:out r))
    (is (= 2 (count (csig-files dest id))) "the sidecars came along")
    (is (str/includes? (:out (verify-out dest id)) "verify: PASS"))))

(deftest import_refuses_every_broken_composite_signature
  (let [good-actors (str (h/composite-actors-line "alice" "alice") "\n")]
    (testing "a tampered sidecar"
      (let [{:keys [dir id]} (source-dir! "wi-tamper")
            sc (export-sidecar dir id)
            b (Files/readAllBytes (.toPath sc))
            dest (dest! "wi-tamper-dest" good-actors)]
        (aset-byte b 10 (unchecked-byte (bit-xor (aget b 10) 1)))
        (io/copy ^bytes b sc)
        (let [r (import! dest dir)]
          (is (refused-and-empty? r dest) (:err r))
          (is (str/includes? (:err r) "does not verify under the key it names") (:err r)))))
    (testing "a signature made under another context"
      (let [{:keys [dir id]} (source-dir! "wi-ctx")
            sc (export-sidecar dir id)
            sk (ck/load-private-key (:file (h/composite-key! "alice")))
            _ (io/copy ^bytes (composite/sign ck/scheme sk "tik-process"
                                              (Files/readAllBytes (.toPath (event-file-of sc))))
                       sc)
            dest (dest! "wi-ctx-dest" good-actors)
            r (import! dest dir)]
        (is (refused-and-empty? r dest) (:err r))))
    (testing "a sidecar renamed to another registered key's fingerprint"
      (let [{:keys [dir id]} (source-dir! "wi-swap")
            sc (export-sidecar dir id)
            eid (first (str/split (.getName sc) #"\.csig\."))
            other (h/composite-key! "alice-2")
            _ (.renameTo sc (io/file (.getParentFile sc) (es/sidecar-name eid (ck/fingerprint (:public-key other)))))
            dest (dest! "wi-swap-dest" (str good-actors (h/composite-actors-line "alice" "alice-2") "\n"))
            r (import! dest dir)]
        (is (refused-and-empty? r dest) (:err r))
        (is (str/includes? (:err r) "does not verify under the key it names") (:err r))))
    (testing "a key the importing store's actors does not register"
      (let [{:keys [dir src]} (source-dir! "wi-unknown")
            dest (dest! "wi-unknown-dest" (str (h/composite-actors-line "alice" "alice-2") "\n"))
            _ (io/copy (io/file src "actors") (io/file dir "actors"))
            r (import! dest dir)]
        (is (refused-and-empty? r dest) (:err r))
        (is (str/includes? (:err r) "names a key actors does not register")
            (str "the actors file a bundle carries vouches for nothing: " (:err r)))))
    (testing "an event without a composite signature"
      (let [{:keys [dir id]} (source-dir! "wi-bare")
            _ (doseq [^File f (.listFiles (h/events-dir dir id))
                      :when (str/includes? (.getName f) ".csig.")]
                (.delete f))
            dest (dest! "wi-bare-dest" good-actors)
            r (import! dest dir)]
        (is (refused-and-empty? r dest) (:err r))
        (is (str/includes? (:err r) "carries no composite signature") (:err r))))
    (testing "no actors file at all"
      (let [{:keys [dir]} (source-dir! "wi-noactors")
            dest (dest! "wi-noactors-dest" nil)
            r (import! dest dir)]
        (is (refused-and-empty? r dest) (:err r))))
    (testing "a key registered for another actor"
      (let [{:keys [dir]} (source-dir! "wi-other")
            dest (dest! "wi-other-dest" (str (h/composite-actors-line "bob" "alice") "\n"))
            r (import! dest dir)]
        (is (refused-and-empty? r dest) (:err r))
        (is (str/includes? (:err r) "registers for another actor") (:err r))))
    (testing "a key registered without tik-event"
      (let [{:keys [dir]} (source-dir! "wi-ns")
            dest (dest! "wi-ns-dest" (str (h/composite-actors-line "alice" "alice" ["tik-process"]) "\n"))
            r (import! dest dir)]
        (is (refused-and-empty? r dest) (:err r))
        (is (str/includes? (:err r) "does not grant tik-event") (:err r))))))
