;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.show-test
  "tik show on a store on disk: the standing of a definition - its
  address, whether it is archived, who published it and whether the
  acting actor may pin it - agrees with what tik new then does for the
  same actor, answers scripts, and is read without writing a file."
  (:require [cheshire.core :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.context :as context]
            [tik.harness :as h]
            [tik.store-registry :as registry]))

(defn- store!
  "A new, empty store root."
  []
  (let [root (io/file (h/temp-dir! "tik-show") ".tik")]
    (.mkdirs (io/file root "tickets"))
    root))

(defn- run [root & argv]
  (h/with-cli-root root #(cli/run-argv (mapv str argv))))

(defn- key-of [actor] (:file (h/composite-key! actor)))

(defn- actors! [root & names]
  (spit (io/file root "actors")
        (str/join (for [n names]
                    (str (h/composite-actors-line n n ["tik-event" "tik-process"]) "\n")))))

(defn- policy! [root text] (spit (io/file root "definitions.edn") text))

(defn- definition [more]
  (merge {:process/id :work :process/version 1 :process/guard-vocab 1 :lint {:runbooks :off}
          :process/stages [{:stage/id :tracked :guards []}]}
         more))

(defn- process! [root name proc]
  (let [f (io/file root "processes" (str name ".edn"))]
    (io/make-parents f)
    (spit f (pr-str proc))
    f))

(defn- sign! [root name actor]
  (let [r (run root "process" "sign" name "--key" (key-of actor))]
    (is (zero? (:exit r)) (:err r))))

(defn- files
  "Every file and directory below `root` with a file's content."
  [root]
  (into {} (for [^java.io.File f (file-seq (io/file root))]
             [(str f) (when (.isFile f) (slurp f))])))

(defn- standing
  "The record tik show --edn prints, after checking that the command
  succeeded and left the store as it was."
  [root & argv]
  (let [before (files root)
        r (apply run root "show" (concat argv ["--edn"]))]
    (is (zero? (:exit r)) (:err r))
    (is (= before (files root)) "show writes nothing")
    (edn/read-string (:out r))))

(defn- agrees!
  "The record of `name` for `actor`, checked against what tik new then
  does for the same actor."
  [root name actor]
  (let [{:keys [pin] :as shown} (standing root name "--actor" actor)
        minted (run root "new" name "--title" "t" "--no-repo" "--actor" actor)]
    (is (= actor (:actor shown)))
    (is (= (:allowed pin) (zero? (:exit minted))) (:err minted))
    (if (:allowed pin)
      (is (= [nil nil] [(:reason pin) (:message pin)]))
      (is (str/includes? (:err minted) (:message pin))))
    shown))

(deftest the-verdict-is-the-one-tik-new-gives
  (doseq [[what {:keys [actors policy signers actor]} archived publishers reason]
          [["no actors file" {} false [] nil]
           ["unsigned, with actors" {:actors ["ann" "ben"]} false [] :pin/unpublished]
           ["signed by a stranger" {:actors ["ann"] :signers ["eve"]} true [] :pin/unpublished]
           ["signed by the minter" {:actors ["ann"] :signers ["ann"]} true ["ann"] nil]
           ["signed by the minter alone, another asked for"
            {:actors ["ann" "ben"] :policy "{:pin :published-by-another}" :signers ["ann"]}
            true ["ann"] :pin/self-published]
           ["signed by another" {:actors ["ann" "ben"] :policy "{:pin :published-by-another}"
                                 :signers ["ann"] :actor "ben"} true ["ann"] nil]
           ["signed by both" {:actors ["ann" "ben"] :policy "{:pin :published-by-another}"
                              :signers ["ben" "ann"]} true ["ann" "ben"] nil]
           ["unsigned under :any" {:actors ["ann"] :policy "{:pin :any}"} false [] nil]
           ["unsigned under :published" {:actors ["ann"] :policy "{:pin :published}"}
            false [] :pin/unpublished]
           ["unsigned under :published-by-another"
            {:actors ["ann"] :policy "{:pin :published-by-another}"} false [] :pin/self-published]
           ["a malformed policy" {:actors ["ann" "ben"] :policy "{:pin :everyone}" :signers ["ben"]}
            true ["ben"] :pin/malformed-policy]]]
    (testing what
      (let [root (store!)]
        (process! root "work" (definition {}))
        (when actors (apply actors! root actors))
        (when policy (policy! root policy))
        (doseq [s signers] (sign! root "work" s))
        (let [shown (agrees! root "work" (or actor "ann"))]
          (is (= {:process :work :version 1 :source {:name "work"} :archived archived
                  :publishers publishers :reason reason}
                 (assoc (select-keys shown [:process :version :source :archived :publishers])
                        :reason (get-in shown [:pin :reason])))))))))

(deftest a-refused-mint-that-archived-the-definition-shows-as-archived
  (let [root (store!)]
    (process! root "work" (definition {}))
    (actors! root "ann")
    (is (false? (:archived (agrees! root "work" "ann"))))
    (let [{:keys [archived publishers pin]} (agrees! root "work" "ann")]
      (is (= [true [] :pin/unpublished] [archived publishers (:reason pin)])))))

(deftest the-built-in-track-is-shown-without-creating-it
  (let [root (store!)
        dir (io/file root "processes")
        file (io/file dir "track.edn")
        {:keys [hash version]} (standing root "track" "--actor" "ann")]
    (is (= 1 version))
    (is (zero? (:exit (run root "show" "track"))))
    (is (zero? (:exit (run root "debug" "track"))))
    (is (not (.exists dir)))
    (testing "a ticket minted under it pins the hash that was shown"
      (let [r (run root "new" "track" "--title" "t" "--no-repo" "--actor" "ann")
            id (first (str/split-lines (:out r)))
            status (edn/read-string {:default (fn [_ v] v)} (:out (run root "status" id "--edn")))]
        (is (zero? (:exit r)) (:err r))
        (is (.isFile file) "new keeps the store self-contained")
        (is (= hash (get-in status [:rules :hash])))
        (is (= hash (:hash (standing root "track")))))))
  (testing "process sign creates the file too"
    (let [root (store!)]
      (sign! root "track" "ann")
      (is (.isFile (io/file root "processes" "track.edn"))))))

(deftest a-damaged-archive-file-is-not-archived
  (doseq [text ["{:process/id :other}" "{:x 1.5}" "{:x" ""]]
    (testing (pr-str text)
      (let [root (store!)
            _ (process! root "work" (definition {}))
            _ (actors! root "ann")
            _ (sign! root "work" "ann")
            {:keys [hash archived]} (standing root "work" "--actor" "ann")]
        (is archived)
        (spit (io/file root "processes" "by-hash" (str hash ".edn")) text)
        (let [shown (agrees! root "work" "ann")]
          (is (= [false [] :pin/unpublished]
                 [(:archived shown) (:publishers shown) (get-in shown [:pin :reason])])))))))

(deftest both-machine-formats-carry-the-same-record
  (let [root (store!)]
    (process! root "work" (definition {}))
    (actors! root "ann")
    (let [shown (standing root "work" "--actor" "ann")
          text (:out (run root "show" "work" "--actor" "ann" "--format" "json"))]
      (is (= {"process" "work" "version" 1 "hash" (:hash shown) "source" {"name" "work"}
              "archived" false "publishers" [] "actor" "ann"
              "pin" {"allowed" false "reason" "pin/unpublished"
                     "message" (get-in shown [:pin :message])}}
             (json/parse-string text)))
      (is (= 1 (count (str/split-lines text))) "the record replaces the drawing"))
    (testing "an unknown format, and a ticket in a machine format, are refused"
      (is (= 1 (:exit (run root "show" "work" "--format" "xml"))))
      (doseq [format [["--edn"] ["--format" "json"]]]
        (let [r (apply run root "show" "work" "00000000" format)]
          (is (= 1 (:exit r)))
          (is (str/blank? (:out r)))
          (is (str/includes? (:err r) "tik status <id>")))))))

(deftest the-drawing-keeps-its-place-under-the-standing
  (let [root (store!)]
    (process! root "work" (definition {:process/purpose "a purpose"}))
    (actors! root "ann" "ben")
    (testing "refused and not archived"
      (let [lines (mapv str/trim (str/split-lines (:out (run root "show" "work" "--actor" "ann"))))]
        (is (= ["work  (v1)" "published by: nobody" "archived: no"] (map lines [0 2 3])))
        (is (str/starts-with? (lines 4) "pin: refused for ann: "))
        (is (= "a purpose" (lines 5)))
        (is (some #(str/includes? % "tracked") lines))))
    (testing "published"
      (sign! root "work" "ann")
      (sign! root "work" "ben")
      (let [out (:out (run root "show" "work" "--actor" "ann"))]
        (is (str/includes? out "published by: ann, ben"))
        (is (str/includes? out "pin: ann may pin this definition"))
        (is (not (str/includes? out "archived")))))))

(deftest a-definition-without-address-id-or-version-is-shown
  (let [root (store!)]
    (testing "no content address"
      (process! root "loose" (definition {:x 1.5}))
      (let [{:keys [hash archived publishers pin]} (standing root "loose")]
        (is (= [nil false [] false :definition/no-address]
               [hash archived publishers (:allowed pin) (:reason pin)]))
        (is (not (str/includes? (:message pin) "<no content address"))))
      (let [r (run root "show" "loose")]
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) "<no content address: "))
        (is (str/includes? (:out r) "pin: refused for "))))
    (testing "no id and no version"
      (process! root "bare" (dissoc (definition {}) :process/id :process/version))
      (let [{:keys [process version hash]} (standing root "bare")]
        (is (= [nil nil] [process version]))
        (is (string? hash)))
      (is (zero? (:exit (run root "show" "bare")))))))

(deftest a-file-argument-is-named-as-one
  (let [root (store!)
        _ (process! root "work" (definition {}))
        file (io/file (h/temp-dir! "tik-show-file") "work.edn")
        _ (spit file (pr-str (definition {:process/version 2})))
        shown (standing root (str file))]
    (is (= {:file (str file)} (:source shown)))
    (is (= 2 (:version shown)))
    (is (not= (:hash shown) (:hash (standing root "work"))))))

(deftest without-an-actor-the-login-name-is-judged
  (let [root (store!)]
    (process! root "work" (definition {}))
    (with-redefs [context/env (constantly nil)
                  registry/named-entry (constantly nil)]
      (is (= (System/getProperty "user.name") (:actor (standing root "work")))))))

(deftest an-unknown-name-fails-and-is-named
  (let [root (store!)]
    (doseq [format [[] ["--edn"] ["--format" "json"]]]
      (let [r (apply run root "show" "nope" format)]
        (is (= 1 (:exit r)))
        (is (str/blank? (:out r)))
        (is (str/includes? (:err r) "no process named 'nope'"))))))
