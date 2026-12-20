;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.export-plan-test
  "The pure half of the git export job: its settings, the paths it may
  commit, push or take in, its messages, and how it reads git's output."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.backend-stores :as stores]
            [tik.export-plan :as plan]))

(def ^:private t "0b0a6e2c-50ad-4c3e-9d6a-000000000001")
(def ^:private h (str/join (repeat 64 "a")))

(defn- key-spec? [x] (or (string? x) (map? x)))

(deftest settings-fill-in-the-defaults-and-name-the-stores-actor
  (let [s (plan/settings {} "tik-server")]
    (is (= {:name "tik-server" :email "tik-server@tik.invalid"} (:author s)))
    (is (= 60000 (:every-ms s)))
    (is (= ["origin" "main" true] [(:remote s) (:branch s) (:push s)])))
  (is (= {:name "a" :email "a@b"} (:author (plan/settings {:author {:name "a" :email "a@b"}} "x")))))

(deftest a-block-is-judged-whole
  (is (empty? (plan/problems :metio {} key-spec?)))
  (is (empty? (plan/problems :metio {:every "PT30S" :remote "origin" :branch "main" :push false
                                     :key {:file "/k"} :author {:name "tik" :email "tik@x"}
                                     :lock "claude-loops.lock" :lock-timeout 60
                                     :checkout "~/git/github.com/metio/.tik"}
                             key-spec?)))
  (doseq [[why x want] [["not a map" [] "must be a map"]
                        ["unknown key" {:force true} "unknown key(s) :force"]
                        ["no interval" {:every "soon"} ":every"]
                        ["a zero interval" {:every "PT0S"} ":every"]
                        ["an option for a remote" {:remote "--upload-pack=x"} ":remote"]
                        ["a climbing branch" {:branch "a/../b"} ":branch"]
                        ["a push that is no boolean" {:push "yes"} ":push"]
                        ["a lock outside the git directory" {:lock "../x"} ":lock"]
                        ["a lock timeout out of range" {:lock-timeout 0} ":lock-timeout"]
                        ["a key that is no secret spec" {:key 1} ":key"]
                        ["an author with angle brackets" {:author {:name "a <b>" :email "a@b"}} ":author"]
                        ["an author missing an email" {:author {:name "a"}} ":author"]
                        ["a checkout that is no path" {:checkout 1} ":checkout"]
                        ["a blank checkout" {:checkout " "} ":checkout"]]]
    (testing why
      (let [ps (plan/problems :metio x key-spec?)]
        (is (some #(str/includes? % want) ps) (pr-str ps))))))

(deftest the-backend-checks-the-export-block-beside-serve
  (let [good {:stores {:metio {:root "/s" :org "metio" :actor "claude" :key "/k"}}
              :serve {:port 7777}}]
    (is (empty? (stores/check (assoc good :export {:metio {:every "PT1M"}}))))
    (is (some #(str/includes? % "names no store") (stores/check (assoc good :export {:other {}}))))
    (is (some #(str/includes? % ":export must map") (stores/check (assoc good :export []))))
    (is (some #(str/includes? % ":every") (stores/check (assoc good :export {:metio {:every "x"}}))))
    (is (some #(str/includes? % "export metio: :key") (stores/check (assoc good :export {:metio {:key {:env "K"}}})))
        "a deploy key is never read from the environment")))

(deftest only-the-stores-own-files-are-exportable
  (doseq [p [(str "tickets/" t "/events/sha256-" h ".edn")
             (str "tickets/" t "/events/sha256-" h ".sig.cdf3130b95706e7c")
             (str "tickets/" t "/events/sha256-" h ".pqsig.ab")
             (str "tickets/" t "/events/sha256-" h ".witness.ab")
             (str "tickets/" t "/blobs/sha256-" h)
             (str "processes/by-hash/sha256-" h ".edn")
             (str "processes/by-hash/sha256-" h ".sig.e8290a63236755f2")
             "anchors/2026-12-19T08:17:20Z.edn"
             "anchors/2026-12-19T08:17:20.123Z.edn"
             (str "anchors/2026-12-19T08:17:20Z.csig." h)]]
    (is (plan/exportable? p) p))
  (doseq [p ["actors" "signatures.edn" "write-policy.edn" "processes/track.edn" "kb/runbooks/x.md"
             ".derived-cache.json" (str "tickets/" t "/notes.txt")
             (str "tickets/" t "/events/../../actors")
             (str "tickets/-x/events/sha256-" h ".edn")
             (str "tickets/" t "/events/sha256-" h ".edn.orig")
             (str "tickets/" t "/blobs/x")
             "anchors/x.edn" "anchors/2026-12-19T08:17:20Z.edn.orig"
             "anchors/2026-12-19T08:17:20Z.csig.ab" "anchors/../actors"
             nil]]
    (is (not (plan/exportable? p)) (pr-str p))))

(deftest content-addressed-files-carry-the-address-they-must-have
  (is (= (str "sha256-" h) (plan/address-of (str "tickets/" t "/events/sha256-" h ".edn"))))
  (is (= (str "sha256-" h) (plan/address-of (str "tickets/" t "/blobs/sha256-" h))))
  (is (= (str "sha256-" h) (plan/address-of (str "processes/by-hash/sha256-" h ".edn"))))
  (is (nil? (plan/address-of (str "tickets/" t "/events/sha256-" h ".sig.ab")))))

(deftest the-message-names-each-ticket-and-its-event-count
  (let [u "0b0a6e2c-50ad-4c3e-9d6a-000000000002"
        m (plan/commit-message [(str "tickets/" t "/events/sha256-" h ".edn")
                                (str "tickets/" t "/events/sha256-" h ".sig.ab")
                                (str "tickets/" u "/events/sha256-" (str/join (repeat 64 "b")) ".edn")
                                (str "processes/by-hash/sha256-" h ".edn")])]
    (is (str/starts-with? m "tik export: 2 event(s) on 2 ticket(s) (0b0a6e2c, 0b0a6e2c)\n\n") m)
    (is (str/includes? m (str "- " t ": 1 event(s), 1 sidecar or blob file(s)")) m)
    (is (str/includes? m (str "- " u ": 1 event(s)\n")) m)
    (is (str/includes? m "1 archived definition file(s)") m)))

(deftest git-output-reads-as-written
  (testing "status: only new exportable files are staged"
    (let [ok (str "tickets/" t "/events/sha256-" h ".edn")
          {:keys [add ignored]} (plan/new-files
                                 (plan/status-entries
                                  (str "?? " ok "\u0000"
                                       " M tickets/" t "/events/sha256-" (str/join (repeat 64 "c")) ".edn\u0000"
                                       "?? tickets/stray.txt\u0000")))]
      (is (= [ok] add))
      (is (= #{" M" "??"} (set (map :xy ignored))))))
  (testing "a raw diff and what it may carry"
    (let [entries (plan/raw-diff (str ":000000 100644 " (str/join (repeat 40 "0")) " " (str/join (repeat 40 "1"))
                                      " A\u0000tickets/" t "/events/sha256-" h ".edn\u0000"))]
      (is (= [{:status "A" :mode "100644" :blob (str/join (repeat 40 "1")) :path (str "tickets/" t "/events/sha256-" h ".edn")}]
             entries))
      (is (nil? (plan/only-additions-problem entries)))
      (is (plan/only-additions-problem [{:status "M" :path (str "tickets/" t "/events/sha256-" h ".edn")}]))
      (is (plan/only-additions-problem [{:status "A" :path "actors"}]))))
  (testing "the paths whose changes an export judges"
    (is (plan/store-path? (str "tickets/" t "/events/sha256-" h ".edn")))
    (is (plan/store-path? "processes/by-hash/x"))
    (is (not (plan/store-path? "actors")))
    (is (not (plan/store-path? "roles.edn")))
    (is (not (plan/store-path? "processes/track.edn")))
    (is (not (plan/store-path? "tickets")))
    (is (not (plan/store-path? nil))))
  (testing "a push refused because the remote moved"
    (is (plan/push-rejected? "! [rejected]        HEAD -> main (fetch first)"))
    (is (plan/push-rejected? " ! [rejected] HEAD -> main (non-fast-forward)"))
    (is (not (plan/push-rejected? "fatal: Could not read from remote repository.")))))

(deftest each-exportable-path-names-what-the-store-holds-there
  (is (= [:event t (str "sha256-" h)] (plan/store-file (str "tickets/" t "/events/sha256-" h ".edn"))))
  (is (= [:sidecar t (str "sha256-" h ".sig.ab")]
         (plan/store-file (str "tickets/" t "/events/sha256-" h ".sig.ab"))))
  (is (= [:blob t (str "sha256-" h)] (plan/store-file (str "tickets/" t "/blobs/sha256-" h))))
  (is (= [:definition (str "sha256-" h ".edn")] (plan/store-file (str "processes/by-hash/sha256-" h ".edn"))))
  (is (= [:definition (str "sha256-" h ".sig.ab")] (plan/store-file (str "processes/by-hash/sha256-" h ".sig.ab"))))
  (is (= [:anchor "anchors/2026-12-19T08:17:20Z.edn"] (plan/store-file "anchors/2026-12-19T08:17:20Z.edn")))
  (is (nil? (plan/ticket-of "anchors/2026-12-19T08:17:20Z.edn")) "an anchor belongs to no ticket")
  (is (str/includes? (plan/commit-message ["anchors/2026-12-19T08:17:20Z.edn"]) "1 migration anchor file(s)"))
  (doseq [p ["actors" (str "tickets/" t "/notes.txt") (str "tickets/" t "/events/../x") nil]]
    (is (nil? (plan/store-file p)) (pr-str p))))
