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
                                     :lock "claude-loops.lock" :lock-timeout 60}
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
                        ["an author missing an email" {:author {:name "a"}} ":author"]]]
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
             (str "processes/by-hash/sha256-" h ".sig.e8290a63236755f2")]]
    (is (plan/exportable? p) p))
  (doseq [p ["actors" "signatures.edn" "write-policy.edn" "processes/track.edn" "kb/runbooks/x.md"
             ".derived-cache.json" (str "tickets/" t "/notes.txt")
             (str "tickets/" t "/events/../../actors")
             (str "tickets/-x/events/sha256-" h ".edn")
             (str "tickets/" t "/events/sha256-" h ".edn.orig")
             (str "tickets/" t "/blobs/x")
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
    (is (str/includes? m (str "- " t ": 1 event(s), 1 sidecar, blob or pack file(s)")) m)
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
  (testing "a push refused because the remote moved"
    (is (plan/push-rejected? "! [rejected]        HEAD -> main (fetch first)"))
    (is (plan/push-rejected? " ! [rejected] HEAD -> main (non-fast-forward)"))
    (is (not (plan/push-rejected? "fatal: Could not read from remote repository.")))))

(deftest packs-and-their-index-are-exportable
  (let [pack (str "tickets/" t "/events/events." h ".pack")
        idx (str "tickets/" t "/events/events.pack.idx")]
    (is (plan/exportable? pack))
    (is (plan/exportable? idx))
    (is (= (str "sha256-" h) (plan/address-of pack)))
    (is (nil? (plan/address-of idx)) "the index is rewritten by every repack")
    (is (= t (plan/ticket-of pack)))
    (is (not (plan/event-path? pack)))
    (is (not (plan/exportable? (str "tickets/" t "/events/events.pack"))))
    (is (not (plan/exportable? (str "tickets/" t "/events/events." h ".pack.tmp"))))))

(deftest a-pack-change-may-remove-only-what-the-ticket-still-holds
  (let [ev (fn [c] (str "sha256-" (str/join (repeat 64 c))))
        dir (str "tickets/" t "/events/")
        loose (fn [c] (str dir (ev c) ".edn"))
        pack (fn [c] (str dir "events." (str/join (repeat 64 c)) ".pack"))
        idx (str dir "events.pack.idx")
        index (fn [c & ids] {:pack (str "sha256-" (str/join (repeat 64 c)))
                             :entries (mapv (fn [i] {:id (ev i) :offset 0 :length 1}) ids)})
        view (fn [paths index] (constantly {:paths paths :index index}))
        loose-only (view [(loose "b") (loose "c")] nil)
        packed (view [(pack "d") idx] (index "d" "b" "c"))]
    (testing "packing a ticket's event files"
      (is (nil? (plan/pack-changes-problem
                 [{:status "D" :path (loose "b")} {:status "D" :path (loose "c")}
                  {:status "A" :path (pack "d")} {:status "A" :path idx}]
                 loose-only packed))))
    (testing "a repack that folds a newer event in"
      (is (nil? (plan/pack-changes-problem
                 [{:status "D" :path (pack "d")} {:status "M" :path idx}
                  {:status "A" :path (pack "e")} {:status "D" :path (loose "f")}]
                 (view [(pack "d") idx (loose "f")] (index "d" "b" "c"))
                 (view [(pack "e") idx] (index "e" "b" "c" "f"))))))
    (testing "an event file removed that no pack holds"
      (is (str/includes? (str (plan/pack-changes-problem
                               [{:status "D" :path (loose "c")}]
                               loose-only (view [(loose "b")] nil)))
                         "1 event(s) it held would be gone")))
    (testing "an index naming a pack the tree lacks"
      (is (str/includes? (str (plan/pack-changes-problem
                               [{:status "D" :path (loose "b")} {:status "D" :path (loose "c")}
                                {:status "A" :path idx}]
                               loose-only (view [idx] (index "d" "b" "c"))))
                         "names a pack it lacks")))
    (testing "an index that is no pack index"
      (is (plan/pack-changes-problem [{:status "A" :path idx} {:status "A" :path (pack "d")}]
                                     (view [] nil) (view [(pack "d") idx] [:not :an :index]))))
    (testing "anything else removed or rewritten"
      (is (plan/pack-changes-problem [{:status "M" :path (loose "b")}] loose-only loose-only))
      (is (plan/pack-changes-problem [{:status "M" :path (pack "d")}] packed packed))
      (is (plan/pack-changes-problem [{:status "D" :path (str "tickets/" t "/blobs/" (ev "b"))}]
                                     loose-only loose-only))
      (is (plan/pack-changes-problem [{:status "D" :path "actors"}] loose-only loose-only)))))

(deftest status-changes-are-what-a-pack-leaves-in-a-checkout
  (let [p (str "tickets/" t "/events/sha256-" h ".edn")
        idx (str "tickets/" t "/events/events.pack.idx")]
    (is (= [{:status "D" :path p :xy " D"} {:status "M" :path idx :xy "M "}]
           (plan/status-changes [{:xy " D" :path p} {:xy "M " :path idx}
                                 {:xy "??" :path idx} {:xy " M" :path "README.md"}])))))
