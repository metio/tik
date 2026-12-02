;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.github-actions-test
  "The pure decisions of the incremental :actions sweep: settings, the
  cursor read back from EDN however it was damaged, when an ETag is
  sent, the reading order, and what each answer leaves in the cursor."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.github-actions :as ga])
  (:import (java.time Duration Instant)))

(def ^:private ^Instant t (Instant/parse "2026-12-01T22:00:00Z"))
(def ^:private fp "fp-1")
(def ^:private etag "\"5a97138b\"")

(defn- at
  "`minutes` after the test's reference instant."
  [minutes]
  (.plusSeconds t (* 60 (long minutes))))

(deftest config_fills_defaults_and_refuses_unusable_settings
  (is (= {:max-age (Duration/ofDays 1) :reserve 1000 :min-interval (Duration/ofMinutes 1)
          :lookback "P14D"}
         (ga/config {:lookback "P14D"})))
  (doseq [bad [{:max-age "daily"} {:max-age "PT0S"} {:min-interval "PT30S"}
               {:reserve -1} {:reserve "many"}]]
    (is (= :actions/config (:reason (ex-data (try (ga/config bad) (catch Exception e e)))))
        (pr-str bad))))

(deftest the_fingerprint_moves_with_every_setting_that_shapes_events
  (let [ctx {:process :ci-failure :version 3 :process-hash "h" :actor "github"}
        acfg {:failing #{"failure"} :green #{"success"} :lookback "P14D" :max-pages 5}
        base (ga/fingerprint ctx acfg)]
    (is (= base (ga/fingerprint ctx (assoc acfg :failing ["failure"]))) "order and collection type do not matter")
    (is (= base (ga/fingerprint ctx (dissoc acfg :lookback :max-pages))) "the defaults are the explicit values")
    (doseq [[what other] [[:actor (ga/fingerprint (assoc ctx :actor "bot") acfg)]
                          [:process-hash (ga/fingerprint (assoc ctx :process-hash "h2") acfg)]
                          [:failing (ga/fingerprint ctx (update acfg :failing conj "timed_out"))]
                          [:green (ga/fingerprint ctx (assoc acfg :green #{"success" "neutral"}))]
                          [:lookback (ga/fingerprint ctx (assoc acfg :lookback "P30D"))]
                          [:max-pages (ga/fingerprint ctx (assoc acfg :max-pages 10))]]]
      (is (not= base other) (str what)))))

(defn- written
  "The cursor `repos` as written and read back."
  [repos]
  (ga/from-edn (ga/to-edn fp t repos) fp))

(deftest a_cursor_survives_its_round_trip
  (let [repos {"metio/tik@main" {:etag etag :verified-at t :checked-at (at 5)}}]
    (is (= {:swept-at t :repos repos} (written repos)))))

(deftest a_corrupt_or_foreign_cursor_reads_as_empty
  (let [good (ga/to-edn fp t {"metio/tik@main" {:etag etag :verified-at t}})]
    (testing "missing, not a map, or of another version"
      (doseq [c [nil {} {:tik/actions-cursor 2 :config fp :repos {}} {:tik/pulls-cursor 1}]]
        (is (= {:swept-at nil :repos {}} (ga/from-edn c fp)) (pr-str c))))
    (testing "written under other settings: only when GitHub was last read survives"
      (is (= {:swept-at t :repos {}} (ga/from-edn good "fp-2"))))
    (testing "a damaged :repos or :swept-at"
      (is (= {} (:repos (ga/from-edn (assoc good :repos [1 2]) fp))))
      (is (nil? (:swept-at (ga/from-edn (assoc good :swept-at "yesterday") fp)))))
    (testing "an unusable entry is dropped alone"
      (let [c (update good :repos #(apply assoc (into {} %) %&)
                      "a@main" {:etag "" :verified-at (str t)}
                      "b@main" {:etag 7 :verified-at (str t)}
                      "c@main" {:etag etag :verified-at "soon"}
                      "d@main" {:etag (str/join (repeat 300 "x")) :verified-at (str t)}
                      "e@main" "not a map"
                      :f {:etag etag :verified-at (str t)}
                      "g@main" {:etag etag :verified-at (str t) :checked-at "never"})]
        (is (= {"metio/tik@main" {:etag etag :verified-at t}
                "g@main" {:etag etag :verified-at t}}
               (:repos (ga/from-edn c fp))))))))

(deftest an_etag_is_sent_only_within_max_age_of_its_full_read
  (let [e {:etag etag :verified-at t}
        day (Duration/ofDays 1)]
    (is (nil? (ga/etag->send nil t day)) "no entry: read in full")
    (is (= etag (ga/etag->send e t day)))
    (is (= etag (ga/etag->send e (at (dec (* 24 60))) day)))
    (is (nil? (ga/etag->send e (at (* 24 60)) day)) "a day old: read in full")
    (is (nil? (ga/etag->send e (at -1) day)) "verified in the future: the clock went back")))

(deftest the_least_recently_checked_targets_are_read_first
  (let [targets [{:repo "metio/a" :branch "main"} {:repo "metio/b" :branch "main"}
                 {:repo "metio/c" :branch "main"} {:repo "metio/d" :branch "main"}]
        repos {"metio/a@main" {:etag etag :verified-at t :checked-at (at 9)}
               "metio/b@main" {:etag etag :verified-at t :checked-at (at 1)}
               "metio/c@main" {:etag etag :verified-at t}}]
    (is (= ["metio/c" "metio/d" "metio/b" "metio/a"] (map :repo (ga/order targets repos))))))

(deftest each_answer_leaves_the_cursor_entry_it_justifies
  (let [repos {"metio/tik@main" {:etag etag :verified-at t :checked-at t}}
        k "metio/tik@main"]
    (testing "a 304 keeps the entry and its verification time"
      (is (= {k {:etag etag :verified-at t :checked-at (at 10)}}
             (ga/record repos k {:outcome :unchanged} (at 10))))
      (is (= {} (ga/record {} k {:outcome :unchanged} (at 10)))))
    (testing "a full sync stores the new ETag, verified now"
      (is (= {k {:etag "\"new\"" :verified-at (at 10) :checked-at (at 10)}}
             (ga/record repos k {:outcome :synced :etag "\"new\""} (at 10))))
      (is (= {} (ga/record repos k {:outcome :synced :etag nil} (at 10))) "no ETag sent: nothing to keep"))
    (testing "a failure forgets the entry, so the next sweep reads in full"
      (is (= {} (ga/record repos k {:outcome :failed} (at 10)))))))

(deftest a_target_that_left_the_sweep_leaves_the_cursor
  (is (= {"metio/a@main" {:etag etag :verified-at t}}
         (ga/prune {"metio/a@main" {:etag etag :verified-at t}
                    "metio/deleted@main" {:etag etag :verified-at t}}
                   [{:repo "metio/a" :branch "main"}]))))

(deftest the_reserve_is_reached_only_on_a_reported_rate
  (is (false? (ga/low? {} 1000)))
  (is (false? (ga/low? {:remaining 1000} 1000)))
  (is (true? (ga/low? {:remaining 999} 1000)))
  (is (false? (ga/low? {:remaining 0} 0))))
