;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.readmit-test
  "Re-admission through the gated surface, on verbatim copies of the
  feature v1 and v2 definitions the metio store pins: a fact an unreached
  stage reads through a positive [:signed-by role path] that holds is
  admitted again to a member of role, the signer alone when a
  [:different-person] reads the path, and never on a settled ticket.
  Every case asks the submit gate (admit's frontier check), the inbox's
  contributions and explain's capability view, so the three cannot
  disagree."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.admit :as admit]
            [tik.canonical :as canonical]
            [tik.cli-core :as core]
            [tik.compose :as compose]
            [tik.event :as event]
            [tik.explain :as explain]
            [tik.next :as next-lens]
            [tik.process :as process]
            [tik.stage :as stage])
  (:import (java.time Instant)))

(def ^:private definitions
  {:v1 {:file "feature-v1.edn"
        :hash "sha256-7f8e0062221a2c42944c6cfba9b400be73b49816d7e64e69ffae652ceb8a29f1"}
   :v2 {:file "feature-v2.edn"
        :hash "sha256-b105287fec08d6072f6be3759f7b8a1181ebe3fab06a83edc8fe67fa1c78e2df"}})

(defn- definition [v]
  (canonical/parse (slurp (io/file "test/tik/feature" (get-in definitions [v :file])))))

(def ^:private V "mac-mini-claude-verifier")
(def ^:private V2 "claude")
(def ^:private W "mac-mini-claude-worker")
(def ^:private A "mac-mini-claude-architect")
(def ^:private B "github-mini")

(def ^:private register
  "The register of the metio store as far as these tickets read it: two
  verifier members, one member for every other role."
  {:verifier {:members [V2 V]}
   :worker {:members [W]}
   :architect {:members [A]}
   :bridge {:members [B]}
   :prober {:members ["probe-mini"]}
   :maintainer {:members ["seb"]}
   :merger {:members ["claude"]}
   :supervisor {:members ["claude"]}})

(def ^:private tid #uuid "5ed4b5fe-0000-4000-8000-000000000001")
(def ^:private t0 (Instant/parse "2026-12-23T00:00:00Z"))

(defn- at [i] (.plusSeconds ^Instant t0 (* 60 i)))

(defn- roles-of [proc] (process/resolve-roles (:process/roles proc {}) register))

(defn- append
  "`events` with one assertion per [actor path value] of `steps`, each a
  minute after the last and parented on it."
  [events steps]
  (reduce (fn [evs [actor path value]]
            (conj evs (event/assert-fact {:ticket tid :actor actor :at (at (count evs))
                                          :parents #{(:event/id (peek evs))}
                                          :path path :value value})))
          events steps))

(defn- ticket [v steps]
  (append [(event/create-ticket {:ticket tid :actor "claude" :at t0 :title "readmit"
                                 :process :feature :version (:process/version (definition v))
                                 :process-hash (get-in definitions [v :hash])})]
          steps))

(def ^:private plan-hash (str "sha256-" (str/join (repeat 64 "a"))))

(defn- approved-steps [v]
  (concat
   [["claude" [:intent] "the gated surface admits a held fact again"]
    ["claude" [:kind] :fix]
    [V [:idea :verdict] :accept]
    [V [:idea :review] "accepted, with binding improvements"]
    [A [:plan :entry] "02672153-047b-46bd-a055-758a4057a6bb"]
    [A [:plan :revision] plan-hash]
    ["claude" [:plan :initial] plan-hash]]
   (case v
     :v1 [[B [:plan :standing] :current]
          ["seb" [:plan :initial] plan-hash]]
     :v2 [[A [:plan :base] (str/join (repeat 40 "e"))]
          [B [:plan :standing] :current]
          ["probe-mini" [:repo :class] :tooling]
          [V2 [:plan :initial] plan-hash]])))

(defn- changes-stale-steps
  "Through proposed and a :changes round to a new head the bridge
  reports stale."
  [v]
  (concat (approved-steps v)
          [[W [:pr :url] "https://github.com/metio/tik/pull/309"]
           [W [:pr :head] "1111111"]
           [V [:result :verdict] :changes]
           [V [:result :findings] "the review found a missing test"]
           [V [:result :head] "1111111"]
           [B [:result :standing] :current]
           [W [:pr :head] "2222222"]
           [B [:result :standing] :stale]]))

(defn- review-stale-steps
  "Through proposed, a :changes round and an :accepted round, to a new
  head the bridge reports stale."
  [v]
  (concat (approved-steps v)
          [[W [:pr :url] "https://github.com/metio/tik/pull/309"]
           [W [:pr :head] "1111111"]
           [V [:result :verdict] :changes]
           [V [:result :findings] "the review found a missing test"]
           [V [:result :head] "1111111"]
           [B [:result :standing] :current]
           [W [:pr :head] "2222222"]
           [B [:result :standing] :stale]
           [V [:result :verdict] :accepted]
           [V [:result :head] "2222222"]
           [B [:result :standing] :current]
           [W [:pr :head] "8effdac"]
           [B [:result :standing] :stale]]))

(defn- derive* [v events]
  (let [proc (definition v)
        roles (roles-of proc)
        now (at (inc (count events)))
        reached (stage/effective-reached proc events now roles)
        blocks (explain/explain proc events now roles reached)]
    {:proc proc :roles roles :now now :reached reached :blocks blocks
     :actions (:actions (next-lens/contributions tid proc events now roles reached blocks))}))

(defn- gate-admits?
  "The submit gate's frontier check for `actor` asserting `path`."
  [v events actor path value]
  (let [e (event/assert-fact {:ticket tid :actor actor :at (at (count events))
                              :parents #{(:event/id (peek events))}
                              :path path :value value})
        proc (definition v)]
    (#'admit/frontier-admits? {:load-process (constantly proc)
                               :roles-for (fn [p _] (roles-of p))
                               :now (constantly (at (inc (count events))))}
                              events [] e)))

(defn- offered?
  "Whether compose/admissible, the check prepare and tik agent make,
  offers `actor` the set of `path`, over the ticket `events` hold."
  [v events actor path]
  (let [proc (definition v)]
    (with-redefs [core/ticket-ctx (fn [_ _] {:events events :process proc
                                             :roles (roles-of proc)})
                  core/the-store (constantly nil)
                  core/now (constantly (at (inc (count events))))]
      (boolean (some #(= [:set path] (:action %))
                     (compose/admissible tid actor))))))

(defn- revises?
  "Whether the contributions offer `actor` a re-signature of `path`."
  [v events actor path]
  (boolean (some #(and (:revises %) (= [:set path] (:action %))
                       (next-lens/admissible? % actor))
                 (:actions (derive* v events)))))

(defn- admitted?
  "The gate and the contributions agree on the answer, which is returned."
  [v events actor path value]
  (let [g (boolean (gate-admits? v events actor path value))]
    (is (= g (offered? v events actor path))
        (str "the gate and the inbox disagree on " actor " " path))
    g))

(deftest the-fixtures-are-the-store's-definitions
  (doseq [[v {:keys [hash]}] definitions]
    (is (= hash (process/process-hash (definition v))) (name v))))

(deftest the-verifier-reviews-a-stale-head-again
  (doseq [v [:v1 :v2]]
    (testing (name v)
      (let [evs (ticket v (review-stale-steps v))]
        (is (contains? (:reached (derive* v evs)) :review-stale))
        (is (not (contains? (:reached (derive* v evs)) :result-reviewed)))
        (testing "the verifier may sign the new head"
          (is (admitted? v evs V [:result :head] "8effdac")))
        (testing "the worker may sign neither the head nor the verdict"
          (is (not (admitted? v evs W [:result :head] "8effdac")))
          (is (not (admitted? v evs W [:result :verdict] :accepted))))
        (testing "a second verifier member is offered the verdict only as the change of decision changes-requested asks for, never as a re-signature"
          (is (admitted? v evs V2 [:result :verdict] :changes))
          (is (not (revises? v evs V2 [:result :verdict])))
          (is (revises? v evs V [:result :verdict])))
        (testing "a second verifier member may not sign the idea review again"
          (is (not (admitted? v evs V2 [:idea :review] "a second reviewer's view")))
          (is (admitted? v evs V [:idea :review] "the first reviewer's correction")))
        (testing "a bare [:fact] reader re-admits nothing"
          (is (not (admitted? v evs W [:merge :commit] "abcdef0"))))))))

(deftest after-changes-the-new-head-derives-result-reviewed-only-with-a-new-verdict
  (doseq [v [:v1 :v2]]
    (testing (name v)
      (let [evs (ticket v (changes-stale-steps v))
            _ (is (admitted? v evs V [:result :head] "2222222"))
            head (append evs [[V [:result :head] "2222222"]
                              [B [:result :standing] :current]])]
        (is (not (contains? (:reached (derive* v head)) :result-reviewed))
            "the :changes verdict of the old head still stands")
        (is (contains? (:reached (derive* v (append head [[V [:result :verdict] :accepted]])))
                       :result-reviewed))))))

(deftest after-an-accepted-round-the-verdict-carries-over-to-a-new-head
  ;; The verifier must sign the verdict before the head: result-reviewed
  ;; reads only that a verifier signed both and that the standing is
  ;; current, so an :accepted verdict of the old head counts for a new
  ;; head the moment its result.head is signed and the bridge records
  ;; current. This test pins that carry-over.
  (doseq [v [:v1 :v2]]
    (testing (name v)
      (let [evs (append (ticket v (review-stale-steps v))
                        [[V [:result :head] "8effdac"]
                         [B [:result :standing] :current]])]
        (is (contains? (:reached (derive* v evs)) :result-reviewed))))))

(deftest a-bare-fact-reader-of-an-unreached-stage-re-admits-nothing
  ;; result-reviewed is reached and review-stale is not, and review-stale
  ;; reads [:fact [:result :verdict]]: a rule that re-admitted bare
  ;; readers would offer the verdict to the worker here.
  (doseq [v [:v1 :v2]]
    (testing (name v)
      (let [evs (append (ticket v (review-stale-steps v))
                        [[V [:result :head] "8effdac"]
                         [B [:result :standing] :current]])
            {:keys [reached]} (derive* v evs)]
        (is (contains? reached :result-reviewed))
        (is (not (contains? reached :review-stale)))
        (is (not (admitted? v evs W [:result :verdict] :changes)))
        (is (not (admitted? v evs W [:result :verdict] :accepted)))))))

(deftest a-path-read-only-by-reached-stages-stays-closed
  (doseq [v [:v1 :v2]]
    (testing (name v)
      (let [evs (append (ticket v (review-stale-steps v))
                        [[V [:result :head] "8effdac"]
                         [B [:result :standing] :current]])]
        (is (contains? (:reached (derive* v evs)) :result-reviewed))
        (is (not (admitted? v evs W [:pr :url] "https://github.com/metio/tik/pull/400")))))))

(deftest a-settled-ticket-re-admits-nothing
  (doseq [v [:v1 :v2]]
    (testing (name v)
      (let [evs (append (ticket v (review-stale-steps v))
                        [[V [:result :head] "8effdac"]
                         [B [:result :standing] :current]
                         [B [:pr :skills] :absent]
                         [B [:pr :checks] :success]
                         [B [:pr :mergeable] :clean]
                         [B [:merge :commit] "abcdef0"]])
            {:keys [proc reached blocks]} (derive* v evs)]
        (is (contains? reached :merged))
        (is (stage/settled? proc reached))
        (is (not-any? :revisable blocks))
        (doseq [actor [V V2 W B "seb"]]
          (is (not (admitted? v evs actor [:merge :commit] "abcdef1")) actor)
          (is (not (admitted? v evs actor [:result :head] "abcdef1")) actor))))))

(deftest explain-for-the-actor-shows-what-the-gate-admits
  (doseq [v [:v1 :v2]]
    (testing (name v)
      (let [evs (ticket v (review-stale-steps v))
            {:keys [roles blocks]} (derive* v evs)
            rev-of (fn [bs stage-id]
                     (set (map :path (:revisable (first (filter #(= stage-id (:stage %)) bs))))))
            mine (explain/for-actor blocks roles V)
            worker (explain/for-actor blocks roles W)]
        (is (contains? (rev-of mine :result-reviewed) [:result :head]))
        (is (not-any? :revisable worker))
        (is (str/includes? (explain/render mine) "↻ may revise fact [:result :head]"))
        (testing "the re-signature ranks after every other step"
          (let [{:keys [items]} (next-lens/inbox [(next-lens/contributions
                                                   tid (definition v) evs (at 99) roles)]
                                                 V)
                main (remove :escape? items)]
            (is (some :revises? main))
            (is (every? :revises? (drop-while (complement :revises?) main)))))))))
