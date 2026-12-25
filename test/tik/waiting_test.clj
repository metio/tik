;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.waiting-test
  "`tik waiting`: what waits on a role, from a local store and from a
  server, and the rule by which a loop reads two answers."
  (:require [briko.paths :as paths]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.harness :as h]
            [tik.hold :as hold]
            [tik.store-registry :as registry]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.sync-server :as sync-server]
            [tik.waiting :as waiting]
            [tik.waiting-fixture :as wf])
  (:import (java.time Instant)))

(use-fixtures :each (fn [f] (dc/clear!) (f) (dc/clear!)))

(defn- read-out [r] (edn/read-string {:default (fn [_ v] v)} (:out r)))

(defn- local [root & argv]
  (h/with-cli-root root #(cli/run-argv (mapv str argv))))

(defn- rows [root role]
  (read-out (local root "waiting" "--role" role "--edn")))

(deftest the-list-names-the-tickets-ls-selects
  (let [root (wf/waiting-store!)
        [open asked done blocked broken] (map #(wf/mint! root %) ["open" "asked" "done" "blocked" "broken"])]
    (wf/put! root asked "vera" [:asked] true)
    (wf/put! root done "vera" [:done] true)
    (wf/put! root blocked "vera" [:link :depends-on] (str open))
    (doseq [role ["verifier" "maintainer" "idle"]]
      (is (= (sort (map (comp str :id) (read-out (local root "ls" "--edn" "--where" (str "waits-on=:" role)))))
             (map (comp str :id) (:tickets (rows root role))))
          role))
    (let [by-id (into {} (map (juxt :id identity)) (:tickets (rows root ":verifier")))]
      (is (= #{open blocked broken} (set (keys by-id))))
      (is (= [[] [(str open)]] (map (comp :blocked-by by-id) [open blocked])))
      (is (= {:title "open" :stages [:open] :steps [[:done [:set [:done]]]]}
             (select-keys (by-id open) [:title :stages :steps]))))
    (testing "a ticket that does not derive is named"
      (let [real core/ticket-ctx]
        (with-redefs [core/ticket-ctx (fn [s id & more]
                                        (if (= broken id) (throw (ex-info "cannot read" {})) (apply real s id more)))]
          (dc/clear!)
          (is (= [broken] (:skipped (rows root "verifier")))))))))

(deftest stores-with-the-same-events-give-the-same-digest
  (let [[a b] (repeatedly 2 wf/waiting-store!)
        ids (repeatedly 3 random-uuid)]
    (doseq [id ids]
      (wf/mint! a "one" {:id id :at (Instant/parse "2026-12-24T10:00:00Z")})
      (wf/put! a id "vera" [:checked] true)
      (wf/put! a id "mona" [:asked] false))
    (let [from (fstore/file-store a) to (fstore/file-store b)]
      (doseq [id (reverse ids) e (reverse (store/events from id))]
        (h/sign-event! to (store/append! to e))))
    (let [digest #(:digest (rows % "maintainer"))]
      (is (= 3 (count (:tickets (rows a "maintainer")))))
      (is (= (digest a) (digest b)))
      (dc/clear!)
      (is (= (digest a) (digest b)) "nor does deriving it again later change it"))))

(deftest the-command-reads-a-local-store
  (let [root (wf/waiting-store!)
        _ (wf/mint! root "one")
        {:keys [digest]} (rows root "verifier")]
    (is (re-find #"(?s)one.*1 step.*digest sha256-" (:out (local root "waiting" "--role" "verifier"))))
    (is (= {:role :verifier :digest digest :unchanged true}
           (read-out (local root "waiting" "--role" "verifier" "--known" digest "--edn"))))
    (is (re-find #"nothing waits on :idle" (:out (local root "waiting" "--role" "idle"))))
    (doseq [argv [["--role" "verifier" "--wait" "5"] ["--role" "nobody"] [] ["--role" "verifier" "--wait" "soon"]]]
      (is (= 1 (:exit (apply local root "waiting" argv))) (str argv)))))

(deftest the-command-asks-the-server-in-direct-mode
  (wf/with-server
    (fn [{:keys [root url stop]}]
      (wf/mint! root "one")
      (let [cfg (io/file (h/temp-dir! "tik-waiting-registry") "stores.edn")
            state (h/temp-dir! "tik-waiting-state")
            tik (fn [& argv]
                  (with-redefs [registry/path (constantly (str cfg)) paths/state-home (constantly (str state))]
                    (binding [core/*root* nil]
                      (cli/run-argv (into ["--store" "t" "waiting" "--role" "verifier"] argv)))))]
        (spit cfg (pr-str {:stores {:t {:url url :mode :direct :org "o" :actor "vera"
                                        :key (str (:file (h/actor-key! root "vera")))}}}))
        (doseq [fmt [[] ["--edn"] ["--format" "json"]]]
          (is (= (:out (apply local root "waiting" "--role" "verifier" fmt)) (:out (apply tik fmt)))))
        (let [r (tik "--known" (:digest (rows root "verifier")) "--wait" "1" "--edn")]
          (is (= [0 true] [(:exit r) (:unchanged (read-out r))])))
        (testing "a refusal is exit 3, also from a server that does not know the route"
          (is (= 3 (:exit (tik "--known" "x"))))
          (with-redefs-fn {#'sync-server/waiting-on-role (fn [& _] (@#'sync-server/refusal 404 "sync/not-found"))}
            #(let [r (tik)]
               (is (= 3 (:exit r)))
               (is (str/includes? (:err r) "sync/not-found")))))
        (testing "a server that has derived nothing yet, or is gone, is exit 69"
          (with-redefs [hold/await-look (constantly nil)]
            (let [r (tik)]
              (is (= 69 (:exit r)))
              (is (str/includes? (:err r) "still deriving"))))
          (stop)
          (is (= 69 (:exit (tik)))))))))

(defn- start?
  "The documented rule of a loop signing as `me` for one role: whether its
  session starts again, from the row `kept` for it, nil once a list lacked
  the ticket, and the `row` listed now."
  [me kept row]
  (or (nil? kept)
      (not-every? (set (:stages kept)) (:stages row))
      (not-every? (set (:steps kept)) (:steps row))
      (not= (:since kept) (select-keys (:since row) (:stages kept)))
      (not= (dissoc (:inputs kept) me) (dissoc (:inputs row) me))))

(deftest a-loop-starts-for-news-and-not-for-its-own-writes
  (let [root (wf/waiting-store!)
        t (wf/mint! root "one")
        row #(first (:tickets (rows root "verifier")))
        kept (row)]
    (is (not (start? "vera" kept (row))) "nothing happened")
    (wf/put! root t "vera" [:asked] false)
    (is (not (start? "vera" kept (row))))
    (testing "the ticket left the role and came back"
      (let [kept (row)]
        (wf/put! root t "vera" [:asked] true)
        (is (nil? (row)))
        (is (start? "vera" nil kept) "a list in between lacked it")
        (wf/put! root t "vera" [:asked] false)
        (is (start? "vera" kept (row)) "no list in between was read")))
    (let [kept (row)]
      (wf/put! root t "mona" [:done] true)
      (is (start? "vera" kept (row)) "another actor's event on what the step rests on"))
    (is (= #{:verifier :maintainer :idle}
           (waiting/known-roles [] (zipmap [:verifier :maintainer :idle] (repeat {})))))))
