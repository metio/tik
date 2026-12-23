;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.ls-waits-on-test
  "Every row `ls` prints as data names the roles its ticket waits on,
  whichever source the row comes from: a fresh derivation, the disk
  cache, a selector's row or a server's warm record."
  (:require [cheshire.core :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.harness :as h]
            [tik.query :as query]))

(use-fixtures :each (fn [f] (dc/clear!) (f) (dc/clear!)))

(def ^:private asking
  {:process/id :asking
   :process/version 1
   :process/guard-vocab 2
   :process/roles {:verifier {:members ["ana"]} :maintainer {:members ["seb"]}}
   :process/facts {[:asked] :any [:checked] :any [:done] :any}
   :process/stages [{:stage/id :open :waits-on :verifier}
                    {:stage/id :asked :after [:open] :waits-on :maintainer :guards [[:fact [:asked]]]}
                    {:stage/id :checked :after [:open] :waits-on :verifier :guards [[:fact [:checked]]]}
                    {:stage/id :done :after [:open] :stage/sticky? true :guards [[:fact [:done]]]}]})

(defn- tik! [root & args]
  (let [r (h/with-cli-root root #(cli/run-argv (mapv str args)))]
    (is (zero? (:exit r)) (str args (:err r)))
    (:out r)))

(defn- store!
  "{:root :id}: one ticket waiting on one role, one on two, one settled,
  and one of a process that names no role."
  []
  (let [root (h/temp-dir! "tik-ls-waits-on")
        mint #(str/trim (first (str/split-lines (tik! root "new" %1 "--title" %2 "--actor" "ana"))))
        put! #(tik! root "set" %1 %2 "--actor" "ana")]
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "asking.edn") (pr-str asking))
    (.mkdirs (io/file root "tickets"))
    (let [id {:one (mint "asking" "one") :two (mint "asking" "two")
              :settled (mint "asking" "settled") :none (mint "track" "none")}]
      (put! (:two id) "asked=true")
      (put! (:two id) "checked=true")
      (put! (:settled id) "done=true")
      {:root root :id id})))

(defn- waits
  "{title waits-on} of the rows `ls` with `args` prints as JSON."
  [root & args]
  (into {} (map (juxt #(get % "title") #(get % "waits-on")))
        (json/parse-string (apply tik! root "ls" "--format" "json" args))))

(def ^:private open-rows {"one" ["verifier"] "two" ["maintainer" "verifier"] "none" []})

(deftest waits-on-roles-are-distinct-sorted-and-empty-when-settled
  (let [entries [{:role :verifier} {:role :maintainer} {:role :verifier}]]
    (is (= [:maintainer :verifier] (core/waits-on-roles entries false)))
    (is (= [] (core/waits-on-roles entries true)))
    (is (= [] (core/waits-on-roles nil false)))))

(deftest every-data-row-names-the-roles-its-ticket-waits-on
  (let [{:keys [root]} (store!)
        all (assoc open-rows "settled" [])]
    (testing "derived, then answered from the cache the first listing wrote"
      (is (= open-rows (waits root)))
      (is (.isFile (io/file root ".derived-cache.json")))
      (is (= open-rows (waits root))))
    (is (= all (waits root "--all")))
    (is (= open-rows (waits root "--long")))
    (is (= all (waits root "--all" "--where" "not ~absent")))
    (is (= (select-keys open-rows ["two"]) (waits root "--where" "waits-on=:maintainer")))
    (is (= #{[:maintainer :verifier] [:verifier] []}
           (set (map :waits-on (edn/read-string {:default (fn [_ v] v)} (tik! root "ls" "--edn"))))))
    (testing "a warm record gives the same rows"
      (doseq [args [[] ["--where" "waits-on=:verifier"]]
              :let [opts (cond-> {:edn true :all true} (seq args) (assoc :where (second args)))]]
        (is (= (apply tik! root "ls" "--edn" "--all" args)
               (binding [core/*root* (str root) dc/*warm* (dc/request-scope)]
                 (with-out-str (query/cmd-ls {:opts opts})))))))))

(deftest a-cached-row-of-another-shape-is-a-miss
  (let [{:keys [root id]} (store!)
        real core/compute-row
        older (vec (remove #{:waits-on-roles} core/cache-row-keys))]
    (binding [core/*root* (str root)]
      (let [t (parse-uuid (:one id))]
        (is (= (set core/cache-row-keys)
               (set (keys (:row (core/compute-row (core/the-store) (core/now) t))))))
        (is (not= (core/event-ids-fingerprint t)
                  (with-redefs [core/cache-row-keys older] (core/event-ids-fingerprint t))))))
    (io/delete-file (io/file root ".derived-cache.json") true)
    (with-redefs [core/cache-row-keys older
                  core/compute-row (fn [& args] (update (apply real args) :row dissoc :waits-on-roles))]
      (is (= {"one" [] "two" [] "none" []} (waits root)) "the rows such a build caches lack the roles"))
    (is (= open-rows (waits root)))))
