;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.ls-acts-next-test
  "Every row `ls` prints as data says who can move its ticket
  (:acts-next) and which unsettled upstreams it waits for (:blocked-by),
  whichever source the row comes from: a fresh derivation, the disk
  cache, a selector's row or a server's warm record."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.derivation-cache :as dc]
            [tik.explain :as explain]
            [tik.harness :as h]
            [tik.inspect :as inspect]
            [tik.query :as query]
            [tik.waiting :as waiting]))

(use-fixtures :each (fn [f] (dc/clear!) (f) (dc/clear!)))

(def ^:private flow
  "No stage declares a role: :planned needs the verifier, :done the
  worker, who has no member, and :dropped is a shallower way to settle."
  {:process/id :flow
   :process/version 1
   :process/guard-vocab 2
   :process/roles {:verifier {:members ["vera"]} :worker {:members []}}
   :process/facts {[:plan] :any [:built] :any [:dropped] :any}
   :process/stages [{:stage/id :open}
                    {:stage/id :planned :after [:open]
                     :guards [[:fact [:plan]] [:signed-by :verifier [:plan]]]}
                    {:stage/id :done :after [:planned] :stage/sticky? true
                     :guards [[:fact [:built]] [:signed-by :worker [:built]]]}
                    {:stage/id :dropped :after [:open] :stage/sticky? true
                     :guards [[:fact [:dropped]]]}]})

(defn- tik! [root & args]
  (let [r (h/with-cli-root root #(cli/run-argv (mapv str args)))]
    (is (zero? (:exit r)) (str args (:err r)))
    (:out r)))

(defn- store!
  "{:root :id}: a ticket the verifier can move, one that waits for the
  memberless worker, a settled one, and a :track ticket that depends on
  the first."
  []
  (let [root (h/temp-dir! "tik-ls-acts-next")
        mint #(str/trim (first (str/split-lines (tik! root "new" %1 "--title" %2 "--actor" "vera"))))
        put! #(tik! root "set" %1 %2 "--actor" "vera")]
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "flow.edn") (pr-str flow))
    (.mkdirs (io/file root "tickets"))
    (let [id {:fresh (mint "flow" "fresh") :planned (mint "flow" "planned")
              :settled (mint "flow" "settled") :dep (mint "track" "dep")}]
      (put! (:planned id) "plan=p")
      (put! (:settled id) "dropped=true")
      (put! (:dep id) (str "link.depends-on=" (:fresh id)))
      {:root root :id id})))

(defn- read-rows [text]
  (edn/read-string {:default (fn [_ v] v)} text))

(defn- answers
  "{title [acts-next blocked-by]} of the rows `ls --edn` with `args` prints."
  [root & args]
  (into {} (map (juxt :title (juxt :acts-next :blocked-by)))
        (read-rows (apply tik! root "ls" "--edn" args))))

(def ^:private verifier-step
  {:kind :derived :steps [{:stage :planned :roles [:verifier] :vacant [] :anyone? false}]})

(def ^:private worker-step
  {:kind :derived :steps [{:stage :done :roles [:worker] :vacant [:worker] :anyone? false}]})

(deftest every-data-row-says-who-acts-next-and-what-blocks-it
  (let [{:keys [root id]} (store!)
        first-read (answers root)
        dep (get first-read "dep")
        open {"fresh" [verifier-step []]
              "planned" [worker-step []]
              "dep" dep}
        all (assoc open "settled" [{:kind :settled} []])]
    (is (= [(:fresh id)] (second dep)) "the upstream is not settled")
    (is (contains? #{:derived :nobody :declared} (:kind (first dep))))
    (testing "derived, then answered from the cache the first listing wrote"
      (is (= open first-read))
      (is (.isFile (io/file root ".derived-cache.json")))
      (is (= open (answers root))))
    (is (= all (answers root "--all")))
    (is (= all (answers root "--all" "--where" "not ~absent")))
    (testing "a selector that leaves the upstream out still names it"
      (is (= (select-keys open ["dep"]) (answers root "--where" "process=track"))))
    (testing "a warm record gives the same rows"
      (doseq [args [[] ["--where" "not ~absent"] ["--where" "process=track"]]
              :let [opts (cond-> {:edn true :all true} (seq args) (assoc :where (second args)))]]
        (is (= (apply tik! root "ls" "--edn" "--all" args)
               (binding [core/*root* (str root) dc/*warm* (dc/request-scope)]
                 (with-out-str (query/cmd-ls {:opts opts})))))))))

(deftest blocked-by-names-each-unsettled-upstream-with-and-without-a-selector
  (let [{:keys [root id]} (store!)
        real core/ticket-ctx
        depend! #(tik! root "set" (:dep id) (str "link.depends-on=" %) "--actor" "vera")
        ;; asked twice, with the upstream listed and left out
        blocked #(let [[a b] (for [args [[] ["--where" "process=track"]]] (second (get (apply answers root args) "dep")))]
                   (is (= a b))
                   a)]
    (testing "an upstream that cannot be read is not settled"
      (io/delete-file (io/file root ".derived-cache.json") true)
      (reset! core/cache-state {})
      (with-redefs [core/ticket-ctx (fn [s t & more]
                                      (if (= (str t) (:fresh id)) (throw (ex-info "unreadable" {})) (apply real s t more)))]
        (is (= [(:fresh id)] (blocked)))))
    (testing "it settles later, which writes nothing to the ticket that waits"
      (is (= [(:fresh id)] (blocked)))
      (tik! root "set" (:fresh id) "dropped=true" "--actor" "vera")
      (is (= [] (blocked))))
    (depend! (:planned id))
    (is (= [(:planned id)] (blocked)))
    (depend! (:settled id))
    (is (= [] (blocked)))
    (depend! "no-such-ticket")
    (is (= ["no-such-ticket"] (blocked)))))

(deftest acts-next-selects-by-role-or-member
  (let [{:keys [root]} (store!)
        titles #(set (keys (answers root "--where" %)))]
    (is (= #{"fresh"} (titles "acts-next=:verifier")))
    (is (= #{"fresh"} (titles "acts-next=vera")))
    (is (= #{"planned"} (titles "acts-next=:worker")) "a vacant role still selects")
    (is (= #{} (titles "acts-next=nobody")))
    (is (not (contains? (titles "not acts-next=:verifier") "fresh")))))

(defn- candidates
  "The titles of the `rows` a review by vera of [:plan] has to look at."
  [rows]
  (mapv (comp (into {} (map (juxt :id :title)) rows) :id)
        (waiting/candidates rows "vera" #{[:plan]} ["flow"])))

(defn- board-err
  "What `tik board` prints on stderr."
  [root]
  (let [err (java.io.StringWriter.)]
    (binding [*err* err]
      (with-out-str (query/cmd-board {:pos [(str (io/file root "board.html"))]})))
    (str err)))

(deftest a-ticket-whose-explain-fails-keeps-its-row
  (let [{:keys [root id]} (store!)
        boom (fn [& _] (throw (ex-info "boom" {})))
        unknown {:kind :unknown :error "boom"}]
    (binding [core/*root* (str root) dc/*warm* (dc/request-scope)]
      (let [rows (:rows (dc/warm-records (core/the-store) (core/now)))]
        (is (= ["fresh"] (candidates rows)))
        (is (= [] (candidates (map #(assoc % :blocks-error "boom") rows))) "no review is offered for it"))
      (is (= "" (board-err root))))
    (dc/clear!)
    ;; the rows the fixture's writes cached answer without explaining
    (io/delete-file (io/file root ".derived-cache.json") true)
    (reset! core/cache-state {})
    (with-redefs [explain/explain boom]
      (testing "a one-shot listing"
        (let [rows (into {} (map (juxt :title identity)) (read-rows (tik! root "ls" "--edn" "--all")))]
          (is (= [:open] (vec (:current (rows "fresh")))))
          (is (= unknown (:acts-next (rows "fresh"))))
          (is (= {:kind :settled} (:acts-next (rows "settled"))) "a settled ticket is never explained")))
      (testing "a warm record"
        (binding [core/*root* (str root) dc/*warm* (dc/request-scope)]
          (let [s (core/the-store)
                by-title (into {} (map (juxt :title identity)) (:rows (dc/warm-records s (core/now))))
                fresh (by-title "fresh")]
            (is (= #{:open} (set (:current fresh))))
            (is (nil? (:error fresh)))
            (is (= "boom" (dc/unexplained fresh)))
            (is (= unknown (:acts-next fresh)))
            (is (not (contains? fresh :contributions)))
            (let [{:keys [per-ticket errors]} (inspect/inbox-tickets s (core/now) false)]
              (is (some #(= (parse-uuid (:fresh id)) (:ticket %)) errors)
                  "the inbox names it instead of reading it as a ticket without work")
              (is (str/includes? (board-err root) (str "skipping " (subs (:fresh id) 0 8) ": boom")))
              (is (not-any? #(= "fresh" (:title %)) per-ticket)))))))
    (dc/clear!)
    (testing "the failed answer was not cached"
      (is (= verifier-step (first ((answers root) "fresh")))))))

(deftest a-cached-row-without-the-answer-is-a-miss
  (let [{:keys [root id]} (store!)
        older (vec (remove #{:acts-next} core/cache-row-keys))]
    (binding [core/*root* (str root)]
      (let [t (parse-uuid (:fresh id))]
        (is (= (set core/cache-row-keys)
               (set (keys (:row (core/compute-row (core/the-store) (core/now) t))))))
        (is (not= (core/event-ids-fingerprint t)
                  (with-redefs [core/cache-row-keys older] (core/event-ids-fingerprint t))))))))
