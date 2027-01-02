;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.warm-where-test
  "A server answers `ls --where` from its warm records, a one-shot
  command from every ticket's log. Both print the same rows in the same
  order for every selector, whatever the store holds and whenever the
  records were derived."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.credit :as credit]
            [tik.dag :as dag]
            [tik.delegation-fixture :as delegated]
            [tik.derivation-cache :as dc]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.next :as next-lens]
            [tik.query :as query]
            [tik.reduce :as red]
            [tik.select :as select]
            [tik.sign :as sign]
            [tik.stage :as stage]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.io File StringWriter)
           (java.nio.file Files)
           (java.time Instant)))

(use-fixtures :each (fn [f] (dc/clear!) (f) (dc/clear!)))

(def ^:private repo (System/getProperty "user.dir"))

;; ------------------------------------------------------------ comparing

(defn- listing
  "What `ls` with `opts` prints at instant `t`: {:out :err}, :err being
  its lines on stderr sorted, since how far a lazy pass has read decides
  their order; or {:refused err} when it ends the command."
  [t opts]
  (let [err (StringWriter.)]
    (with-redefs-fn {#'core/now (constantly t)}
      #(binding [*err* err
                 core/*exit-fn* (fn [_] (throw (ex-info "exit" {::exit true})))]
         (try (let [out (with-out-str (query/cmd-ls {:opts opts}))]
                {:out out :err (vec (sort (str/split-lines (str err))))})
              (catch clojure.lang.ExceptionInfo e
                (when-not (::exit (ex-data e)) (throw e))
                {:refused (str err)}))))))

(defn- warm-listing
  "`listing` as a server's request runs it."
  [t opts]
  (binding [dc/*warm* (dc/request-scope)] (listing t opts)))

(defn- renderings
  "The options of every way `ls` renders the selector `where`."
  [where]
  (for [shape [{:edn true} {:edn true :all true} {:long true :all true} {}]]
    (assoc shape :where where)))

(defn- disagreements
  "The renderings of `selectors` at `t` on which the warm answer is not the
  cold one, with both answers."
  [t selectors]
  (vec (for [where selectors
             opts (renderings where)
             :let [cold (listing t opts) warm (warm-listing t opts)]
             :when (not= cold warm)]
         {:opts opts :cold cold :warm warm})))

(defn- in-store [root f]
  (binding [core/*root* (str root)] (f (core/the-store))))

(defn- selected
  "The ids the EDN listing `where` with --all selects warm at `t`."
  [t where]
  (set (map :id (edn/read-string {:default (fn [_ v] v)}
                                 (:out (warm-listing t {:edn true :all true :where where}))))))

(defn- plus-s ^Instant [^Instant t s] (.plusSeconds t (long s)))

;; ------------------------------------------------------- generated stores

(def ^:private busy-process
  "Stages that wait on two roles, on time in both directions, on a fact
  and on a signature, and a sticky terminal one that settles."
  {:process/id :busy
   :process/version 1
   :process/guard-vocab 2
   :process/roles {:dev {:members ["ana"]} :boss {:members ["bob"]}}
   :process/facts {[:a] :any}
   :process/stages [{:stage/id :open :waits-on :dev}
                    {:stage/id :asked :after [:open] :waits-on :boss :guards [[:fact [:a]]]}
                    {:stage/id :aged :after [:open] :guards [[:elapsed-since :ticket/create "PT20M"]]}
                    {:stage/id :fresh :after [:open] :guards [[:attested-within :ci/green "PT10M"]]}
                    {:stage/id :ruled :after [:asked] :guards [[:signed-by :boss [:a]]]}
                    {:stage/id :done :after [:open] :stage/sticky? true :guards [[:fact [:done]]]}]})

(def ^:private poison-process
  "A definition whose guard no evaluation accepts, so no ticket of it derives."
  {:process/id :poison :process/version 1 :process/guard-vocab 1
   :process/stages [{:stage/id :a :guards []}
                    {:stage/id :b :after [:a] :guards [[:elapsed-since :ticket/create "garbage"]]}]})

(def ^:private base (Instant/parse "2026-07-08T10:00:00Z"))

(def ^:private paths [[:a] [:done] [:note] [:deep :ref] [:title] [:description] [:link :depends-on]])
(def ^:private actors ["ana" "bob" "cleo"])
(def ^:private hashes (mapv #(str "sha256-" (str/join (repeat 64 %))) ["a" "b"]))

(def ^:private gen-value
  (gen/elements ["Loud Words" "or" "note" :keyed :ana 7 true {:ref "Inner"} [:a "b"] "[:a]" ""]))

(def ^:private gen-op
  "One event after the create: what it says, who says it, on which path,
  when, whether it saw the events before it (else it is concurrent with
  them) and whether it is signed."
  (gen/hash-map :op (gen/frequency [[7 (gen/return :assert)] [1 (gen/return :retract)]
                                    [2 (gen/return :dispute)] [1 (gen/return :withdraw)]
                                    [2 (gen/return :attach)] [2 (gen/return :attest)]])
                :actor (gen/elements actors)
                :path (gen/elements paths)
                :value gen-value
                :hash (gen/elements (conj hashes nil))
                :at (gen/choose 0 2400)
                :aware? (gen/frequency [[3 (gen/return true)] [2 (gen/return false)]])
                :sign? (gen/frequency [[9 (gen/return true)] [1 (gen/return false)]])))

(def ^:private gen-ticket
  (gen/hash-map :process (gen/frequency [[6 (gen/return :busy)] [1 (gen/return :poison)] [1 (gen/return :registry)]])
                :pinned? (gen/frequency [[4 (gen/return true)] [1 (gen/return false)]])
                :title (gen/elements ["Loud Title" "note" "error" "x"])
                :sign? (gen/frequency [[9 (gen/return true)] [1 (gen/return false)]])
                :ops (gen/vector gen-op 0 6)))

(def ^:private gen-term
  "Every class of term tik.select knows, words no term knows, and `or`,
  which the grammar reads as a word to search."
  (gen/one-of
   [(gen/fmap #(str "stage=" %) (gen/elements [":open" "asked" ":aged" ":fresh" ":ruled" ":done" ":error" ":registry"]))
    (gen/fmap #(str "fact:" (str/join "." (map name %))) (gen/elements paths))
    (gen/fmap (fn [[p v]] (str "fact:" (str/join "." (map name p)) "=" v))
              (gen/tuple (gen/elements paths) (gen/elements ["note" ":keyed" "keyed" "7" "true" "or"])))
    (gen/fmap #(str "actor=" %) (gen/elements (conj actors "nobody")))
    (gen/fmap #(str "waits-on=" %) (gen/elements (into [":dev" ":boss" ":nobody"] actors)))
    (gen/fmap #(str "acts-next=" %) (gen/elements (into [":dev" ":boss" ":nobody"] actors)))
    (gen/fmap #(str "process=" %) (gen/elements ["busy" ":busy" "identity-registry" "poison"]))
    (gen/fmap #(str "derived-from=" %) (gen/elements hashes))
    (gen/elements ["disputed" "conflicted" "unsigned"])
    (gen/elements ["~loud" "~deep" "~[:note]" "~inner" "~\"or\"" "words" "or" "cannot" "derive" "~:keyed" "~"])
    (gen/frequency [[1 (gen/elements ["bogus=1" "waits-on=" "a:b"])]])]))

(def ^:private gen-where
  (gen/fmap (fn [ts] (str/join " " (for [[negated? joined? t] ts]
                                     (str (when joined? "and ") (when negated? "not ") t))))
            (gen/vector (gen/tuple gen/boolean gen/boolean gen-term) 1 3)))

(defn- append-op!
  "Append the event `op` describes to ticket `t` of `s`."
  [s t create-id {:keys [op actor path value hash at aware? sign?]}]
  (let [spec {:ticket t :actor actor :at (plus-s base at) :path path
              :parents (if aware? (dag/heads (store/events s t)) #{create-id})}
        e (case op
            :assert (event/assert-fact (assoc spec :value value))
            :retract (event/retract-fact (assoc spec :reason "gen"))
            :dispute (event/dispute-fact (assoc spec :reason "gen"))
            :withdraw (event/dispute-fact (assoc spec :reason "gen" :withdraw true))
            :attach (event/attach-artifact (assoc spec :path "repro/x" :hash (first hashes) :derived-from hash))
            :attest (event/add-attestation (-> spec (dissoc :path) (assoc :claim {:claim :ci/green}))))
        e (store/append! s e)]
    (when sign? (h/sign-event! s e))))

(defn- store-of!
  "A store holding `tickets`: {:root :tickets [[id create-id] …]}."
  [tickets]
  (let [root (h/temp-dir! "tik-warm-where")
        s (fstore/file-store (str root))
        registry (edn/read-string (slurp (io/file repo "processes" "identity-registry.edn")))
        procs {:busy busy-process :poison poison-process :registry registry}]
    (.mkdirs (io/file root "tickets"))
    (doseq [p (vals procs)
            :let [f (io/file root "processes" (str (name (:process/id p)) ".edn"))]]
      (io/make-parents f)
      (spit f (pr-str p)))
    {:root root
     :tickets
     (binding [core/*root* (str root)]
       (vec (for [{:keys [process pinned? title sign? ops]} tickets
                  :let [p (procs process)
                        t (random-uuid)
                        e (store/append! s (event/create-ticket
                                            {:ticket t :actor "ana" :at base :title title
                                             :process (:process/id p)
                                             :process-hash (when pinned? (core/archive-process! p))}))]]
              (do (when sign? (h/sign-event! s e))
                  (doseq [op ops] (append-op! s t (:event/id e) op))
                  [t (:event/id e)]))))}))

(defn- one-listing?
  "Whether `ls` without a selector prints one text at `t` derived, read
  back from the disk cache and warm, whose :acts-next is
  tik.next/acts-next for every ticket that derives."
  [s t]
  (let [opts {:edn true :all true}
        [text :as texts] (mapv :out [(listing t opts) (listing t opts) (warm-listing t opts)])]
    (and (apply = texts)
         (every? (fn [{:keys [id current acts-next]}]
                   (or (= [:error] (vec current))
                       (let [{:keys [process events roles]} (core/ticket-ctx s id)]
                         (= acts-next
                            (next-lens/acts-next process events t roles
                                                 (stage/effective-reached process events t roles)
                                                 (red/ticket-state events))))))
                 (edn/read-string {:default (fn [_ v] v)} text)))))

(defspec a_warm_where_prints_what_the_cold_where_prints 40
  (prop/for-all [tickets (gen/vector gen-ticket 1 5)
                 selectors (gen/vector gen-where 6)
                 primed (gen/choose 0 3000)
                 later (gen/choose 0 3000)
                 late-op gen-op
                 boss (gen/elements actors)]
    (let [{:keys [root tickets]} (store-of! tickets)
          at #(plus-s base %)]
      (in-store
       root
       (fn [s]
         (and (= [] (disagreements (at primed) selectors))
              (one-listing? s (at primed))
              (one-listing? s (at later))
              ;; records derived at `primed` answer, or do not, at `later`
              (= [] (disagreements (at later) selectors))
              (let [[t create-id] (first tickets)]
                (append-op! s t create-id late-op)
                (spit (io/file root "roles.edn") (pr-str {:boss {:members [boss]}}))
                (= [] (disagreements (at later) selectors)))))))))

;; ---------------------------------------------------------- fixed stores

(def ^:private term-classes
  "A selector per class of term, with what no fixture store may lack."
  ["stage=:received" "stage=:open" "fact:severity" "fact:severity=high" "actor=seb" "waits-on=seb"
   "waits-on=:dev" "acts-next=:maintainer" "acts-next=seb" "process=support-request" "disputed" "conflicted" "unsigned"
   (str "derived-from=" (first hashes)) "~severity" "severity"
   "fact:severity and not disputed" ""])

(defn- every-way [selectors]
  (into (vec selectors) (map #(str "not " %)) (remove str/blank? selectors)))

(deftest a-warm-where-agrees-on-every-fixture-store
  (doseq [^File d (into [(io/file repo)]
                        (filter #(.isDirectory (io/file ^File % "tickets"))
                                (.listFiles (io/file repo "corpus"))))]
    (testing (str d)
      (in-store (h/credited-copy! d)
                (fn [_] (is (= [] (disagreements (core/now) (every-way term-classes)))))))))

(defn- role-lists
  "Per role of `roles`, the ids `ls --where waits-on=:ROLE` lists, asked of
  `list-with` (`listing` or `warm-listing`) one role at a time."
  [list-with t roles]
  (into {} (for [r roles]
             [r (mapv :id (edn/read-string {:default (fn [_ v] v)}
                                           (:out (list-with t {:edn true :where (str "waits-on=" r)}))))])))

(defn- roles-of-one-listing
  "The same map, read off the :waits-on of a single `ls` without a selector."
  [list-with t roles]
  (let [rows (edn/read-string {:default (fn [_ v] v)} (:out (list-with t {:edn true})))]
    (into {} (for [r roles] [r (vec (keep #(when (some #{r} (:waits-on %)) (:id %)) rows))]))))

(defspec one_listing_replaces_the_list_of_every_role 30
  (prop/for-all [tickets (gen/vector gen-ticket 1 6)
                 secs (gen/choose 0 3000)]
    (let [{:keys [root]} (store-of! tickets)
          roles [:dev :boss :nobody]
          t (plus-s base secs)]
      (in-store
       root
       (fn [_]
         (let [per-role (role-lists listing t roles)]
           (and (= per-role (role-lists warm-listing t roles))
                ;; derived, then from the disk cache the first one wrote
                (= per-role (roles-of-one-listing listing t roles))
                (= per-role (roles-of-one-listing listing t roles))
                (= per-role (roles-of-one-listing warm-listing t roles)))))))))

(deftest warm-records-carry-every-field-a-selector-reads
  (let [fields (conj (disj dc/selector-only-keys :lens :trail :dispatch) :current :facts :process)]
    (in-store
     (h/credited-copy! repo)
     (fn [s]
       (let [t (core/now)
             rows (remove :error (:rows (dc/records s t)))]
         (is (< 100 (count rows)))
         (doseq [{:keys [id] :as row} rows
                 :let [cold (query/selector-row t (assoc (core/ticket-ctx s id) :id id :store s))]]
           (is (= (update (select-keys cold fields) :current set) (select-keys row fields)) (str id))))))))

(defn- marked-store!
  "A store in which each state only some selectors see is held by a ticket
  of its own: {:root :id {kind ticket-id}}."
  []
  (let [op (fn [& kvs] (merge {:op :assert :actor "ana" :path [:note] :value "v" :at 60 :aware? true :sign? true}
                              (apply hash-map kvs)))
        spec (fn [& ops] {:process :busy :pinned? true :title "plain" :sign? true :ops ops})
        kinds {:plain (spec)
               :disputed (spec (op) (op :op :dispute :actor "bob" :at 90))
               :conflicted (spec (op) (op :value "w" :actor "bob" :at 61 :aware? false))
               :derived (spec (op :op :attach :hash (second hashes)))
               :asked (spec (op :path [:a]))
               :settled (spec (op :path [:done]))
               :fresh (spec (op :op :attest))
               :path-word (spec (op :path [:deep :ref] :value 1))
               :registry (assoc (spec) :process :registry)}
        {:keys [root tickets]} (store-of! (vals kinds))]
    {:root root :id (zipmap (keys kinds) (map first tickets))}))

(deftest every-class-of-term-selects-its-tickets-warm
  (let [{:keys [root id]} (marked-store!)
        picks {"disputed" [:disputed]
               "conflicted" [:conflicted]
               (str "derived-from=" (second hashes)) [:derived]
               "waits-on=:boss" [:asked]
               "waits-on=bob" [:asked]
               "acts-next=:boss" [:asked]
               "acts-next=bob" [:asked]
               "actor=bob" [:disputed :conflicted]
               "stage=:done" [:settled]
               "stage=:fresh" [:fresh]
               "~deep" [:path-word]
               "ref" [:path-word]
               "process=identity-registry" [:registry]
               "process=busy and not waits-on=:dev" [:asked :settled :fresh]}
        t (plus-s base 300)]
    (in-store
     root
     (fn [_]
       (doseq [[where kinds] picks]
         (is (= (set (map id kinds)) (selected t where)) where))
       (is (= [] (disagreements t (every-way (keys picks)))))
       (testing "once time has moved the stages, the records derived before do not answer"
         (let [t (plus-s base 1500)]
           (is (= #{} (selected t "stage=:fresh")))
           (is (contains? (selected t "stage=:aged") (id :plain)))
           (is (= [] (disagreements t (every-way (keys picks)))))))))))

(deftest a-ticket-whose-record-fails-is-answered-as-the-cold-listing-answers-it
  (let [{:keys [root id]} (marked-store!)
        real @#'dc/derive-record
        t (plus-s base 300)
        selectors (every-way ["process=busy" "stage=:error" "cannot" "disputed"])]
    (in-store
     root
     (fn [_]
       (testing "a failure outside what a selector reads costs no match"
         (with-redefs-fn {#'dc/derive-record (fn [s t tid opts]
                                               (if (= tid (id :disputed))
                                                 (throw (RuntimeException. "the record alone"))
                                                 (real s t tid opts)))}
           #(do (is (= #{(id :disputed)} (selected t "disputed")))
                (is (= [] (disagreements t selectors))))))
       (testing "a ticket no path derives is skipped and named, whatever raised"
         (dc/clear!)
         (with-redefs-fn {#'core/ticket-ctx (let [ctx core/ticket-ctx]
                                              (fn [s tid & more]
                                                (if (= tid (id :disputed))
                                                  (throw (RuntimeException. "unreadable"))
                                                  (apply ctx s tid more))))}
           #(let [{:keys [out err]} (warm-listing t {:edn true :all true :where "process=busy"})]
              (is (some (fn [l] (str/includes? l "unreadable")) err))
              (is (not (str/includes? out (str (id :disputed)))))
              (is (str/includes? out (str (id :plain)))))))))))

(deftest a-poisoned-ticket-is-named-and-never-selected
  (let [spec {:pinned? true :title "t" :sign? true :ops []}
        {:keys [root tickets]} (store-of! [(assoc spec :process :busy) (assoc spec :process :poison)])
        healthy (ffirst tickets)]
    (in-store
     root
     (fn [_]
       (doseq [[where picked] {"stage=:error" #{} "cannot" #{} "not stage=:done" #{healthy}}]
         (is (= picked (selected base where)) where)
         (is (some #(str/starts-with? % "skipping ") (:err (warm-listing base {:edn true :where where})))))
       (is (= [] (disagreements base (every-way ["stage=:error" "cannot" "stage=:done"]))))
       (is (str/includes? (:out (warm-listing base {})) "error")
           "the listing without a selector still shows it")))))

(deftest an-anchored-event-without-a-signature-is-unsigned-warm
  (let [root (h/temp-dir! "tik-warm-unsigned")
        run (fn [actor key & args]
              (let [r (h/with-cli-root root #(cli/run-argv (into (vec args) ["--actor" actor "--key" key])))]
                (is (zero? (:exit r)) (str args (:out r) (:err r)))
                (:out r)))
        seb (:file (h/composite-key! "seb"))
        ssh-key (str (io/file (h/temp-dir! "tik-warm-ssh") "seb"))
        pub (h/keygen! ssh-key)]
    (io/make-parents (io/file root "processes" "x"))
    (spit (io/file root "processes" "busy.edn") (pr-str busy-process))
    (h/grant-composite! root "seb" "seb")
    (spit (io/file root "actors")
          (str (h/composite-actors-line "witness" "witness" ["tik-anchor" "tik-witness"]) "\n"
               (sign/allowed-signers-line "seb" pub) "\n")
          :append true)
    (h/signs-no-definitions! root)
    (let [[id _] (repeatedly 2 #(str/trim (first (str/split-lines (run "seb" seb "new" "busy" "--title" "t")))))
          dir (h/events-dir root id)
          s (fstore/file-store (str root))
          create (:event/id (first (store/events s (parse-uuid id))))
          sig (sign/sign-bytes ssh-key (Files/readAllBytes (.toPath (io/file dir (str create ".edn")))))
          sidecar (io/file dir (str create ".sig." (sign/signature-fingerprint sig)))]
      (io/copy sig sidecar)
      (doseq [^File f (.listFiles (io/file dir)) :when (str/includes? (.getName f) ".csig.")]
        (io/delete-file f))
      (run "seb" (:file (h/composite-key! "witness")) "migrate" "composite" "--edn")
      (in-store
       root
       (fn [_]
         (let [t (core/now)]
           (is (= #{} (selected t "unsigned")) "its classical signature still counts")
           (io/delete-file sidecar)
           (is (= #{(parse-uuid id)} (selected t "unsigned")) "a lost sidecar is a new input")
           (is (= [] (disagreements t (every-way ["unsigned" "process=busy"]))))))))))

(deftest a-store-with-a-registry-answers-what-a-fresh-reader-derives
  (let [fx (delegated/fixture)
        {:keys [root ticket registry]} fx
        selectors (every-way ["process=identity-registry" "fact:review.verdict" "~approved" "actor=seb"])
        agree! (fn [why]
                 (in-store root
                           (fn [_]
                             ;; a one-shot command reads the registry afresh
                             (credit/forget!)
                             (is (= [] (disagreements (core/now) selectors)) why)
                             (is (= #{registry} (selected (core/now) "process=identity-registry"))))))]
    (agree! "before a delegation")
    (delegated/delegate! fx (:seb fx))
    (delegated/verdict! fx)
    (agree! "with a delegated verdict in the log")
    (h/delete-tree! (io/file root "tickets" (str ticket)))
    (agree! "after a ticket left")))

(deftest a-warm-where-reads-no-unchanged-ticket
  (let [{:keys [root]} (marked-store!)
        t (plus-s base 300)
        calls (atom 0)
        counted (fn [f] (fn [& args] (swap! calls inc) (apply f args)))]
    (in-store
     root
     (fn [s]
       (dc/records s t)
       (with-redefs-fn {#'dc/derive-record (counted @#'dc/derive-record)
                        #'core/ticket-ctx (counted core/ticket-ctx)
                        #'stage/evolve (counted stage/evolve)}
         #(doseq [where (every-way term-classes)]
            (warm-listing t {:edn true :all true :where where})))
       (is (zero? @calls))))))

(deftest a-bad-selector-is-refused-before-any-ticket-is-read
  (let [{:keys [root]} (marked-store!)]
    (in-store
     root
     (fn [_]
       (with-redefs [dc/warm-records (fn [& _] (throw (ex-info "read" {})))]
         (doseq [where ["bogus=1" "stage=:open not" true]]
           (is (:refused (warm-listing base {:edn true :where where})) (pr-str where))))
       (is (thrown? clojure.lang.ExceptionInfo (select/compile "bogus=1")))))))
