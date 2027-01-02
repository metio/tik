;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-cli-test
  "The role register in a store: the commands that write it, the one place
  roles come from, and what the register's own events count for."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.api :as api]
            [tik.canonical :as canonical]
            [tik.credit :as credit]
            [tik.dag :as dag]
            [tik.delegation :as delegation]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.harness :as h]
            [tik.register :as register]
            [tik.register-fixture :as rf]
            [tik.role-source :as membership]
            [tik.sign :as sign]
            [tik.sk-fixture :as sk]
            [tik.store-registry :as registry]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store])
  (:import (java.time Instant)))

(def ^:private repo (System/getProperty "user.dir"))

(defn- text [{:keys [out err]}] (str out err))

(defn- resolved
  "The role source of the fixture store `fx` now, read afresh."
  [{:keys [root]} & [opts]]
  (reset! membership/answers {})
  (membership/resolve (fstore/file-store root) (merge {:root root :cache? false} opts)))

(defn- members [fx role] (get-in (resolved fx) [:register :roles role :members]))

(defn- new-ticket! [fx]
  (str/trim (:out (rf/as-claude fx "new" "work" "--title" "a task"))))

(defn- reached [fx id & more]
  (set (:reached (edn/read-string (:out (apply rf/tik fx "status" id "--edn" more))))))

(defn- events [{:keys [root ticket]}] (store/events (fstore/file-store root) ticket))

(defn- refusal-reason [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

;; ------------------------------------------------------------ init

(deftest init-imports-roles-edn-and-takes-the-register-into-use
  (let [fx (rf/registered!)
        {:keys [source notes register credits]} (resolved fx)
        roots (vec (sort (map rf/fingerprint (:keys fx))))]
    (is (= :register source))
    (is (= [{:note :register/unpinned}] notes))
    (is (= (:ticket fx) (register/register-id roots)) "the id follows from the roots")
    (is (= roots (:roots register)))
    (is (= {"seb" roots} (:humans register)))
    (is (= {:maintainer {:members ["seb"]} :supervisor {:members ["claude" "seb"]} :worker {:members ["claude"]}}
           (into {} (:roles register))))
    (is (= (set (map :event/id (events fx))) (:credited @credits)) "the create event counts too")
    (is (not (.exists (io/file (:root fx) "roles.edn"))))
    (is (= roots (get-in (edn/read-string (slurp (:registry fx))) [:stores :work :register-root])))
    (testing "the create event and the genesis carry two signatures and two touches each"
      (let [names (store/sidecar-names (fstore/file-store (:root fx)) (:ticket fx))]
        (doseq [e (take 2 (sort-by :event/at (events fx)))]
          (is (= {"csig" 2 "sig" 2}
                 (frequencies (keep #(second (re-matches (re-pattern (str (:event/id e) "\\.(csig|sig)\\..*")) %)) names)))))))
    (testing "every lens reads it"
      (is (str/includes? (:out (rf/tik fx "roles")) (str "roles come from the role register " (:ticket fx))))
      (is (zero? (:exit (rf/tik fx "status" (str (:ticket fx)))))))))

(deftest init-refuses-what-the-register-would-drop
  (let [open (assoc-in rf/definition [:process/roles :worker] {:members []})
        fx (rf/store! {:definition open})
        before (slurp (io/file (:root fx) "roles.edn"))]
    (doseq [dry? [true false]]
      (let [r (apply rf/tik fx (cond-> (rf/init-args fx) dry? (conj "--dry-run")))]
        (is (= 1 (:exit r)))
        (is (str/includes? (text r) "role worker: claude would never count") (text r))
        (is (not (str/includes? (text r) "role supervisor: claude would")) "a role open to anyone keeps its agents")))
    (is (empty? (store/ticket-ids (fstore/file-store (:root fx)))))
    (is (= before (slurp (io/file (:root fx) "roles.edn"))))
    (is (not (.exists (membership/pointer-file (:root fx)))))))

(deftest init-dry-run-names-the-ticket-init-mints
  (let [fx (rf/store!)
        dry #(edn/read-string (:out (apply rf/tik fx (conj (rf/init-args fx) "--dry-run" "--edn"))))
        plan (dry)]
    (is (= plan (dry)))
    (is (empty? (store/ticket-ids (fstore/file-store (:root fx)))))
    (is (zero? (:exit (apply rf/tik fx (rf/init-args fx)))))
    (is (= (:ticket plan) (str (membership/pointed-id (:root fx)))))))

(deftest init-completes-a-run-that-stopped-half-way
  (let [fx (rf/registered!)
        dir (io/file (:root fx) "tickets" (str (:ticket fx)) "events")
        ordered (sort-by :event/at (events fx))
        genesis (:event/id (second ordered))]
    (doseq [e (drop 2 ordered), ^java.io.File f (.listFiles dir) :when (str/starts-with? (.getName f) (:event/id e))]
      (io/delete-file f))
    (doseq [^java.io.File f (.listFiles dir) :when (re-find (re-pattern (str genesis "\\.sig\\.")) (.getName f))]
      (io/delete-file f))
    (io/delete-file (membership/pointer-file (:root fx)))
    (spit (io/file (:root fx) "roles.edn") (pr-str rf/bindings))
    (spit (:registry fx) (pr-str {:stores {:work {:root (:root fx) :org "metio" :actor "seb"}}}))
    (let [r (apply rf/tik fx (rf/init-args fx))]
      (is (zero? (:exit r)) (text r)))
    (is (= ["claude"] (members fx :worker)))
    (is (= (count ordered) (count (events fx))) "no event is written twice")
    (let [r (apply rf/tik fx (rf/init-args fx))]
      (is (zero? (:exit r)) (text r))
      (is (= (count ordered) (count (events fx))) "a run with nothing left to do adds nothing"))))

(deftest init-changes-nothing-an-authority-signed
  (testing "the humans a first run declared"
    (let [fx (rf/store!)
          alice (str "alice=" (rf/fingerprint (:claude fx)))
          with-alice (into (rf/init-args fx) ["--human" alice])
          _ (is (zero? (:exit (apply rf/tik fx with-alice))))
          fx (assoc fx :ticket (membership/pointed-id (:root fx)))
          n (count (events fx))
          r (apply rf/tik fx (rf/init-args fx))]
      (is (= 1 (:exit r)))
      (is (str/includes? (text r) "it declares the humans alice, seb") (text r))
      (is (= #{"alice" "seb"} (set (keys (get-in (resolved fx) [:register :humans])))))
      (is (zero? (:exit (apply rf/tik fx with-alice))) "the same flags have nothing left to do")
      (is (= n (count (events fx))))))
  (testing "a role edited since, beside an old roles.edn"
    (let [fx (rf/registered!)
          roles (io/file (:root fx) "roles.edn")]
      (is (zero? (:exit (rf/tik fx "roles" "remove" "supervisor" "claude" "--touch-key" (first (:touch fx))))))
      (spit roles (pr-str rf/bindings))
      (let [n (count (events fx))]
        (doseq [dry? [true false]
                :let [r (apply rf/tik fx (cond-> (rf/init-args fx) dry? (conj "--dry-run")))]]
          (is (= 1 (:exit r)))
          (is (str/includes? (text r) "role supervisor holds seb, and roles.edn says claude, seb") (text r)))
        (is (= ["seb"] (members fx :supervisor)))
        (is (= n (count (events fx))))
        (is (.exists roles)))))
  (testing "the threshold, and the keys in another order"
    (let [{[k1 k2] :keys [t1 t2] :touch :as fx} (rf/registered!)
          n (count (events fx))
          r (apply rf/tik fx (into (rf/init-args fx) ["--threshold" "2"]))]
      (is (= 1 (:exit r)))
      (is (str/includes? (text r) "its threshold") (text r))
      (is (zero? (:exit (rf/tik fx "register" "init" "--key" k2 "--touch-key" t2 "--key" k1 "--touch-key" t1))))
      (is (= n (count (events fx)))))))

(deftest init-refuses-while-the-host-pins-another-register
  (let [{[_ k2] :keys [_ t2] :touch :as fx} (rf/registered!)
        pinned (slurp (:registry fx))]
    (io/delete-file (membership/pointer-file (:root fx)))
    (doseq [more [["--dry-run"] []]
            :let [r (apply rf/tik fx "register" "init" "--key" k2 "--touch-key" t2 more)]]
      (is (= 1 (:exit r)))
      (is (str/includes? (text r) (str "this host pins the role register " (:ticket fx))) (text r)))
    (is (= pinned (slurp (:registry fx))))
    (is (= [(:ticket fx)] (store/ticket-ids (fstore/file-store (:root fx)))))
    (is (not (.exists (membership/pointer-file (:root fx)))))
    (is (zero? (:exit (apply rf/tik fx (rf/init-args fx)))) "the pinned register's keys restore the pointer")
    (is (= (:ticket fx) (membership/pointed-id (:root fx))))))

(deftest init-refuses-keys-actors-does-not-register
  (let [fx (rf/store!)]
    (spit (io/file (:root fx) "actors") (str (h/composite-actors-line "seb" "root-1") "\n"))
    (let [r (apply rf/tik fx (rf/init-args fx))]
      (is (= 1 (:exit r)))
      (is (str/includes? (text r) "actors registers these keys not for seb") (text r))
      (is (empty? (store/ticket-ids (fstore/file-store (:root fx))))))))

;; ------------------------------------------------------------ roles add and remove

(deftest role-edits-take-effect-on-open-tickets
  (let [fx (rf/registered!)
        id (new-ticket! fx)
        t (first (:touch fx))]
    (is (zero? (:exit (rf/as-claude fx "set" id "done=true"))))
    (is (contains? (reached fx id) :done))
    (is (zero? (:exit (rf/tik fx "ls"))) "a cached row was written")
    (is (= "ok" (str/trim (:out (rf/tik fx "roles" "remove" "worker" "claude" "--touch-key" t)))))
    (is (not (contains? (reached fx id) :done)))
    (is (= [] (members fx :worker)))
    (let [row #(some (fn [r] (when (= id (str (:id r))) r))
                     (edn/read-string {:default (fn [_ v] v)} (:out (rf/tik fx "ls" "--all" "--edn"))))]
      (is (not-any? #{:done} (:current (row))) "the cached row does not outlive the edit")
      (is (zero? (:exit (rf/tik fx "roles" "add" "worker" "claude" "--touch-key" t))))
      (is (some #{:done} (:current (row)))))))

(deftest role-edits-are-refused-before-anything-is-written
  (let [fx (rf/registered!)
        n (count (events fx))
        [t1 t2] (:touch fx)]
    (doseq [[why pattern r]
            [["no touch" #"asks seb for a touch" (rf/tik fx "roles" "add" "supervisor" "ana")]
             ["another touch key" #"is not the security key" (rf/tik fx "roles" "add" "supervisor" "ana" "--touch-key" t2)]
             ["no authority" #"is no authority's key for claude" (rf/as-claude fx "roles" "add" "supervisor" "ana" "--touch-key" t1)]
             ["an agent among humans" #"does not declare claude human" (rf/tik fx "roles" "add" "maintainer" "claude" "--touch-key" t1)]
             ["a role of no declared kind" #"no definition declares whom gatekeeper admits"
              (rf/tik fx "roles" "add" "gatekeeper" "claude" "--touch-key" t1)]
             ["an unknown role" #"does not name gatekeeper" (rf/tik fx "roles" "remove" "gatekeeper" "seb" "--touch-key" t1)]]]
      (testing why
        (is (= 1 (:exit r)))
        (is (re-find pattern (text r)) (text r))))
    (testing "no key"
      (let [r (with-redefs [registry/path (constantly (str (:registry fx)))]
                (h/run-tik! {:root (:root fx) :actor "seb" :env {"TIK_KEY" ""}} "roles" "add" "supervisor" "ana"))]
        (is (re-find #"pass --key or set TIK_KEY" (text r)) (text r))))
    (is (= n (count (events fx))))))

(deftest role-edits-are-refused-while-roles-edn-governs
  (let [fx (rf/store!)
        r (rf/tik fx "roles" "add" "supervisor" "ana")]
    (is (= 1 (:exit r)))
    (is (str/includes? (text r) "tik register init"))
    (is (= rf/bindings (edn/read-string (slurp (io/file (:root fx) "roles.edn")))))))

;; ------------------------------------------------------------ what counts

(defn- edit
  "An edit of the register of `fx` by `seb` that empties :worker."
  [{:keys [ticket] :as fx}]
  (event/assert-fact {:ticket ticket :actor "seb" :at (.plusSeconds (Instant/now) -1)
                      :parents (dag/heads (events fx))
                      :path (register/role-path :worker) :value []}))

(defn- put!
  "Store `e` with the signatures `sidecars`, without the admission gate."
  [{:keys [root ticket]} e sidecars]
  (let [s (fstore/file-store root)]
    (store/append! s e)
    (doseq [{:keys [name signature]} sidecars] (store/put-sidecar! s ticket name signature))
    e))

(defn- bytes-of [{:keys [root ticket]} e] (store/event-bytes (fstore/file-store root) ticket (:event/id e)))

(defn- judged [{:keys [root ticket] :as fx} registry-events]
  (let [s (fstore/file-store root)]
    (credit/judge (credit/context s root {:registry-events (constantly registry-events) :cache? false
                                          :register #(resolved fx)})
                  s ticket (events fx))))

(deftest an-actors-line-makes-no-authority
  (let [fx (rf/registered!)
        k (h/composite-key! "intruder")
        e (edit fx)]
    (h/grant-composite! (:root fx) "seb" "intruder")
    (put! fx e [(event-signature/signed (:file k) (:event/id e) (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8"))])
    (is (= ["claude"] (members fx :worker)))
    (let [{:keys [credited uncredited]} (judged fx [])]
      (is (not-any? #(= (:event/id e) (:event/id %)) credited))
      (is (= [:register/bad-signature] (map :reason uncredited))))
    (is (str/includes? (:out (rf/tik fx "status" (str (:ticket fx)))) "carries no signature by a key the role register names"))))

(deftest an-edit-without-its-touch-counts-for-nothing
  (let [fx (rf/registered!)
        e (edit fx)
        bytes (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8")
        composite (event-signature/signed (first (:keys fx)) (:event/id e) bytes)
        sk-signer (get @rf/signers (first (:touch fx)))
        sidecar (fn [flags] (let [sig (.getBytes ^String (sk/sign sk-signer "tik-event" bytes :flags flags) "UTF-8")]
                              {:name (str (:event/id e) ".sig." (sign/signature-fingerprint sig)) :signature sig}))]
    (put! fx e [composite (sidecar 0)])
    (is (some? (bytes-of fx e)))
    (is (= ["claude"] (members fx :worker)))
    (is (= [:register/untouched] (map :reason (:uncredited (judged fx [])))))
    (let [f (io/file (:root fx) "tickets" (str (:ticket fx)) "events" (:name (sidecar 0)))]
      (io/delete-file f)
      (put! fx e [(sidecar sk/flag-user-present)]))
    (is (= [] (members fx :worker)) "the same edit counts with the touch")))

(deftest no-edit-is-made-on-one-dated-ahead-of-the-clock
  (let [fx (rf/registered!)
        [k] (:keys fx)
        [t] (:touch fx)
        later (.plusSeconds (Instant/now) 600)
        ahead (event/assert-fact {:ticket (:ticket fx) :actor "seb" :at later :parents (dag/heads (events fx))
                                  :path (register/role-path :worker) :value ["claude"]})
        bytes (.getBytes ^String (canonical/emit (dissoc ahead :event/id)) "UTF-8")]
    (put! fx ahead [(event-signature/signed k (:event/id ahead) bytes)
                    (rf/touch-sidecar t (:event/id ahead) bytes)])
    (let [n (count (events fx))]
      (doseq [args [["roles" "remove" "supervisor" "claude" "--touch-key" t]
                    ["roles" "add" "supervisor" "claude" "--touch-key" t]
                    (rf/init-args fx)]
              :let [r (apply rf/tik fx args)]]
        (is (= 1 (:exit r)))
        (is (str/includes? (text r) (str "would not be in force before " (:event/at ahead))) (text r)))
      (is (= n (count (events fx)))))
    (let [child (event/assert-fact {:ticket (:ticket fx) :actor "seb" :at (Instant/now) :parents [(:event/id ahead)]
                                    :path (register/role-path :supervisor) :value ["seb"]})
          evs (conj (events fx) child)]
      (is (= [[(:event/id ahead) (:event/at ahead)] [(:event/id child) (:event/at ahead)]]
             (map (juxt :event :from) (register/not-yet evs (Instant/now))))
          "an edit waits for the one it builds on")
      (is (= [] (register/not-yet evs (:event/at ahead)))))
    (let [r (rf/tik fx "verify")]
      (is (zero? (:exit r)) (text r))
      (is (str/includes? (text r) (str "role register edit " (:event/id ahead) " by seb")))
      (is (str/includes? (text r) "is not in force before")))))

(deftest a-delegation-credits-no-register-edit
  (let [fx (rf/registered!)
        e (put! fx (edit fx) [])
        digest (delegation/digest (bytes-of fx e))
        manifests {digest [{:trusted? true :form :manifest :actor "seb" :events #{digest}}]}
        s (fstore/file-store (:root fx))
        ctx (assoc (credit/context s (:root fx) {:registry-events (constantly []) :cache? false
                                                 :register #(resolved fx)})
                   :trust (delay {:delegations [] :manifests manifests :bound-at (constantly {})}))]
    (is (= [:register/bad-signature] (map :reason (:uncredited (credit/judge ctx s (:ticket fx) (events fx))))))))

(deftest a-register-not-in-use-credits-nothing
  (let [fx (rf/registered!)]
    (io/delete-file (membership/pointer-file (:root fx)))
    (is (= :none (:source (resolved fx))))
    (is (= #{:register/not-the-register} (set (map :reason (:uncredited (judged fx []))))))))

;; ------------------------------------------------------------ the states

(deftest each-source-follows-from-its-condition-alone
  (let [fx (rf/registered!)
        roots (vec (sort (map rf/fingerprint (:keys fx))))
        pointer (membership/pointer-file (:root fx))
        pointed (slurp pointer)
        roles (io/file (:root fx) "roles.edn")
        other [(str/join (repeat 64 "a"))]]
    (testing "the pointer, the pin and both"
      (doseq [pin [nil roots]] (is (= :register (:source (resolved fx {:pin pin})))))
      (is (= [] (:notes (resolved fx {:pin roots})))))
    (testing "roles.edn beside a register is ignored with a note"
      (spit roles (pr-str {:worker {:members ["mallory"]}}))
      (let [r (resolved fx {:pin roots})]
        (is (= [{:note :roles/file-ignored}] (:notes r)))
        (is (= ["claude"] (get-in (membership/bindings r) [:worker :members])))))
    (io/delete-file pointer)
    (testing "the pin alone finds it"
      (is (= :register (:source (resolved fx {:pin roots})))))
    (testing "a register neither names changes nothing"
      (is (= :file (:source (resolved fx))))
      (is (= [{:note :roles/unsigned-file}] (:notes (resolved fx))))
      (io/delete-file roles)
      (is (= :none (:source (resolved fx)))))
    (testing "what is refused"
      (is (= :register/missing (refusal-reason #(resolved fx {:pin other}))))
      (spit pointer pointed)
      (is (= :register/pin-mismatch (refusal-reason #(resolved fx {:pin other}))))
      (spit pointer (str (random-uuid) "\n"))
      (is (= :register/missing (refusal-reason #(resolved fx))))
      (spit pointer "not a ticket\n")
      (is (= :register/malformed-pointer (refusal-reason #(resolved fx))))
      (is (= :tik.api/malformed-roles
             (try (api/derive (api/open-store (:root fx)) (:ticket fx)) nil
                  (catch clojure.lang.ExceptionInfo e (:type (ex-data e))))))
      (let [r (rf/tik fx "ls")]
        (is (= 1 (:exit r)))
        (is (str/includes? (text r) "malformed"))))
    (testing "a register whose genesis lost a signature"
      (spit pointer pointed)
      (let [genesis (:event/id (second (sort-by :event/at (events fx))))
            dir (io/file (:root fx) "tickets" (str (:ticket fx)) "events")]
        (doseq [^java.io.File f (.listFiles dir) :when (str/starts-with? (.getName f) (str genesis ".csig."))] (io/delete-file f)))
      (is (= :register/unrooted (refusal-reason #(resolved fx)))))))

(deftest the-token-follows-edits-sidecars-and-the-file
  (let [fx (rf/registered!)
        token #(do (reset! membership/answers {}) (membership/token (fstore/file-store (:root fx)) {:root (:root fx)}))
        t0 (token)
        e (edit fx)
        bytes (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8")]
    (is (= t0 (token)))
    (put! fx e [])
    (let [t1 (token)]
      (is (not= t0 t1) "an edit arrived")
      (put! fx e [(event-signature/signed (first (:keys fx)) (:event/id e) bytes)])
      (is (not= t1 (token)) "a signature arrived"))
    (io/delete-file (membership/pointer-file (:root fx)))
    (let [none (token)]
      (spit (io/file (:root fx) "roles.edn") "{}")
      (is (not= none (token))))))

(deftest membership-is-read-as-it-stood-at-the-instant
  (let [fx (rf/registered!)
        id (new-ticket! fx)
        _ (rf/as-claude fx "set" id "done=true")
        _ (Thread/sleep 20)
        before (str (Instant/now))
        _ (Thread/sleep 20)]
    (is (zero? (:exit (rf/tik fx "roles" "remove" "worker" "claude" "--touch-key" (first (:touch fx))))))
    (is (contains? (reached fx id "--at" before) :done))
    (is (not (contains? (reached fx id) :done)))
    (let [api-store (api/open-store (:root fx))]
      (is (some #{:done} (:reached (api/derive api-store id {:at (Instant/parse before)}))))
      (is (not-any? #{:done} (:reached (api/derive api-store id)))))))

(deftest a-human-role-never-counts-an-agent
  (let [fx (rf/registered!)
        ;; an authority may sign an agent into the role; no derivation reads it
        source (assoc-in (resolved fx) [:register :roles :maintainer :members] ["claude" "seb"])]
    (is (= ["seb"] (get-in (membership/roles-for source (:process/roles rf/definition)) [:maintainer :members])))))

(deftest pin-records-the-roots-once-they-match
  (let [fx (rf/registered!)
        unpinned {:stores {:work {:root (:root fx) :org "metio" :actor "seb"}}}
        pinned #(get-in (edn/read-string (slurp (:registry fx))) [:stores :work :register-root])
        roots (vec (sort (map rf/fingerprint (:keys fx))))]
    (spit (:registry fx) (pr-str unpinned))
    (is (= 1 (:exit (rf/tik fx "register" "pin" "--root" (str/join (repeat 64 "a"))))))
    (is (nil? (pinned)))
    (is (zero? (:exit (rf/tik fx "register" "pin"))))
    (is (= roots (pinned)))
    (testing "and a store that shows another register is refused"
      (spit (:registry fx) (pr-str (assoc-in unpinned [:stores :work :register-root] [(str/join (repeat 64 "a"))])))
      (let [r (rf/tik fx "ls")]
        (is (= 1 (:exit r)))
        (is (str/includes? (text r) "the roots you pinned belong to"))))))

(deftest lint-names-roles-whose-kind-definitions-disagree-on
  (let [fx (rf/store!)]
    (spit (io/file (:root fx) "processes" "other.edn")
          (pr-str (-> rf/definition (assoc :process/id :other) (assoc-in [:process/roles :worker :admits] :humans))))
    (is (str/includes? (:out (rf/tik fx "lint")) "role worker is declared :admits :agents by :work and :admits :humans by :other"))))

;; ------------------------------------------------------------ one reader

(deftest roles-edn-is-read-in-one-place
  (let [allowed #{"cli/tik/role_source.clj" "cli/tik/bundle.clj" "cli/tik/audit.clj" "src/tik/store/protocol.cljc"}
        readers (for [dir ["cli" "src"]
                      ^java.io.File f (file-seq (io/file repo dir))
                      :when (and (.isFile f) (re-find #"\.cljc?$" (.getName f)))
                      :let [path (str (.relativize (.toPath (io/file repo)) (.toPath f)))]
                      ;; the file's name as a value, not as a word of a docstring or message
                      :when (re-find #"[( \[{]\"roles\.edn\"" (slurp f))]
                  path)]
    (is (= allowed (set readers)))))
