;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pin-policy-test
  "Which definitions a ticket may pin (ADR 0054): the pure policy, and
  every verb that mints or re-pins - new, tik_new over MCP, recur,
  rollout, reprocess and a create event any other writer appends - in a
  store with and without an actors file and a definitions.edn."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.cli-core :as core]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.pin-policy :as pin]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]))

;; ------------------------------------------------------------ pure policy

(deftest parse-reads-exactly-one-shape
  (is (nil? (pin/parse nil)) "no file is no policy")
  (doseq [r pin/requirements]
    (is (= {:pin r} (pin/parse (pr-str {:pin r}))) r))
  (testing "anything else is malformed, with the reason"
    (doseq [[text why] [["[:pin :any]" "is a map"]
                        ["{:pin :any :also 1}" "keys tik does not know: :also"]
                        ["{:pin :nobody}" ":pin is one of"]
                        ["{:pin \"any\"}" ":pin is one of"]
                        ["{}" ":pin is one of"]
                        ["{:pin" "does not read as EDN"]]]
      (let [why-text (pin/malformed (pin/parse text))]
        (is (some? why-text) text)
        (is (str/includes? (str why-text) why) text)))))

(deftest the-requirement-follows-the-actors-file-unless-the-store-says-otherwise
  (is (= :published (pin/requirement nil true nil)) "a store that registers actors can publish")
  (is (= :any (pin/requirement nil false nil)) "a store without actors can publish nothing")
  (is (= :any (pin/requirement {:pin :any} true nil)) "the explicit opt-out")
  (is (= :published (pin/requirement {:pin :published} false nil)))
  (is (= :published-by-another (pin/requirement {:pin :published-by-another} true nil)))
  (testing "a caller raises the requirement and never lowers it"
    (is (= :published-by-another (pin/requirement {:pin :any} true :published-by-another)))
    (is (= :published-by-another (pin/requirement nil false :published-by-another)))
    (is (= :published-by-another (pin/requirement {:pin :published-by-another} true :published)))
    (is (= :published (pin/requirement nil true :any))))
  (is (nil? (pin/requirement (pin/parse "{:pin :x}") true nil)) "a malformed policy has none"))

(deftest refusal-names-what-is-missing
  (let [base {:policy nil :actors? true :floor nil :hash "sha256-x" :actor "agent"}]
    (is (= :pin/unpublished (:reason (pin/refusal (assoc base :publishers #{})))))
    (is (nil? (pin/refusal (assoc base :publishers #{"agent"}))) "published counts the minter too")
    (is (nil? (pin/refusal (assoc base :actors? false :publishers #{}))))
    (is (nil? (pin/refusal (assoc base :policy {:pin :any} :publishers #{}))))
    (is (= :pin/self-published
           (:reason (pin/refusal (assoc base :floor :published-by-another :publishers #{"agent"})))))
    (is (= :pin/self-published
           (:reason (pin/refusal (assoc base :policy {:pin :published-by-another} :publishers #{})))))
    (is (nil? (pin/refusal (assoc base :floor :published-by-another :publishers #{"agent" "seb"}))))
    (testing "a malformed policy refuses even a published definition, with or without actors"
      (doseq [actors? [true false]]
        (let [r (pin/refusal (assoc base :actors? actors? :policy (pin/parse "{:pin :all}")
                                    :publishers #{"seb"}))]
          (is (= :pin/malformed-policy (:reason r)))
          (is (str/includes? (:message r) "fix definitions.edn")))))
    (is (str/includes? (:message (pin/refusal (assoc base :publishers #{}))) "sha256-x"))))

(deftest stricter-orders-the-requirements
  (is (= :published (pin/stricter :any :published)))
  (is (= :published (pin/stricter :published :any)))
  (is (= :any (pin/stricter nil :any)))
  (is (= :published-by-another (pin/stricter :published-by-another nil))))

;; ------------------------------------------------------------ the store

(defn- store!
  "A store root (the holder's .tik) with an empty tickets/ directory and a
  git repository alpha below its holder."
  []
  (let [holder (io/file (h/temp-dir! "tik-pin") "holder")
        root (io/file holder ".tik")]
    (.mkdirs (io/file root "tickets"))
    (.mkdirs (io/file holder "alpha" ".git"))
    {:holder holder :root root}))

(defn- run
  "One CLI run against the store root."
  [root & argv]
  (h/with-cli-root root #(cli/run-argv (mapv str argv))))

(defn- key!
  "This run's composite test key named `name`: its name and key file.
  `dir` is where an OpenSSH key once lived; composite test keys are
  shared per run (tik.harness/composite-key!)."
  [_dir name]
  {:name name :key (:file (h/composite-key! name))})

(defn- ssh-key!
  "A fresh ed25519 key in dir, for `actor add`: its name and private key
  file, its public key beside it as <file>.pub."
  [dir name]
  (let [k (io/file dir name)]
    (h/keygen! k {:comment name})
    {:name name :key k}))

(defn- actors-line
  "The actors line granting the key `k` tik-event and tik-process."
  [{:keys [name]}]
  (str (h/composite-actors-line name name ["tik-event" "tik-process"]) "\n"))

(defn- actors!
  "The actors file of root, registering each key."
  [root & ks]
  (spit (io/file root "actors") (str/join (map actors-line ks))))

(defn- policy!
  "definitions.edn of root."
  [root text]
  (spit (io/file root "definitions.edn") text))

(defn- process!
  "processes/<name>.edn of root: a one-stage definition, `tag` making a
  distinct content hash."
  ([root name] (process! root name 1))
  ([root name tag]
   (io/make-parents (io/file root "processes" "x"))
   (spit (io/file root "processes" (str name ".edn"))
         (pr-str {:process/id (keyword name) :process/version tag
                  :process/guard-vocab 1 :lint {:runbooks :off}
                  :process/stages [{:stage/id :tracked :guards []}]}))))

(defn- no-tickets? [root]
  (str/includes? (:out (run root "ls" "--all")) "no tickets yet"))

(defn- sign! [root proc {:keys [key]}]
  (let [r (run root "process" "sign" proc "--key" key)]
    (is (zero? (:exit r)) (:err r))))

(deftest a-store-without-actors-mints-what-it-has
  (let [{:keys [root]} (store!)
        r (run root "new" "track" "--title" "first thing" "--no-repo")]
    (is (zero? (:exit r)) (:err r))
    (is (not (no-tickets? root)))))

(deftest an-actors-file-that-registers-nobody-requires-nothing
  (doseq [text ["" "\n\n" "# nobody yet\n   \n"]]
    (let [{:keys [root]} (store!)]
      (spit (io/file root "actors") text)
      (is (zero? (:exit (run root "new" "track" "--title" "x" "--no-repo"))) (pr-str text))))
  (testing "one registered line among comments is enough"
    (let [{:keys [holder root]} (store!)
          seb (key! holder "seb")]
      (spit (io/file root "actors") (str "# the maintainer\n\n" (actors-line seb)))
      (is (= 1 (:exit (run root "new" "track" "--title" "x" "--no-repo" "--actor" "seb")))))))

(deftest a-store-with-actors-refuses-an-unpublished-definition
  (let [{:keys [holder root]} (store!)
        seb (key! holder "seb")
        stranger (key! holder "stranger")]
    (actors! root seb)
    (testing "unsigned: refused, and nothing is written"
      (let [r (run root "new" "track" "--title" "x" "--no-repo" "--actor" "seb")]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "refused: track @ sha256-"))
        (is (str/includes? (:err r) "is not published"))
        (is (str/includes? (:err r) "tik process sign track"))
        (is (no-tickets? root))))
    (testing "a key nobody registered publishes nothing"
      (sign! root "track" stranger)
      (is (= 1 (:exit (run root "new" "track" "--title" "x" "--no-repo" "--actor" "seb"))))
      (is (no-tickets? root)))
    (testing "a registered actor's signature publishes it, the minter's own included"
      (sign! root "track" seb)
      (let [r (run root "new" "track" "--title" "ok" "--no-repo" "--actor" "seb")]
        (is (zero? (:exit r)) (:err r))))
    (testing "an edit makes a new definition, unpublished until signed again"
      (process! root "work")
      (sign! root "work" seb)
      (is (zero? (:exit (run root "new" "work" "--title" "v1" "--no-repo" "--actor" "seb"))))
      (process! root "work" 2)
      (let [r (run root "new" "work" "--title" "v2" "--no-repo" "--actor" "seb")]
        (is (= 1 (:exit r)) (:out r))
        (is (str/includes? (:err r) "is not published"))))))

(deftest definitions-edn-any-is-the-opt-out
  (let [{:keys [holder root]} (store!)
        seb (key! holder "seb")]
    (actors! root seb)
    (policy! root "{:pin :any}")
    (is (zero? (:exit (run root "new" "track" "--title" "x" "--no-repo" "--actor" "seb"))))
    (testing "but --published-only still asks for somebody else's signature"
      (let [r (run root "new" "track" "--title" "x" "--no-repo" "--actor" "seb" "--published-only")]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "not published by anyone but seb"))))))

(deftest published-by-another-holds-for-every-mint
  (let [{:keys [holder root]} (store!)
        seb (key! holder "seb")
        agent (key! holder "agent")]
    (actors! root seb agent)
    (policy! root "{:pin :published-by-another}")
    (sign! root "track" agent)
    (is (= 1 (:exit (run root "new" "track" "--title" "x" "--no-repo" "--actor" "agent")))
        "the agent's own signature is not enough, even without --published-only")
    (is (zero? (:exit (run root "new" "track" "--title" "x" "--no-repo" "--actor" "seb")))
        "for seb, the agent is somebody else")
    (sign! root "track" seb)
    (is (zero? (:exit (run root "new" "track" "--title" "x" "--no-repo" "--actor" "agent"))))))

(deftest a-malformed-policy-refuses-every-pin
  (doseq [with-actors? [true false]]
    (let [{:keys [holder root]} (store!)
          seb (key! holder "seb")]
      (when with-actors? (actors! root seb))
      (run root "process" "sign" "track" "--key" (:key seb))
      (policy! root "{:pin :everyone}")
      (let [r (run root "new" "track" "--title" "x" "--no-repo" "--actor" "seb")]
        (is (= 1 (:exit r)) (str with-actors?))
        (is (str/includes? (:err r) "fix definitions.edn"))
        (is (not (str/includes? (:err r) "tik process sign")) "signing does not fix a policy")
        (is (no-tickets? root))))))

(defn- call
  "One MCP tool call against the store root: whether it is a tool error, and its text."
  [root tool args]
  (let [line (json/generate-string {:jsonrpc "2.0" :id 1 :method "tools/call"
                                    :params {:name tool :arguments args}})
        {:keys [result]} (h/with-cli-root root #(h/mcp-handle line))]
    {:error? (:isError result) :text (-> result :content first :text)}))

(deftest tik-new-over-mcp-needs-somebody-else-whatever-the-store-says
  (let [{:keys [holder root]} (store!)
        seb (key! holder "seb")
        agent (key! holder (h/with-cli-root root #(@(requiring-resolve 'tik.mcp/actor))))]
    (actors! root seb agent)
    (policy! root "{:pin :any}")
    (process! root "work")
    (is (:error? (call root "tik_new" {:process "work" :title "x"})) "unsigned")
    (sign! root "work" agent)
    (let [{:keys [error? text]} (call root "tik_new" {:process "work" :title "x"})]
      (is error? text)
      (is (str/includes? text "not published by anyone but") text))
    (is (no-tickets? root))
    (sign! root "work" seb)
    (let [{:keys [error? text]} (call root "tik_new" {:process "work" :title "ok"})]
      (is (not error?) text))))

(deftest recur-refuses-an-unpublished-definition
  (let [{:keys [holder root]} (store!)
        seb (key! holder "seb")]
    (actors! root seb)
    (process! root "weekly")
    (let [r (run root "recur" "weekly" "--period" "2026-W49" "--actor" "seb")]
      (is (= 1 (:exit r)))
      (is (str/includes? (:err r) "refused: weekly @"))
      (is (no-tickets? root)))
    (sign! root "weekly" seb)
    (is (zero? (:exit (run root "recur" "weekly" "--period" "2026-W49" "--actor" "seb"))))))

(deftest rollout-refuses-before-it-writes-anything
  (let [{:keys [holder root]} (store!)
        seb (key! holder "seb")
        roll (fn [] (run root "rollout" "proj" "--population" "products" "--period" "2026-W49"
                         "--actor" "seb"))]
    (actors! root seb)
    (spit (io/file root "populations.edn") (pr-str {:products {:list ["klimpi" "aro"]}}))
    (process! root "proj")
    (testing "an unpublished child definition: no parent, no children"
      (let [r (roll)]
        (is (= 1 (:exit r)) (:out r))
        (is (str/includes? (:err r) "refused: proj @"))
        (is (no-tickets? root))))
    (testing "an unpublished parent definition (track): nothing either"
      (sign! root "proj" seb)
      (let [r (roll)]
        (is (= 1 (:exit r)) (:out r))
        (is (str/includes? (:err r) "refused: track @"))
        (is (no-tickets? root))))
    (testing "both published: the parent and one child per member"
      (sign! root "track" seb)
      (let [r (roll)]
        (is (zero? (:exit r)) (:err r))
        (is (= 3 (count (.listFiles (io/file root "tickets")))))))
    (testing "a re-run that mints nothing needs nothing published"
      (process! root "proj" 2)
      (let [r (roll)]
        (is (zero? (:exit r)) (:err r))))))

(deftest reprocess-refuses-an-unpublished-target
  (let [{:keys [holder root]} (store!)
        seb (key! holder "seb")]
    (actors! root seb)
    (process! root "work")
    (sign! root "work" seb)
    (let [id (str/trim (first (str/split-lines (:out (run root "new" "work" "--title" "t" "--no-repo"
                                                          "--actor" "seb")))))
          next-file (io/file holder "work-v2.edn")]
      (spit next-file (pr-str {:process/id :work :process/version 2
                               :process/guard-vocab 1 :lint {:runbooks :off}
                               :process/stages [{:stage/id :tracked :guards []}
                                                {:stage/id :done :after [:tracked]
                                                 :guards [[:fact [:done]]]}]}))
      (testing "the dry run says the apply would be refused"
        (let [r (run root "reprocess" id (str next-file) "--actor" "seb")]
          (is (zero? (:exit r)) (:err r))
          (is (str/includes? (:out r) "--apply would be refused"))))
      (testing "the apply is refused and the ticket keeps its pin"
        (let [before (:out (run root "status" id))
              r (run root "reprocess" id (str next-file) "--apply" "--actor" "seb")]
          (is (= 1 (:exit r)) (:out r))
          (is (str/includes? (:err r) "is not published"))
          (is (= before (:out (run root "status" id))))))
      (testing "once the new definition is published, it applies"
        (spit (io/file root "processes" "work.edn") (slurp next-file))
        (sign! root "work" seb)
        (let [r (run root "reprocess" id (str next-file) "--actor" "seb")]
          (is (not (str/includes? (:out r) "would be refused")) (:out r)))
        (is (zero? (:exit (run root "reprocess" id (str next-file) "--apply" "--actor" "seb"))))))))

(deftest any-writer-appending-a-create-event-meets-the-policy
  (let [{:keys [holder root]} (store!)
        seb (key! holder "seb")]
    (actors! root seb)
    (process! root "mail")
    (h/with-cli-root root
      #(binding [core/*exit-fn* (fn [c] (throw (ex-info "exit" {:code c})))]
         (let [proc (core/load-process "mail")
               hash (core/archive-process! proc)
               s (fstore/file-store (str root))
               e (event/create-ticket {:ticket (random-uuid) :actor "bridge"
                                       :at (core/now) :title "a mail"
                                       :process :mail :version 1 :process-hash hash})]
           (is (= {:code 1}
                  (try (binding [*err* (java.io.StringWriter.)] (core/append!* s e {}))
                       nil
                       (catch clojure.lang.ExceptionInfo x (ex-data x)))))
           (is (empty? (store/ticket-ids s)) "nothing was stored"))))))

(deftest actor-add-says-what-the-first-actors-file-changes
  (let [{:keys [holder root]} (store!)
        seb (ssh-key! holder "seb")
        ana (ssh-key! holder "ana")
        pub (fn [{:keys [key]}] (str key ".pub"))]
    (let [r (run root "actor" "add" "seb" (pub seb))]
      (is (zero? (:exit r)) (:err r))
      (is (str/includes? (:err r) "tickets pin only published definitions")))
    (let [r (run root "actor" "add" "ana" (pub ana))]
      (is (not (str/includes? (:err r) "published definitions")) "only the first actor changes it")))
  (let [{:keys [holder root]} (store!)
        seb (ssh-key! holder "seb")]
    (spit (io/file root "actors") "# registered below\n")
    (is (str/includes? (:err (run root "actor" "add" "seb" (str (:key seb) ".pub")))
                       "tickets pin only published definitions")
        "a file of comments registered nobody, so the first actor still changes it"))
  (let [{:keys [holder root]} (store!)
        seb (ssh-key! holder "seb")]
    (policy! root "{:pin :any}")
    (is (not (str/includes? (:err (run root "actor" "add" "seb" (str (:key seb) ".pub")))
                            "published definitions"))
        "a store that already said what it pins hears nothing")))
