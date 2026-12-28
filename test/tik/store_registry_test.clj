;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.store-registry-test
  "The host's store registry: what it accepts, the order in which the CLI
  resolves a store (TIK_ROOT, then --store or TIK_STORE by name, then the
  directory walk), the actor an entry supplies, every refusal of a name,
  `tik store which` for a wrapper that signs only in a registered store,
  and the backend's :stores named from the registry. Each CLI test runs
  tik with a real working directory, XDG_CONFIG_HOME pointing at the
  test's own registry and no store variable inherited."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.backend-stores :as stores]
            [tik.harness :as h]
            [tik.replica-store :as replica]
            [tik.store-registry :as registry]))

;; ------------------------------------------------------------ the file

(deftest a-sound-registry-has-no-problems
  (is (empty? (registry/check {:stores {:metio {:root "/srv/metio/.tik" :org "metio" :actor "claude"
                                                :key {:credential "k"} :mcp-token-file "/t" :board false}
                                        :hosted {:url "https://tik.example.org/s/metio" :org "metio" :actor "seb"}
                                        :local {:url "http://127.0.0.1:7777/s/x" :org "o" :actor "seb"}}}))))

(deftest every-malformed-entry-is-named
  (let [problems (fn [entries] (str/join "\n" (registry/check {:stores entries})))
        ok {:root "/srv/a" :org "o" :actor "a"}]
    (testing "the file's shape"
      (is (seq (registry/check [])))
      (is (seq (registry/check {:stores []})))
      (is (str/includes? (str/join (registry/check {:stores {} :extra 1})) ":extra")))
    (testing "a name"
      (is (str/includes? (problems {:Upper ok}) "store Upper: a store name"))
      (is (str/includes? (problems {"a" ok}) "a store name is a keyword")))
    (testing "exactly one of :root and :url"
      (is (str/includes? (problems {:a (dissoc ok :root)}) "needs exactly one of :root"))
      (is (str/includes? (problems {:a (assoc ok :url "https://x.example/s/a")}) "needs exactly one of :root")))
    (testing "a url"
      (is (str/includes? (problems {:a (-> ok (dissoc :root) (assoc :url "http://tik.example.org/s/a"))})
                         "http is accepted only to a loopback address"))
      (is (str/includes? (problems {:a (-> ok (dissoc :root) (assoc :url "ftp://tik.example.org/"))}) "must use https"))
      (is (str/includes? (problems {:a (-> ok (dissoc :root) (assoc :url "https://u:p@tik.example.org/"))}) "credentials"))
      (is (str/includes? (problems {:a (-> ok (dissoc :root) (assoc :url "/s/a"))}) "absolute URL")))
    (testing "org, actor and unknown keys"
      (is (str/includes? (problems {:a (dissoc ok :org)}) "needs :org"))
      (is (str/includes? (problems {:a (assoc ok :actor "a,b")}) "needs :actor"))
      (is (str/includes? (problems {:a (assoc ok :token "x")}) "unknown key(s) :token")))
    (testing "the key of a remote store"
      (let [u {:url "https://x.example/s/a" :org "o" :actor "a"}]
        (is (empty? (registry/check {:stores {:a (assoc u :key "~/.ssh/k")}})))
        (is (empty? (registry/check {:stores {:a (assoc u :key {:command ["pass" "k"]})}})))
        (is (str/includes? (problems {:a (assoc u :key {:env "K"})}) "store a: :key must be"))
        (is (str/includes? (problems {:a (assoc u :key "")}) "store a: :key must be"))))
    (testing "two names for one store"
      (is (str/includes? (problems {:a ok :b (assoc ok :root "/srv/a/../a")}) "stores a and b name the same root"))
      (let [u {:url "https://x.example/s/a" :org "o" :actor "a"}]
        (is (str/includes? (problems {:a u :b u}) "name the same url"))
        (testing "apart from direct entries of distinct actors and keys"
          (let [d (assoc u :mode :direct)]
            (is (empty? (registry/check {:stores {:a (assoc d :key "/k/a")
                                                  :b (assoc d :actor "b" :key "/k/b")}})))
            (is (str/includes? (problems {:a (assoc d :key "/k/a") :b (assoc d :key "/k/b")})
                               "name the same url"))
            (is (str/includes? (problems {:a (assoc d :key "/k/a") :b (assoc d :actor "b" :key "/k/a")})
                               "name the same url"))
            (is (str/includes? (problems {:a (assoc d :key "/k/a") :b (assoc d :actor "b")})
                               "name the same url"))
            (is (str/includes? (problems {:a (assoc d :key "/k/a") :b (assoc u :actor "b" :key "/k/b")})
                               "name the same url"))))))))

(deftest a-remote-entry-resolves-to-its-replica-directory
  (let [reg {:stores {:hosted {:url "https://tik.example.org/s/metio" :org "o" :actor "seb"}}}
        e (registry/lookup reg "hosted")]
    (is (= (replica/url-replica-dir "https://tik.example.org/s/metio") (:root e)))
    (is (= {:name "hosted" :url "https://tik.example.org/s/metio" :org "o" :actor "seb"}
           (dissoc e :root)))
    (testing "which is the root store which recognises"
      (is (= "hosted" (:name (registry/entry-for-root reg (:root e))))))))

(deftest a-remote-entry-names-its-key-file
  (let [k (io/file (h/temp-dir! "tik-key") "id")
        e {:name "hosted" :url "https://tik.example.org/s/metio" :org "o" :actor "seb"}]
    (spit k "not a real key\n")
    (is (= (str k) (registry/remote-key (assoc e :key (str k)))))
    (is (= (str k) (registry/remote-key (assoc e :key {:file (str k)}))))
    (testing "a command's output lands in a file only its owner reads"
      (let [p (registry/remote-key (assoc e :key {:command ["echo" "printed key"]}))]
        (is (= "printed key\n" (slurp p)))
        (is (= "rwx------" (java.nio.file.attribute.PosixFilePermissions/toString
                            (java.nio.file.Files/getPosixFilePermissions
                             (.toPath (.getParentFile (io/file p)))
                             (make-array java.nio.file.LinkOption 0)))))))
    (testing "a store on disk and an entry without a key name none"
      (is (nil? (registry/remote-key (-> e (dissoc :url) (assoc :root "/srv/a" :key (str k))))))
      (is (nil? (registry/remote-key e)))
      (is (nil? (registry/remote-key nil))))))

;; ------------------------------------------------------------ the CLI

(defn- registry!
  "A config home holding stores.edn with `stores`, as a File."
  [stores]
  (let [cfg (h/temp-dir! "tik-registry")]
    (io/make-parents (io/file cfg "tik" "stores.edn"))
    (spit (io/file cfg "tik" "stores.edn") (pr-str {:stores stores}))
    cfg))

(defn- tik
  "Run tik with cwd `dir`, the registry under `cfg` and exactly the store
  variables in `env`."
  [cfg dir env & args]
  (let [repo (System/getProperty "user.dir")
        base (apply dissoc (h/subprocess-env) "TIK_ROOT" "TIK_STORE" "TIK_ACTOR" "TIK_KEY" "TIK_PQ_KEY"
                    ["XDG_CONFIG_HOME"])]
    (apply sh/sh (concat ["bb" (str "-Djava.io.tmpdir=" (h/temp-root!)) "--config" (str repo "/bb.edn") "tik"]
                         (map str args)
                         [:dir (str dir)
                          :env (merge base (when cfg {"XDG_CONFIG_HOME" (str cfg)}) env)]))))

(defn- store-with!
  "A file store holding one ticket titled `title`, created as actor `actor`."
  [title]
  (let [root (h/temp-dir! "tik-registered")]
    (h/tik! {:root root :actor "seb"} "new" "track" "--title" title "--no-repo")
    root))

(defn- board [r] (str (:out r) (:err r)))

(defn- file-seq-files
  "The files below `dir`."
  [dir]
  (filter #(.isFile ^java.io.File %) (file-seq (io/file dir))))

(deftest resolution-order-is-root-then-name-then-walk
  (let [alpha (store-with! "alpha ticket")
        beta (store-with! "beta ticket")
        walked (store-with! "walked ticket")
        cfg (registry! {:alpha {:root (str alpha) :org "o" :actor "seb"}
                        :beta {:root (str beta) :org "o" :actor "seb"}})]
    (testing "--store names a store from anywhere"
      (let [r (tik cfg walked {} "--store" "alpha" "ls")]
        (is (zero? (:exit r)) (:err r))
        (is (str/includes? (:out r) "alpha ticket"))
        (is (not (str/includes? (:out r) "walked ticket")))))
    (testing "--store=name is the same flag"
      (is (str/includes? (:out (tik cfg walked {} "--store=beta" "ls")) "beta ticket")))
    (testing "TIK_STORE names a store and beats the directory walk"
      (let [out (:out (tik cfg walked {"TIK_STORE" "beta"} "ls"))]
        (is (str/includes? out "beta ticket"))
        (is (not (str/includes? out "walked ticket")))))
    (testing "--store beats TIK_STORE"
      (let [out (:out (tik cfg walked {"TIK_STORE" "beta"} "--store" "alpha" "ls"))]
        (is (str/includes? out "alpha ticket"))
        (is (not (str/includes? out "beta ticket")))))
    (testing "TIK_ROOT beats a store name"
      (let [out (:out (tik cfg walked {"TIK_ROOT" (str beta)} "--store" "alpha" "ls"))]
        (is (str/includes? out "beta ticket"))
        (is (not (str/includes? out "alpha ticket"))))
      (is (str/includes? (:out (tik cfg walked {"TIK_ROOT" (str beta) "TIK_STORE" "alpha"} "ls")) "beta ticket")))
    (testing "TIK_ROOT beats the name of a remote store, which is then never cloned"
      (let [state (h/temp-dir! "tik-state")
            remote (registry! {:hosted {:url "https://tik.example.org/s/metio" :org "o" :actor "seb"}})
            r (tik remote walked {"TIK_ROOT" (str beta) "XDG_STATE_HOME" (str state)} "--store" "hosted" "ls")]
        (is (zero? (:exit r)) (board r))
        (is (str/includes? (:out r) "beta ticket"))
        (is (empty? (.list state)))))
    (testing "without a name the walk decides, registry or not"
      (is (str/includes? (:out (tik cfg walked {} "ls")) "walked ticket"))
      (is (str/includes? (:out (tik nil walked {} "ls")) "walked ticket")))
    (testing "a --store after the verb is the verb's own option, not the store"
      (is (not (str/includes? (board (tik cfg walked {} "ls" "--store" "alpha")) "alpha ticket"))))))

(deftest a-named-store-supplies-its-actor
  (let [root (h/temp-dir! "tik-actor")
        cfg (registry! {:alpha {:root (str root) :org "o" :actor "alice"}})
        elsewhere (h/temp-dir! "tik-cwd")
        ;; each actor signs with a key the store grants it, so that
        ;; derivation credits what it writes
        signed-as (fn [actor] {"TIK_KEY" (str (:file (h/actor-key! root actor)))})
        signed (signed-as "alice")
        made (tik cfg elsewhere signed "--store" "alpha" "new" "track" "--title" "by the registry" "--no-repo")
        id (re-find #"[0-9a-f]{8}-[0-9a-f-]{27}" (:out made))]
    (is (zero? (:exit made)) (:err made))
    (is (.isDirectory (io/file root "tickets")) "the ticket lands in the named root, not the cwd")
    (is (not (.exists (io/file elsewhere "tickets"))))
    (testing "the entry's actor signs when nothing else names one"
      (is (zero? (:exit (tik cfg elsewhere signed "--store" "alpha" "set" id "x=1"))))
      (is (re-find #"\[:x\] = 1 \(by alice\)" (:out (tik cfg elsewhere {} "--store" "alpha" "status" id)))))
    (testing "TIK_ACTOR and --actor still beat it"
      (tik cfg elsewhere (assoc (signed-as "bob") "TIK_ACTOR" "bob") "--store" "alpha" "set" id "y=1")
      (tik cfg elsewhere (signed-as "carol") "--store" "alpha" "set" id "z=1" "--actor" "carol")
      (let [out (:out (tik cfg elsewhere {} "--store" "alpha" "status" id))]
        (is (re-find #"\[:y\] = 1 \(by bob\)" out) out)
        (is (re-find #"\[:z\] = 1 \(by carol\)" out) out)))))

(deftest a-name-that-cannot-be-resolved-refuses
  (let [alpha (store-with! "alpha ticket")
        cwd (store-with! "cwd ticket")
        cfg (registry! {:alpha {:root (str alpha) :org "o" :actor "seb"}
                        :hosted {:url "https://tik.example.org/s/metio" :org "o" :actor "seb"}})
        refused (fn [r re]
                  (is (= 1 (:exit r)) (board r))
                  (is (re-find re (:err r)) (:err r))
                  (is (not (str/includes? (:out r) "cwd ticket")) "a refused name never falls back to the walk"))]
    (testing "an unknown name"
      (refused (tik cfg cwd {} "--store" "nope" "ls") #"no store named nope .* \(it names alpha, hosted\)")
      (refused (tik cfg cwd {"TIK_STORE" "nope"} "ls") #"no store named nope"))
    (testing "a remote store whose server cannot be reached leaves no replica behind"
      (let [state (h/temp-dir! "tik-state")
            k (h/test-key)
            down (registry! {:down {:url "http://127.0.0.1:1/s/metio" :org "o" :actor "seb" :key (str k)}})]
        (refused (tik down cwd {"XDG_STATE_HOME" (str state)} "--store" "down" "ls")
                 #"cannot reach http://127.0.0.1:1/s/metio")
        (is (empty? (file-seq-files state)) "the clone that failed removed its directory")))
    (testing "a name that is no store name"
      (refused (tik cfg cwd {} "--store" "../x" "ls") #"is not a store name"))
    (testing "no registry at all"
      (refused (tik (h/temp-dir! "tik-empty") cwd {} "--store" "alpha" "ls") #"no store registry at"))
    (testing "a malformed registry"
      (let [bad (registry! {:alpha {:root (str alpha) :org "o"}})]
        (refused (tik bad cwd {} "--store" "alpha" "ls") #"store alpha: needs :actor")))
    (testing "--store without a name, or without a command"
      (refused (tik cfg cwd {} "--store") #"--store needs a store name")
      (refused (tik cfg cwd {} "--store" "--edn" "ls") #"--store needs a store name")
      (refused (tik cfg cwd {} "--store" "alpha") #"--store needs a store name before the command"))))

(deftest store-which-names-only-a-registered-store
  (let [alpha (store-with! "alpha ticket")
        stray (store-with! "stray ticket")
        cfg (registry! {:alpha {:root (str alpha) :org "metio" :actor "claude"}})]
    (testing "by name, by TIK_ROOT and by the walk, a registered root is named"
      (is (= "alpha\n" (:out (tik cfg stray {} "--store" "alpha" "store" "which"))))
      (is (= "alpha\n" (:out (tik cfg stray {"TIK_ROOT" (str alpha)} "store" "which"))))
      (is (= "alpha\n" (:out (tik cfg alpha {} "store" "which")))))
    (testing "--edn carries the org and actor a wrapper signs as, never key settings"
      (is (= {:name "alpha" :root (registry/canonical-root alpha) :org "metio" :actor "claude"}
             (read-string (:out (tik cfg alpha {} "store" "which" "--edn"))))))
    (testing "an unregistered store exits 1"
      (let [r (tik cfg stray {} "store" "which")]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "is not named in"))))
    (testing "without a registry nothing is registered"
      (is (= 1 (:exit (tik nil alpha {} "store" "which")))))
    (testing "ls marks the store a command here acts on, its root as written"
      (let [out (:out (tik cfg alpha {} "store" "ls"))]
        (is (str/includes? out (str "* alpha  " alpha "  org metio  as claude")) out)))))

;; ------------------------------------------------------------ the backend

(deftest the-backend-reads-named-stores-from-the-registry
  (let [reg {:stores {:metio {:root "/srv/metio" :org "metio" :actor "claude" :key {:credential "k"}}
                      :other {:root "/srv/other" :org "x" :actor "claude" :key "/k"}
                      :hosted {:url "https://tik.example.org/s/h" :org "h" :actor "seb"}}}]
    (testing "a vector of names becomes those entries, and only those"
      (is (= {:cfg {:stores {:metio (get-in reg [:stores :metio])} :serve {}}}
             (stores/with-registry-stores {:stores [:metio] :serve {}} reg)))
      (is (stores/multi-store? (:cfg (stores/with-registry-stores {:stores [:metio]} reg)))))
    (testing "a :stores map passes through untouched"
      (let [cfg {:stores {:a {:root "/a"}}}]
        (is (= {:cfg cfg} (stores/with-registry-stores cfg reg)))
        (is (= {:cfg cfg} (stores/with-registry-stores cfg nil)))))
    (testing "every name the registry cannot serve refuses the backend"
      (let [problems #(str/join "\n" (:problems (stores/with-registry-stores {:stores %1} %2)))]
        (is (str/includes? (problems [:nope] reg) ":stores names :nope, which"))
        (is (str/includes? (problems [:hosted] reg) "a backend serves only stores on this host's disk"))
        (is (str/includes? (problems [:metio :metio] reg) "names a store twice"))
        (is (str/includes? (problems [] reg) "names no store"))
        (is (str/includes? (problems [:metio] nil) "there is none at"))))
    (testing "the expanded config is judged like an inline one"
      (is (empty? (stores/check (assoc (:cfg (stores/with-registry-stores {:stores [:metio]} reg))
                                       :serve {})))))))
