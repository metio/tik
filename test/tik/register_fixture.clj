;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-fixture
  "Stores for the role register's tests: two root keys and two security
  keys for `seb`, made in software (tik.sk-fixture), registered in
  `actors`, and a process whose roles say whom they admit.

  A command signs with a security key through ssh-keygen, which needs the
  hardware, so `with-touch` answers `tik.sign/sign-bytes` for the public
  key files `touch-key!` wrote, with the presence flag set or cleared."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.composite-key :as ck]
            [tik.harness :as h]
            [tik.role-source :as membership]
            [tik.sign :as sign]
            [tik.sk-fixture :as sk]
            [tik.store-registry :as registry]))

(def definition
  "Three roles, one for humans, one for agents and one for anybody."
  {:process/id :work
   :process/version 1
   :process/guard-vocab 2
   :lint {:runbooks :off}
   :process/roles {:maintainer {:members [] :admits :humans}
                   :worker {:members [] :admits :agents}
                   :supervisor {:members [] :admits :anyone}}
   :process/facts {[:ok] :boolean [:done] :boolean}
   :process/stages [{:stage/id :open}
                    {:stage/id :done :after [:open] :guards [[:signed-by :worker [:done]]]}
                    {:stage/id :approved :after [:open] :guards [[:signed-by :maintainer [:ok]]]}]})

(def bindings
  "The roles.edn the register imports."
  {:maintainer {:members ["seb"]}
   :supervisor {:members ["claude" "seb"]}
   :worker {:members ["claude"]}})

(defonce ^{:doc "The software security keys by the path of their public key file."}
  signers
  (atom {}))

(defn touch-key!
  "A software security key: the path of its public key file in a new
  directory, which the commands take as --touch-key."
  []
  (let [f (io/file (h/temp-dir! "tik-touch-key") "touch.pub")
        s (sk/signer)]
    (spit f (str (sk/public-line s) " seb@key\n"))
    (swap! signers assoc (str f) s)
    (str f)))

(defn touch-line
  "The public key line of the touch key file `f`, without its comment."
  [f]
  (sk/public-line (get @signers f)))

(defn with-touch
  "Call `f` while a key file `touch-key!` wrote signs as its security key
  does, with a touch unless `flags` says otherwise."
  ([f] (with-touch sk/flag-user-present f))
  ([flags f]
   (let [real sign/sign-bytes]
     (with-redefs [sign/sign-bytes
                   (fn
                     ([k b] (real k b))
                     ([k b n] (if-let [s (get @signers (str k))]
                                (.getBytes ^String (sk/sign s n b :flags flags) "UTF-8")
                                (real k b n))))]
       (f)))))

(defn store!
  "A store with `definition`, roles.edn holding `roles` and an actors file
  granting `seb` two root keys and two touch keys and `claude` one key:
  {:root :keys [k1 k2] :touch [t1 t2] :claude key :registry file}, the
  registry being a stores.edn that names the store as :work."
  ([] (store! {}))
  ([{:keys [roles definition] :or {roles bindings definition definition}}]
   (let [root (h/temp-dir! "tik-register")
         touch [(touch-key!) (touch-key!)]
         stores (io/file (h/temp-dir! "tik-register-stores") "stores.edn")]
     (.mkdirs (io/file root "tickets"))
     (.mkdirs (io/file root "processes"))
     (spit (io/file root "processes" "work.edn") (pr-str definition))
     (spit (io/file root "definitions.edn") "{:pin :any}\n")
     (when roles (spit (io/file root "roles.edn") (pr-str roles)))
     (spit (io/file root "actors")
           (str (h/composite-actors-line "seb" "root-1") "\n"
                (h/composite-actors-line "seb" "root-2") "\n"
                (h/composite-actors-line "claude" "claude") "\n"
                (str/join (for [t touch] (str "seb namespaces=\"tik-event\" " (touch-line t) "\n")))))
     (spit stores (pr-str {:stores {:work {:root (str root) :org "metio" :actor "seb"}}}))
     {:root (str root)
      :keys [(:file (h/composite-key! "root-1")) (:file (h/composite-key! "root-2"))]
      :touch touch
      :claude (:file (h/composite-key! "claude"))
      :registry stores})))

(defn fingerprint
  "The fingerprint of the composite key file `f`."
  [f]
  (ck/fingerprint (ck/public-key-of f)))

(defn tik
  "Run `tik args` as `seb` in the fixture store `fx`, with its stores.edn
  as the host's registry and its security keys at hand."
  [{:keys [root registry keys]} & args]
  (with-redefs [registry/path (constantly (str registry))]
    (with-touch #(apply h/run-tik! {:root root :actor "seb" :env {"TIK_KEY" (first keys)}} args))))

(defn as-claude
  "Run `tik args` as the agent `claude` in the fixture store `fx`."
  [{:keys [root registry claude]} & args]
  (with-redefs [registry/path (constantly (str registry))]
    (apply h/run-tik! {:root root :actor "claude" :env {"TIK_KEY" claude}} args)))

(defn init-args
  "The arguments of `tik register init` with both roots and touch keys."
  [{[k1 k2] :keys [t1 t2] :touch}]
  ["register" "init" "--key" k1 "--touch-key" t1 "--key" k2 "--touch-key" t2])

(defn registered!
  "`store!` after `tik register init` with both roots and touch keys, plus
  :ticket, the register's ticket id."
  ([] (registered! {}))
  ([opts]
   (let [fx (store! opts)
         r (apply tik fx (init-args fx))]
     (when-not (zero? (:exit r)) (throw (ex-info (str "init failed: " (:err r) (:out r)) r)))
     (assoc fx :ticket (membership/pointed-id (:root fx))))))

(defn touch-sidecar
  "The touch signature over the stored bytes `bytes` of the event
  `event-id` by the touch key file `f`, as a store names it, with a touch
  unless `flags` says otherwise."
  [f event-id ^bytes bytes & {:keys [flags] :or {flags sk/flag-user-present}}]
  (let [sig (.getBytes ^String (sk/sign (get @signers f) "tik-event" bytes :flags flags) "UTF-8")]
    {:name (str event-id ".sig." (sign/signature-fingerprint sig)) :signature sig}))
