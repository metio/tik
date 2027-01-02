;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-test
  "The role register's pure reader (ADR 0039): which edits count, given
  the signatures that verified. Every signature rule has its negative
  case here; the CLI half (reading sidecars, verifying them) has its own
  tests."
  (:require [clojure.set :as set]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.composite-key :as ck]
            [tik.event :as event]
            [tik.process :as process]
            [tik.register :as reg]
            [tik.sk-fixture :as sk])
  (:import (java.time Instant)))

;; ------------------------------------------------------------------ keys

(def ^:private mldsa-bytes (get-in ck/scheme [:mldsa :public-key-bytes]))

(defn- key-line
  "A composite public key line whose bytes are derived from `seed`. Nothing
  here signs, so its P-384 half need not be a point on the curve; the
  reader only parses and fingerprints it."
  [seed]
  (let [b (byte-array (map #(unchecked-byte (+ seed %)) (range (:public-key-bytes ck/scheme))))]
    (aset b (int mldsa-bytes) (byte 4))
    (ck/public-key-line b)))

(def ^:private touch-a (sk/public-line (sk/signer)))
(def ^:private touch-b (sk/public-line (sk/signer)))

(def seb {:actor "seb" :key (key-line 1)})
(def ana {:actor "ana" :key (key-line 2)})
(def bob {:actor "bob" :key (key-line 3)})
(def seb-touch (assoc seb :touch-key touch-a))

(defn- fpr [entry] (reg/key-id (:key entry)))

;; -------------------------------------------------------------- the log

(def t0 (Instant/parse "2026-12-10T10:00:00Z"))
(defn- t [n] (.plusSeconds ^Instant t0 (* 60 n)))

(defn- create [ticket]
  (event/create-ticket {:ticket ticket :actor "seb" :at t0 :title "role register"
                        :process :role-register :version 1
                        :process-hash reg/definition-hash}))

(defn- edit [ticket actor n parents path value]
  (event/assert-fact {:ticket ticket :actor actor :at (t n)
                      :parents (set (map :event/id parents))
                      :path path :value value}))

(defn- auth
  "An authorities value naming `entries` under threshold 1."
  [& entries]
  {:threshold 1 :authorities (vec entries)})

(defn- id-for [authorities] (reg/register-id (reg/roots authorities)))

(defn- signed
  "The verified pairs for `entries` signing each of `events`."
  [& pairs]
  (set (for [[e entries] (partition 2 pairs), en entries] [(:event/id e) (fpr en)])))

(defn- touched
  "The touched pairs for the security key line `touch-key` on `events`."
  [touch-key & events]
  (set (for [e events] [(:event/id e) (reg/touch-key-id touch-key)])))

(defn- fold [ticket events verified & {:as more}]
  (reg/fold (merge {:ticket ticket :events events :verified verified} more)))

(defn- genesis-log
  "A register rooted in `authorities`, its genesis by the first of them."
  [authorities]
  (let [ticket (id-for authorities)
        c (create ticket)
        g (edit ticket (:actor (first authorities)) 1 [c] reg/path-authorities (apply auth authorities))]
    {:ticket ticket :create c :genesis g}))

;; ------------------------------------------------------------ the process

(deftest the-built-in-definition-lints-clean-and-hashes-stably
  (is (process/valid? reg/definition))
  (is (= reg/definition-hash (process/process-hash reg/definition)))
  (is (reg/register-create? (create (random-uuid))))
  (is (not (reg/register-create? (event/create-ticket {:ticket (random-uuid) :actor "a" :at t0
                                                       :title "x" :process :track})))))

;; ---------------------------------------------------------------- the id

(deftest the-register-id-is-a-function-of-the-root-set
  (let [a (reg/key-id (:key seb))
        b (reg/key-id (:key ana))]
    (is (= (reg/register-id [a b]) (reg/register-id [b a])) "order does not matter")
    (is (= (reg/register-id [a b]) (reg/register-id [a b a])) "repetition does not matter")
    (is (not= (reg/register-id [a]) (reg/register-id [a b])) "other roots, another register")
    (is (= 8 (.version ^java.util.UUID (reg/register-id [a]))))))

(defspec register-ids-are-deterministic-and-order-free 100
  (prop/for-all [seeds (gen/not-empty (gen/vector (gen/choose 0 200)))]
    (let [fprs (map #(reg/key-id (key-line %)) seeds)]
      (= (reg/register-id fprs) (reg/register-id (shuffle fprs))
         (reg/register-id (concat fprs fprs))))))

(deftest a-key-id-is-the-fingerprint-a-sidecar-names
  (let [dir (java.nio.file.Files/createTempDirectory "register-key" (make-array java.nio.file.attribute.FileAttribute 0))
        {:keys [public-key fingerprint]} (ck/generate! (str dir "/key"))]
    (is (= fingerprint (reg/key-id (ck/public-key-line public-key)))))
  (is (reg/fingerprint? (reg/key-id (:key seb))))
  (is (nil? (reg/key-id "not a key")))
  (is (nil? (reg/key-id touch-a)) "a security key signs no composite"))

(deftest a-touch-key-id-names-security-keys-alone
  (is (re-matches #"[0-9a-f]{64}" (reg/touch-key-id touch-a)))
  (is (not= (reg/touch-key-id touch-a) (reg/touch-key-id touch-b)))
  (is (some? (reg/touch-key-id (sk/public-line (sk/ecdsa-signer)))))
  (doseq [bad [nil 1 "" (:key seb) (str touch-a " comment")
               "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA=="]]
    (is (nil? (reg/touch-key-id bad)) (pr-str bad))))

;; ------------------------------------------------------------- genesis

(deftest a-genesis-signed-by-every-root-counts
  (let [{:keys [ticket create genesis]} (genesis-log [seb ana])
        r (fold ticket [create genesis] (signed genesis [seb ana]))]
    (is (= (:event/id genesis) (:genesis r)))
    (is (= [seb ana] (:authorities r)))
    (is (= (reg/roots [seb ana]) (:roots r)))
    (is (empty? (:problems r)))))

(deftest a-genesis-missing-one-roots-signature-credits-nothing
  (let [{:keys [ticket create genesis]} (genesis-log [seb ana])
        roles (edit ticket "seb" 2 [genesis] (reg/role-path :maintainer) ["seb"])
        r (fold ticket [create genesis roles] (signed genesis [seb] roles [seb]))]
    (is (nil? (:genesis r)))
    (is (empty? (:authorities r)))
    (is (empty? (:roles r)) "no genesis, so no edit counts")
    (is (= [:register/genesis-unsigned] (map :reason (:problems r))))))

(deftest a-genesis-whose-roots-do-not-hash-to-the-ticket-is-no-genesis
  (let [{:keys [create genesis]} (genesis-log [seb])
        other (id-for [ana])
        r (fold other [create genesis] (signed genesis [seb]))]
    (is (nil? (:genesis r)))))

(deftest a-genesis-by-an-actor-it-does-not-name-is-no-genesis
  (let [ticket (id-for [seb])
        c (create ticket)
        g (edit ticket "mallory" 1 [c] reg/path-authorities (auth seb))
        r (fold ticket [c g] (signed g [seb]))]
    (is (nil? (:genesis r)))))

(deftest a-genesis-with-a-touch-root-needs-the-presence-flag
  (let [{:keys [ticket create genesis]} (genesis-log [seb-touch])
        v (signed genesis [seb-touch])]
    (is (nil? (:genesis (fold ticket [create genesis] v))) "verified but untouched")
    (is (nil? (:genesis (fold ticket [create genesis] v :touched (touched touch-b genesis))))
        "touched on another security key")
    (is (nil? (:genesis (fold ticket [create genesis] #{} :touched (touched touch-a genesis))))
        "a touch alone is no signature")
    (is (= (:event/id genesis)
           (:genesis (fold ticket [create genesis] v :touched (touched touch-a genesis)))))))

(deftest a-malformed-authorities-value-is-no-genesis
  (doseq [bad [(auth) (auth {:actor "seb"}) (auth {:actor "s b" :key (:key seb)})
               (auth (assoc seb :touch true)) (auth (assoc seb :touch-key "yes"))
               (auth (assoc seb :touch-key (:key ana))) (auth (assoc seb :touch-key nil))
               (auth (update seb :key str " comment")) (auth {:actor "seb" :key touch-a}) (auth (assoc seb :extra 1)) (auth seb seb)
               (auth (assoc seb :pq-key "AAAA"))
               [seb] {:authorities [seb]} (assoc (auth seb) :extra 1)
               (assoc (auth seb) :threshold 0) (assoc (auth seb) :threshold 2)
               (assoc (auth seb) :threshold "1")]]
    (let [es (if (map? bad) (:authorities bad) bad)
          ticket (id-for (filterv map? es))
          c (create ticket)
          g (edit ticket "seb" 1 [c] reg/path-authorities bad)]
      (is (nil? (:genesis (fold ticket [c g] #{[(:event/id g) (fpr seb)]})))
          (pr-str bad)))))

(deftest two-differing-genesis-candidates-both-signed-are-refused
  (let [ticket (id-for [seb])
        c (create ticket)
        g1 (edit ticket "seb" 1 [c] reg/path-authorities (auth seb))
        g2 (edit ticket "seb" 2 [c] reg/path-authorities (auth seb-touch))
        r (fold ticket [c g1 g2] (signed g1 [seb] g2 [seb]) :touched (touched touch-a g2))]
    (is (nil? (:genesis r)))
    (is (some #{:register/several-genesis} (map :reason (:problems r))))))

;; ----------------------------------------------------------- later edits

(deftest an-authority-edit-counts
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        m (edit ticket "seb" 2 [genesis] (reg/role-path :maintainer) ["ana" "seb"])
        r (fold ticket [create genesis m] (signed genesis [seb] m [seb]))]
    (is (= {:maintainer {:members ["ana" "seb"]}} (:roles r)))
    (is (contains? (:credited r) (:event/id m)))))

(deftest an-edit-by-a-non-authority-does-not-count
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        m (edit ticket "ana" 2 [genesis] (reg/role-path :maintainer) ["ana"])
        r (fold ticket [create genesis m] (signed genesis [seb] m [ana]))]
    (is (empty? (:roles r)))
    (is (= [:register/not-an-authority] (map :reason (:uncredited r))))))

(deftest an-unsigned-edit-under-an-authoritys-name-does-not-count
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        m (edit ticket "seb" 2 [genesis] (reg/role-path :maintainer) ["mallory"])
        r (fold ticket [create genesis m] (signed genesis [seb]))]
    (is (empty? (:roles r)))
    (is (= [:register/bad-signature] (map :reason (:uncredited r))))))

(deftest an-edit-signed-by-an-unknown-key-does-not-count
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        m (edit ticket "seb" 2 [genesis] (reg/role-path :maintainer) ["mallory"])
        r (fold ticket [create genesis m] (signed genesis [seb] m [bob]))]
    (is (empty? (:roles r)))))

(deftest an-authority-key-signing-under-another-actor-name-does-not-count
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        m (edit ticket "ana" 2 [genesis] (reg/role-path :maintainer) ["ana"])
        r (fold ticket [create genesis m] (signed genesis [seb] m [seb]))]
    (is (empty? (:roles r)) "a signature is an authorship claim under the event's actor")))

(deftest touch-without-the-presence-flag-does-not-count
  (let [{:keys [ticket create genesis]} (genesis-log [seb-touch])
        m (edit ticket "seb" 2 [genesis] (reg/role-path :maintainer) ["seb"])
        v (signed genesis [seb-touch] m [seb-touch])
        r (fold ticket [create genesis m] v :touched (touched touch-a genesis))
        other (fold ticket [create genesis m] v
                    :touched (into (touched touch-a genesis) (touched touch-b m)))]
    (is (= (:event/id genesis) (:genesis r)))
    (is (empty? (:roles r)))
    (is (= [:register/untouched] (map :reason (:uncredited r))))
    (is (= [:register/untouched] (map :reason (:uncredited other))) "another security key's touch")
    (is (= {:maintainer {:members ["seb"]}}
           (:roles (fold ticket [create genesis m] v :touched (touched touch-a genesis m)))))))

(deftest an-edit-concurrent-with-the-genesis-does-not-count
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        m (edit ticket "seb" 2 [create] (reg/role-path :maintainer) ["seb"])
        r (fold ticket [create genesis m] (signed genesis [seb] m [seb]))]
    (is (empty? (:roles r)))
    (is (= [:register/before-genesis] (map :reason (:uncredited r))))))

(deftest a-malformed-membership-does-not-count
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        unsorted (edit ticket "seb" 2 [genesis] (reg/role-path :maintainer) ["seb" "ana"])
        pattern (edit ticket "seb" 3 [unsorted] (reg/role-path :maintainer) ["*"])
        r (fold ticket [create genesis unsorted pattern]
                (signed genesis [seb] unsorted [seb] pattern [seb]))]
    (is (empty? (:roles r)))
    (is (= #{:register/malformed-value} (set (map :reason (:uncredited r)))))))

(deftest a-new-authority-may-edit-once-added
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        add (edit ticket "seb" 2 [genesis] reg/path-authorities (auth seb ana))
        m (edit ticket "ana" 3 [add] (reg/role-path :ops) ["ana"])
        early (edit ticket "ana" 3 [genesis] (reg/role-path :ops) ["ana" "bob"])
        r (fold ticket [create genesis add m early]
                (signed genesis [seb] add [seb] m [ana] early [ana]))]
    (is (= {:ops {:members ["ana"]}} (:roles r)))
    (is (not (contains? (:credited r) (:event/id early)))
        "the authority set is the one among the edit's own ancestors")))

;; ------------------------------------------------------------ revocation

(deftest an-edit-dated-before-the-authority-change-it-builds-on-counts
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        add (edit ticket "seb" 5 [genesis] reg/path-authorities (auth seb ana))
        m (edit ticket "ana" 2 [add] (reg/role-path :ops) ["ana"])
        r (fold ticket [create genesis add m] (signed genesis [seb] add [seb] m [ana]))]
    (is (= {:ops {:members ["ana"]}} (:roles r)) "two authorities' clocks may differ")))

(deftest an-edit-the-removal-descends-from-keeps-counting
  (let [{:keys [ticket create genesis]} (genesis-log [seb ana])
        m (edit ticket "ana" 2 [genesis] (reg/role-path :ops) ["ana"])
        remove-ana (edit ticket "seb" 3 [m] reg/path-authorities (auth seb))
        r (fold ticket [create genesis m remove-ana]
                (signed genesis [seb ana] m [ana] remove-ana [seb]))]
    (is (= {:ops {:members ["ana"]}} (:roles r)))
    (is (= [seb] (:authorities r)))))

(deftest a-removed-keys-concurrent-edit-does-not-count
  (let [{:keys [ticket create genesis]} (genesis-log [seb ana])
        remove-ana (edit ticket "seb" 3 [genesis] reg/path-authorities (auth seb))
        fork (edit ticket "ana" 2 [genesis] (reg/role-path :ops) ["ana"])
        r (fold ticket [create genesis remove-ana fork]
                (signed genesis [seb ana] remove-ana [seb] fork [ana]))]
    (is (empty? (:roles r)) "dated before the removal, but the removal never saw it")
    (is (= [:register/revoked] (map :reason (:uncredited r))))))

(deftest a-removed-key-cannot-edit-after-the-removal
  (let [{:keys [ticket create genesis]} (genesis-log [seb ana])
        remove-ana (edit ticket "seb" 2 [genesis] reg/path-authorities (auth seb))
        late (edit ticket "ana" 3 [remove-ana] (reg/role-path :ops) ["ana"])
        r (fold ticket [create genesis remove-ana late]
                (signed genesis [seb ana] remove-ana [seb] late [ana]))]
    (is (empty? (:roles r)))))

(deftest a-removed-key-cannot-re-add-itself-on-a-fork
  (let [{:keys [ticket create genesis]} (genesis-log [seb ana])
        remove-ana (edit ticket "seb" 2 [genesis] reg/path-authorities (auth seb))
        coup (edit ticket "ana" 3 [genesis] reg/path-authorities (auth ana))
        r (fold ticket [create genesis remove-ana coup]
                (signed genesis [seb ana] remove-ana [seb] coup [ana]))]
    (is (not (contains? (:credited r) (:event/id coup))))))

(deftest replacing-a-touch-key-revokes-what-the-old-pair-signs-on-a-fork
  (let [{:keys [ticket create genesis]} (genesis-log [seb-touch])
        swap (edit ticket "seb" 2 [genesis] reg/path-authorities (auth (assoc seb :touch-key touch-b)))
        fork (edit ticket "seb" 2 [genesis] (reg/role-path :ops) ["ana"])
        after (edit ticket "seb" 3 [swap] (reg/role-path :dev) ["seb"])
        evs [create genesis swap fork after]
        r (fold ticket evs (signed genesis [seb] swap [seb] fork [seb] after [seb])
                :touched (into (touched touch-a genesis swap fork) (touched touch-b after)))]
    (is (= {:dev {:members ["seb"]}} (:roles r)))
    (is (= [[(:event/id fork) :register/revoked]] (map (juxt :event :reason) (:uncredited r))))))

;; ------------------------------------------------------------- conflicts

(deftest concurrent-memberships-resolve-to-their-intersection
  (let [{:keys [ticket create genesis]} (genesis-log [seb ana])
        a (edit ticket "seb" 2 [genesis] (reg/role-path :ops) ["bob" "seb"])
        b (edit ticket "ana" 2 [genesis] (reg/role-path :ops) ["ana" "seb"])
        r (fold ticket [create genesis a b] (signed genesis [seb ana] a [seb] b [ana]))]
    (is (= {:ops {:members ["seb"]}} (:roles r)))))

(defspec a-conflict-never-grants-what-one-side-withheld 100
  (prop/for-all [x (gen/set (gen/elements ["a" "b" "c" "d"]))
                 y (gen/set (gen/elements ["a" "b" "c" "d"]))]
    (let [{:keys [ticket create genesis]} (genesis-log [seb ana])
          ea (edit ticket "seb" 2 [genesis] (reg/role-path :ops) (vec (sort x)))
          eb (edit ticket "ana" 2 [genesis] (reg/role-path :ops) (vec (sort y)))
          members (set (get-in (fold ticket [create genesis ea eb]
                                     (signed genesis [seb ana] ea [seb] eb [ana]))
                               [:roles :ops :members]))]
      (and (set/subset? members x) (set/subset? members y)))))

(deftest a-later-edit-supersedes-an-earlier-one
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        a (edit ticket "seb" 2 [genesis] (reg/role-path :ops) ["ana" "seb"])
        b (edit ticket "seb" 3 [a] (reg/role-path :ops) ["seb"])
        r (fold ticket [create genesis a b] (signed genesis [seb] a [seb] b [seb]))]
    (is (= {:ops {:members ["seb"]}} (:roles r)) "a departure is expressible")))

;; ---------------------------------------------------------------- at

(deftest at-reads-the-register-as-it-stood
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        a (edit ticket "seb" 2 [genesis] (reg/role-path :ops) ["ana" "seb"])
        b (edit ticket "seb" 5 [a] (reg/role-path :ops) ["seb"])
        evs [create genesis a b]
        v (signed genesis [seb] a [seb] b [seb])]
    (is (= ["ana" "seb"] (get-in (fold ticket evs v :at (t 3)) [:roles :ops :members])))
    (is (= ["seb"] (get-in (fold ticket evs v :at (t 5)) [:roles :ops :members])))
    (is (nil? (:genesis (fold ticket evs v :at t0))) "before the genesis there is no register")))

(deftest a-backdated-edit-on-a-later-parent-is-not-read-early
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        a (edit ticket "seb" 5 [genesis] (reg/role-path :ops) ["seb"])
        b (edit ticket "seb" 2 [a] (reg/role-path :ops) ["ana" "seb"])
        r (fold ticket [create genesis a b] (signed genesis [seb] a [seb] b [seb]) :at (t 3))]
    (is (empty? (:roles r)))))

;; ------------------------------------------------------------- threshold

(defn- threshold-log
  "A register rooted in seb and ana under threshold 2."
  []
  (let [v {:threshold 2 :authorities [seb ana]}
        ticket (id-for [seb ana])
        c (create ticket)
        g (edit ticket "seb" 1 [c] reg/path-authorities v)]
    {:ticket ticket :create c :genesis g}))

(deftest the-threshold-is-part-of-the-register
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        r (fold ticket [create genesis] (signed genesis [seb]))]
    (is (= 1 (:threshold r))))
  (let [{:keys [ticket create genesis]} (threshold-log)
        r (fold ticket [create genesis] (signed genesis [seb ana]))]
    (is (= 2 (:threshold r)))
    (is (= (reg/roots [seb ana]) (:roots r)) "the threshold does not change the id")))

(deftest an-authority-change-needs-as-many-authorities-as-the-threshold
  (let [{:keys [ticket create genesis]} (threshold-log)
        add (edit ticket "seb" 2 [genesis] reg/path-authorities
                  {:threshold 2 :authorities [seb ana bob]})
        evs [create genesis add]]
    (testing "one signature is below the threshold"
      (let [r (fold ticket evs (signed genesis [seb ana] add [seb]))]
        (is (= [seb ana] (:authorities r)))
        (is (= [:register/below-threshold] (map :reason (:uncredited r))))))
    (testing "two signatures by the same authority are one"
      (is (= [seb ana] (:authorities (fold ticket evs (into (signed genesis [seb ana] add [seb])
                                                            #{[(:event/id add) (fpr seb)]}))))))
    (testing "a signature by a key the change adds does not count towards it"
      (is (= [seb ana] (:authorities (fold ticket evs (signed genesis [seb ana] add [seb bob]))))))
    (testing "two authorities in force carry it"
      (is (= [seb ana bob] (sort-by :key (:authorities (fold ticket evs (signed genesis [seb ana] add [seb ana])))))))
    (testing "without a signature under the event's actor it does not count"
      (let [ana-add (edit ticket "bob" 2 [genesis] reg/path-authorities
                          {:threshold 2 :authorities [seb ana bob]})]
        (is (= [seb ana] (:authorities (fold ticket [create genesis ana-add]
                                             (signed genesis [seb ana] ana-add [seb ana])))))))))

(deftest the-threshold-binds-only-authority-changes
  (let [{:keys [ticket create genesis]} (threshold-log)
        m (edit ticket "ana" 2 [genesis] (reg/role-path :ops) ["ana"])
        r (fold ticket [create genesis m] (signed genesis [seb ana] m [ana]))]
    (is (= {:ops {:members ["ana"]}} (:roles r)))))

(deftest a-removal-under-a-threshold-revokes-only-the-removed-keys-signature
  (let [{:keys [ticket create genesis]} (genesis-log [seb ana bob])
        raise (edit ticket "seb" 2 [genesis] reg/path-authorities
                    {:threshold 2 :authorities [seb ana bob]})
        ;; seb and bob add carol's key; concurrently seb removes bob
        carol {:actor "carol" :key (key-line 5)}
        add (edit ticket "seb" 3 [raise] reg/path-authorities
                  {:threshold 2 :authorities [seb ana bob carol]})
        drop-bob (edit ticket "seb" 3 [raise] reg/path-authorities
                       {:threshold 2 :authorities [seb ana]})
        evs [create genesis raise add drop-bob]
        base (signed genesis [seb ana bob] raise [seb])]
    (testing "the removal takes bob's signature away, so seb's alone is below the threshold"
      (is (not (contains? (:credited (fold ticket evs (into base (signed add [seb bob] drop-bob [seb ana]))))
                          (:event/id add)))))
    (testing "with ana's signature too the change keeps two that count"
      (is (contains? (:credited (fold ticket evs (into base (signed add [seb ana bob] drop-bob [seb ana]))))
                     (:event/id add))))))

(deftest concurrent-authority-sets-take-the-higher-threshold
  (let [{:keys [ticket create genesis]} (genesis-log [seb ana])
        a (edit ticket "seb" 2 [genesis] reg/path-authorities {:threshold 2 :authorities [seb ana]})
        b (edit ticket "ana" 2 [genesis] reg/path-authorities {:threshold 1 :authorities [seb ana]})
        r (fold ticket [create genesis a b] (signed genesis [seb ana] a [seb] b [ana]))]
    (is (= 2 (:threshold r)))
    (is (= [seb ana] (sort-by :key (:authorities r))))))

(defspec a-register-value-of-any-shape-is-judged-not-thrown-on 150
  (prop/for-all [v (gen/recursive-gen gen/container-type
                                      (gen/one-of [gen/small-integer gen/string-alphanumeric gen/boolean
                                                   (gen/elements [:actor :key :touch-key :threshold :authorities
                                                                  "seb" (:key seb) touch-a (fpr seb) nil])]))
                 path (gen/elements [reg/path-authorities reg/path-humans (reg/role-path :ops)])]
    (let [{:keys [ticket create genesis]} (genesis-log [seb])
          e (edit ticket "seb" 2 [genesis] path v)
          r (fold ticket [create genesis e] (signed genesis [seb] e [seb]))]
      (and (= (:event/id genesis) (:genesis r))
           (= (count (:uncredited r)) (if (contains? (:credited r) (:event/id e)) 0 1))))))

;; ------------------------------------------------------- humans and kinds

(deftest humans-are-pinned-by-composite-fingerprints
  (is (reg/humans-value? {"seb" [(fpr seb) (fpr ana)]}))
  (doseq [bad [{"seb" ["x"]} {"seb" ["SHA256:abc"]} {"seb" (fpr seb)} {"s b" [(fpr seb)]} [] nil]]
    (is (not (reg/humans-value? bad)) (pr-str bad))))

(deftest humans-come-from-the-register
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        h (edit ticket "seb" 2 [genesis] reg/path-humans {"seb" [(reg/key-id (:key seb))]})
        r (fold ticket [create genesis h] (signed genesis [seb] h [seb]))]
    (is (reg/human? r "seb"))
    (is (not (reg/human? r "claude")))))

(deftest a-humans-only-role-refuses-an-agent
  (let [register {:humans {"seb" ["x"]} :roles {:maintainer {:members ["claude" "seb"]}}}]
    (is (= {:maintainer {:members ["seb"]}}
           (reg/effective-roles {} register {:maintainer :humans})))
    (testing "a role no definition declares is :humans for the register's members"
      (is (= {:maintainer {:members ["seb"]}} (reg/effective-roles {} register {}))))
    (testing "an :anyone role keeps its agents"
      (is (= {:maintainer {:members ["claude" "seb"]}}
             (reg/effective-roles {} register {:maintainer :anyone}))))
    (testing "an undeclared role keeps the members its definition lists"
      (is (= {:handlers {:members ["bridge"]} :maintainer {:members ["seb"]}}
             (reg/effective-roles {:handlers {:members ["bridge"]}} register {}))))
    (testing "a role declared :humans drops the definition's agents too"
      (is (= {:handlers {:members [] :admits :humans} :maintainer {:members ["seb"]}}
             (reg/effective-roles {:handlers {:members ["bridge"] :admits :humans}}
                                  register {:handlers :humans}))))))

(deftest an-authority-signed-agent-in-a-humans-role-is-a-violation
  (let [{:keys [ticket create genesis]} (genesis-log [seb])
        h (edit ticket "seb" 2 [genesis] reg/path-humans {"seb" [(fpr seb)]})
        m (edit ticket "seb" 3 [h] (reg/role-path :maintainer) ["claude" "seb"])
        o (edit ticket "seb" 4 [m] (reg/role-path :dispatch) ["claude"])
        evs [create genesis h m o]
        r (fold ticket evs (signed genesis [seb] h [seb] m [seb] o [seb]))]
    (is (= [{:reason :register/agent-in-humans-role :event (:event/id m)
             :role :maintainer :actors ["claude"]}]
           (reg/kind-violations r evs {:maintainer :humans :dispatch :agents})))
    (is (= 2 (count (reg/kind-violations r evs {}))) "undeclared roles count as :humans")))

;; ----------------------------------------------------------- role kinds

(deftest role-kinds-take-the-strictest-declaration
  (let [p (fn [id roles] {:process/id id :process/roles roles})]
    (is (= {:maintainer :humans}
           (process/role-kinds [(p :a {:maintainer {:members [] :admits :anyone}})
                                (p :b {:maintainer {:members [] :admits :humans}})])))
    (is (= {:ops :anyone}
           (process/role-kinds [(p :a {:ops {:members [] :admits :agents}})
                                (p :b {:ops {:members [] :admits :anyone}})])))
    (is (= {} (process/role-kinds [(p :a {:ops {:members []}})])) "an undeclared role is absent")
    (is (= {} (process/role-kinds [(p :a {:ops {:members [] :admits :robots}})
                                   {:process/roles "junk"} nil])))
    (is (= {:ops {:agents [:a] :humans [:b]}}
           (process/role-kind-disagreements [(p :a {:ops {:members [] :admits :agents}})
                                             (p :b {:ops {:members [] :admits :humans}})
                                             (p :c {:ops {:members []}})])))))

(defspec the-strictest-kind-wins-whatever-the-order 100
  (prop/for-all [kinds (gen/not-empty (gen/vector (gen/elements process/role-kinds-by-strictness)))]
    (let [procs (map-indexed (fn [i k] {:process/id (keyword (str "p" i))
                                        :process/roles {:r {:members [] :admits k}}})
                             kinds)
          want (first (filter (set kinds) process/role-kinds-by-strictness))]
      (= {:r want} (process/role-kinds procs) (process/role-kinds (shuffle procs))))))

(deftest admits-is-validated-by-the-definition-schema
  (let [base {:process/id :p :process/version 1
              :process/stages [{:stage/id :a :guards []}]}]
    (doseq [k process/role-kinds-by-strictness]
      (is (process/valid? (assoc base :process/roles {:r {:members [] :admits k}}))))
    (is (not (process/valid? (assoc base :process/roles {:r {:members [] :admits :robots}}))))))

(deftest a-definition-without-admits-hashes-as-before
  ;; golden: the hash tik 73c9a2a9, which has no :admits, gives this definition
  (let [d {:process/id :golden :process/version 1
           :process/roles {:maintainer {:members ["seb"]}}
           :process/stages [{:stage/id :done :guards [[:signed-by :maintainer [:ok]]]}]}]
    (is (= "sha256-7001c251c0a2cb6acd9fa87056aa1c1788251c5ad7d92e49d4e1c4da72d532f4"
           (process/process-hash d)))))
