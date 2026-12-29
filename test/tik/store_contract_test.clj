;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.store-contract-test
  "ADR 0020 and part 7 of ADR 0050 as a test every backend must pass:
  append-only and idempotent by id, unordered reads, exact canonical bytes
  preserved (hash(stored bytes) = id, checked against RAW storage, not
  this code's parsing), identical derivation from either backend,
  add-only sidecars beside stored events, and the definition, trust-input
  and blob seams."
  (:require [briko.fs.fake :as fsfake]
            [tik.harness :as h]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.properties :as prop]
            [tik.canonical :as canonical]
            [tik.event :as event]
            [tik.gen-events :as ge]
            [tik.reduce :as red]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.store.sqlite :as sqlite]))

(defn- tmp
  "A fresh temporary directory named after `name`."
  [name]
  (str (h/temp-dir! name)))

(defn- backends
  "Each backend under test: its name, a fresh store and how to read its raw records."
  []
  [{:name "file"
    :store (fstore/file-store (tmp "tik-file"))
    :raw (fn [s tid]
           (for [^java.io.File f (.listFiles
                                  (io/file (:root s) "tickets" (str tid)
                                           "events"))
                 :when (str/ends-with? (.getName f) ".edn")]
             [(subs (.getName f) 0 (- (count (.getName f)) 4))
              (slurp f)]))}
   {:name "sqlite"
    :store (sqlite/sqlite-store (str (tmp "tik-sqlite") "/tik.db"))
    :raw (fn [s tid]
           (for [[id hex] (sqlite/raw-rows (:db s) tid)]
             [id (String. ^bytes (sqlite/hex->bytes hex) "UTF-8")]))}])

(defn- utf8 ^bytes [^String s] (.getBytes s "UTF-8"))

(defn- text [^bytes b] (when b (String. b "UTF-8")))

(defn- refusal
  "The :reason of the ex-info `f` throws, or ::returned when it returns."
  [f]
  (try (f) ::returned
       (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

(deftest both-backends-honor-the-contract
  (let [events (ge/ops->events [[:assert "seb" [:category] :technical 60]
                                [:assert "seb" [:severity] :high 120]
                                [:retract "seb" [:severity] nil 180]
                                [:attach "seb" [:category] nil 240]])
        tid (:event/ticket (first events))]
    (doseq [{:keys [name store raw]} (backends)]
      (testing name
        (testing "append is idempotent by id (union semantics)"
          (doseq [e (concat (shuffle events) events)]
            (store/append! store e))
          (is (= (count events) (count (store/events store tid)))))
        (testing "reads return the full set (order is the reducer's job)"
          (is (= (set (map :event/id events))
                 (set (map :event/id (store/events store tid))))))
        (testing "ticket-ids and has-event?"
          (is (= [tid] (store/ticket-ids store)))
          (is (every? #(store/has-event? store tid (:event/id %)) events))
          (is (not (store/has-event? store tid "sha256-0000")))
          (is (not-any? #(store/has-event? store (random-uuid) (:event/id %)) events)
              (str name ": has-event? answers for the ticket it names")))
        (testing "RAW stored bytes are the exact hashed region"
          (doseq [[id raw-bytes] (raw store tid)]
            (is (= id (str "sha256-" (canonical/sha256-hex raw-bytes)))
                (str name ": hash(stored bytes) = id"))))
        (testing "event-bytes returns those exact stored bytes"
          (doseq [[id raw-bytes] (raw store tid)]
            (is (= raw-bytes (String. ^bytes (store/event-bytes store tid id)
                                      "UTF-8"))
                (str name ": event-bytes = stored bytes"))))
        (testing "sidecars round-trip, and put is add-only by name"
          (let [id (:event/id (first events))
                sig (str id ".sig.aa")
                wit (str (:event/id (last events)) ".witness.bb")]
            (is (= :stored (store/put-sidecar! store tid sig (utf8 "sig-a"))))
            (is (= :stored (store/put-sidecar! store tid wit (utf8 "wit-b"))))
            (is (= #{sig wit} (set (store/sidecar-names store tid))))
            (is (= "sig-a" (text (store/read-sidecar store tid sig))))
            (is (nil? (store/read-sidecar store tid (str id ".sig.cc"))))
            (is (= :present (store/put-sidecar! store tid sig (utf8 "sig-a")))
                (str name ": the same bytes again are present"))
            (is (= :sidecar/exists
                   (refusal #(store/put-sidecar! store tid sig (utf8 "sig-a2"))))
                (str name ": a second sidecar under an existing name is refused"))
            (is (= "sig-a" (text (store/read-sidecar store tid sig)))
                (str name ": and the first one stays"))))))))

(defn- one-event-store
  "A backend's store holding one event, and that event."
  [{:keys [store]}]
  (let [e (first (ge/ops->events [[:assert "seb" [:category] :technical 60]]))]
    (store/append! store e)
    [store e]))

(defn- follow
  "A view of the tokens of `store`, kept as a reader keeps it: called, it
  asks what changed since its cursor and answers {:tokens :named}, every
  token it holds and the tickets the answer named."
  [store]
  (let [view (atom {:cursor nil :tokens {}})]
    (fn []
      (let [{:keys [cursor whole? tokens]} (store/changes-since store (:cursor @view))
            held (reduce-kv (fn [m t tok] (if tok (assoc m t tok) (dissoc m t)))
                            (if whole? {} (:tokens @view))
                            tokens)]
        (reset! view {:cursor cursor :tokens held})
        {:tokens held :named (set (keys tokens)) :whole? whole?}))))

(defn- ticket-event
  "A create event of ticket `t`, or an event of it that asserts `n`."
  ([t]
   (event/create-ticket {:ticket t :actor "seb" :title "t" :process :track
                         :at (java.time.Instant/parse "2026-12-01T00:00:00Z")}))
  ([t n parent]
   (event/assert-fact {:ticket t :actor "seb" :path [:n] :value n :parents #{(:event/id parent)}
                       :at (java.time.Instant/parse "2026-12-02T00:00:00Z")})))

(deftest every-backend-names-a-changed-ticket-by-a-new-token
  (doseq [{:keys [name store]} (backends)]
    (testing name
      (let [t (random-uuid)
            e (ticket-event t)
            e2 (ticket-event t 2 e)
            sig (str (:event/id e) ".sig.aa")
            changes (follow store)
            token #(get (:tokens (changes)) (str t))
            seen (atom [])
            moved! (fn [what]
                     (let [tok (token)]
                       (is (string? tok) what)
                       (is (= tok (store/change-token store t)) (str what ": the ticket's own read"))
                       (is (not= tok (peek @seen)) (str what " gives another token"))
                       (swap! seen conj tok)))
            same! (fn [what]
                    (is (= (peek @seen) (token) (store/change-token store t)) (str what " leaves the token")))]
        (is (nil? (store/change-token store t)) "a ticket the store does not hold has no token")
        (store/append! store e)
        (moved! "an append")
        (store/append! store e)
        (same! "a repeated append")
        (store/put-sidecar! store t sig (utf8 "s"))
        (moved! "a sidecar")
        (store/put-sidecar! store t sig (utf8 "s"))
        (same! "a repeated sidecar")
        (store/append! store (ticket-event (random-uuid)))
        (same! "a write to another ticket")
        (store/append! store e2)
        (moved! "a second event")
        (is (= [(:event/id e2)] (store/quarantine! store t [(:event/id e2)])))
        (moved! "a quarantine")
        (is (= 2 (count (:tokens (changes)))))))))

(deftest ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} the-tickets-a-backend-names-are-those-whose-inventory-changed
  (doseq [{:keys [name store]} (backends)]
    (testing name
      (let [rnd (java.util.Random. 20261225)
            tickets (vec (repeatedly 5 random-uuid))
            held (atom {})
            changes (follow store)
            step! (fn []
                    (let [t (nth tickets (.nextInt rnd 5))
                          es (get @held t)]
                      (case (if (empty? es) 0 (.nextInt rnd 5))
                        (0 1) (let [e (if (empty? es) (ticket-event t) (ticket-event t (.nextInt rnd 1000000) (first es)))]
                                (store/append! store e)
                                (swap! held update t (fnil conj []) e))
                        2 (store/append! store (nth es (.nextInt rnd (count es))))
                        3 (store/put-sidecar! store t (str (:event/id (nth es (.nextInt rnd (count es)))) ".sig.aa")
                                              (utf8 "s"))
                        4 (let [e (peek es)]
                            (store/quarantine! store t [(:event/id e)])
                            (swap! held update t pop)))))]
        (changes)
        (dotimes [round 80]
          (let [before (store/inventory store)
                tokens (:tokens (changes))
                ;; one step, so a ticket is touched exactly when its
                ;; inventory changes
                _ (step!)
                after (store/inventory store)
                changed (into #{} (filter #(not= (get before %) (get after %)))
                              (into (set (keys before)) (keys after)))
                {:keys [named whole?] :as answer} (changes)
                moved (into #{} (filter #(not= (get tokens %) (get (:tokens answer) %)))
                            (into (set (keys tokens)) (keys (:tokens answer))))]
            (is (= (into #{} (filter #(seq (:events (get after %)))) (keys after))
                   (set (keys (:tokens answer))))
                (str "round " round ": a token for every ticket that holds an event"))
            (if whole?
              (is (= (into #{} (filter #(or (seq (:events (get before %))) (seq (:events (get after %))))) changed)
                     moved)
                  (str "round " round ": the tokens that moved"))
              (is (= changed named) (str "round " round ": the tickets named")))))))))

(deftest every-backend-refuses-a-sidecar-it-cannot-place
  (doseq [{:keys [name] :as b} (backends)]
    (testing name
      (let [[store e] (one-event-store b)
            tid (:event/ticket e)
            other (last (ge/ops->events [[:assert "seb" [:other] 1 30]]))]
        (testing "a name outside the sidecar grammar"
          (doseq [n ["x.sig.aa" (str (:event/id e) ".edn") (str (:event/id e) ".sig.")
                     (str (:event/id e) ".sig.a/b") (str "../" (:event/id e) ".sig.aa")
                     (str (:event/id e) ".notes.aa") nil]]
            (is (= :sidecar/malformed-name
                   (refusal #(store/put-sidecar! store tid n (utf8 "s"))))
                (pr-str n))))
        (testing "a sidecar whose event the ticket does not hold"
          (is (= :sidecar/no-event
                 (refusal #(store/put-sidecar! store tid (str (:event/id other) ".sig.aa")
                                               (utf8 "s"))))))
        (testing "content that is no byte array"
          (is (= :store/malformed-bytes
                 (refusal #(store/put-sidecar! store tid (str (:event/id e) ".sig.aa") "s")))))
        (is (empty? (store/sidecar-names store tid)) "nothing refused was stored")))))

(deftest racing-sidecar-writers-store-exactly-one
  (doseq [{:keys [name] :as b} (backends)]
    (testing name
      (let [[store e] (one-event-store b)
            tid (:event/ticket e)
            sc (str (:event/id e) ".pqsig.ab12")
            writers 8
            gate (promise)
            results (mapv (fn [i]
                            (future @gate
                                    (try (store/put-sidecar! store tid sc (utf8 (str "sig-" i)))
                                         (catch clojure.lang.ExceptionInfo x (:reason (ex-data x))))))
                          (range writers))]
        (deliver gate true)
        (let [answers (frequencies (map deref results))]
          (is (= {:stored 1 :sidecar/exists (dec writers)} answers))
          (is (re-matches #"sig-[0-9]" (text (store/read-sidecar store tid sc)))))))))

(deftest every-backend-archives-definitions-by-their-hash
  (doseq [{:keys [name store]} (backends)]
    (testing name
      (let [a (utf8 (canonical/emit {:process/name :a :process/version 1}))
            b (utf8 (canonical/emit {:process/name :b :process/version 1}))
            ha (canonical/address-of-bytes a)
            hb (canonical/address-of-bytes b)]
        (is (= [] (vec (store/definition-hashes store))))
        (is (nil? (store/definition-bytes store ha)))
        (is (= :stored (store/put-definition! store ha a)))
        (is (= :present (store/put-definition! store ha a)))
        (is (= :stored (store/put-definition! store hb b)))
        (is (= (vec a) (vec (store/definition-bytes store ha))) "exact bytes round-trip")
        (is (= #{ha hb} (set (store/definition-hashes store))))
        (is (= :definition/mismatch (refusal #(store/put-definition! store ha b)))
            "bytes that do not hash to the name are refused")
        (is (= (vec a) (vec (store/definition-bytes store ha))))
        (doseq [h ["sha256-00" "../actors" (str/upper-case ha) nil]]
          (is (= :store/malformed-address (refusal #(store/put-definition! store h a))) (pr-str h))
          (is (= :store/malformed-address (refusal #(store/definition-bytes store h))) (pr-str h)))))))

(deftest every-backend-holds-trust-inputs-by-name
  (doseq [{:keys [name store]} (backends)]
    (testing name
      (is (= [] (vec (store/trust-input-names store))))
      (is (nil? (store/trust-input-bytes store "actors")))
      (store/put-trust-input! store "actors" (utf8 "seb ssh-ed25519 AAAA\n"))
      (store/put-trust-input! store "jwks/token.actions.githubusercontent.com.json" (utf8 "{}"))
      (store/put-trust-input! store "oidc.edn" (utf8 "{}"))
      (is (= ["actors" "jwks/token.actions.githubusercontent.com.json" "oidc.edn"]
             (vec (store/trust-input-names store))))
      (is (= "seb ssh-ed25519 AAAA\n" (text (store/trust-input-bytes store "actors"))))
      (store/put-trust-input! store "actors" (utf8 "seb ssh-ed25519 BBBB\n"))
      (is (= "seb ssh-ed25519 BBBB\n" (text (store/trust-input-bytes store "actors")))
          "the maintainer's edit replaces a trust input")
      (is (true? (store/delete-trust-input! store "oidc.edn")))
      (is (false? (store/delete-trust-input! store "oidc.edn")) "a second delete finds nothing")
      (is (true? (store/delete-trust-input! store "jwks/token.actions.githubusercontent.com.json")))
      (is (= ["actors"] (vec (store/trust-input-names store))))
      (is (nil? (store/trust-input-bytes store "oidc.edn")))
      (testing "a migration anchor and its signature are trust inputs"
        (let [a "anchors/2026-12-19T08:17:20Z.edn"
              s (str "anchors/2026-12-19T08:17:20Z.csig." (str/join (repeat 64 "a")))]
          (store/put-trust-input! store a (utf8 "{}"))
          (store/put-trust-input! store s (utf8 "sig"))
          (is (= ["actors" s a] (vec (store/trust-input-names store))))
          (is (= "sig" (text (store/trust-input-bytes store s))))
          (is (true? (store/delete-trust-input! store a)))
          (is (true? (store/delete-trust-input! store s)))))
      (doseq [n ["../actors" "jwks/../actors" "jwks/.json" "jwks/a/b.json" "tik.db" "anchors/x.edn" "anchors/../actors"
                 "tickets" "processes/x.edn" nil]]
        (is (= :trust/malformed-name (refusal #(store/put-trust-input! store n (utf8 "x"))))
            (pr-str n))
        (is (= :trust/malformed-name (refusal #(store/trust-input-bytes store n)))
            (pr-str n))
        (is (= :trust/malformed-name (refusal #(store/delete-trust-input! store n)))
            (pr-str n))))))

(deftest every-backend-stores-and-deletes-blobs-by-hash
  (doseq [{:keys [name store]} (backends)]
    (testing name
      (let [tid (random-uuid)
            other (random-uuid)
            a (utf8 "a comment")
            b (utf8 "another comment")
            ha (canonical/address-of-bytes a)
            hb (canonical/address-of-bytes b)]
        (is (= [] (vec (store/blob-hashes store tid))))
        (is (= :stored (store/put-blob! store tid ha a)))
        (is (= :present (store/put-blob! store tid ha a)))
        (is (= :stored (store/put-blob! store tid hb b)))
        (is (= "a comment" (text (store/blob-bytes store tid ha))))
        (is (= #{ha hb} (set (store/blob-hashes store tid))))
        (is (nil? (store/blob-bytes store other ha)) "blobs belong to their ticket")
        (is (= :blob/mismatch (refusal #(store/put-blob! store tid ha b))))
        (testing "a blob may be deleted, and its absence is reported"
          (is (true? (store/delete-blob! store tid ha)))
          (is (nil? (store/blob-bytes store tid ha)))
          (is (false? (store/delete-blob! store tid ha)))
          (is (= [hb] (vec (store/blob-hashes store tid)))))
        (is (= :store/malformed-address (refusal #(store/put-blob! store tid "../x" a))))))))

(deftest every-backend-lists-what-it-holds-by-ticket
  (doseq [{:keys [name store]} (backends)]
    (testing name
      (is (= {} (store/inventory store)))
      (let [a (ge/ops->events [[:assert "seb" [:a] 1 10] [:assert "seb" [:b] 2 20]])
            b [(h/seed-ticket! store {:at (java.time.Instant/parse "2026-01-01T00:00:00Z") :sign? false})]
            ta (:event/ticket (first a))
            tb (:event/ticket (first b))
            sc (str (:event/id (first a)) ".sig.aa")]
        (doseq [e a] (store/append! store e))
        (store/put-sidecar! store ta sc (utf8 "sig"))
        (let [inv (store/inventory store)]
          (is (= {(str ta) {:events (set (map :event/id a)) :sidecars #{sc}}
                  (str tb) {:events (set (map :event/id b)) :sidecars #{}}}
                 inv))
          (testing "and agrees with the reads it summarizes"
            (doseq [t [ta tb]]
              (is (= (set (map :event/id (store/events store t))) (get-in inv [(str t) :events])))
              (is (= (set (store/sidecar-names store t)) (get-in inv [(str t) :sidecars]))))))))))

(deftest a-file-stores-inventory-counts-packed-events
  (let [root (tmp "tik-pack-inventory")
        store (fstore/file-store root)
        events (ge/ops->events [[:assert "seb" [:a] 1 10] [:assert "seb" [:b] 2 20]])
        tid (:event/ticket (first events))]
    (doseq [e events] (store/append! store e))
    (fstore/pack! root tid)
    (is (= (set (map :event/id events)) (get-in (store/inventory store) [(str tid) :events])))))

(deftest a-sidecar-of-a-packed-event-is-placed-beside-its-pack
  (let [root (tmp "tik-pack-sidecar")
        store (fstore/file-store root)
        events (ge/ops->events [[:assert "seb" [:a] 1 10] [:assert "seb" [:b] 2 20]])
        tid (:event/ticket (first events))]
    (doseq [e events] (store/append! store e))
    (fstore/pack! root tid)
    (is (every? #(store/has-event? store tid (:event/id %)) events))
    (is (= :stored (store/put-sidecar! store tid (str (:event/id (first events)) ".sig.aa")
                                       (utf8 "sig"))))))

(deftest a-read-only-sqlite-store-refuses-every-seam-write
  (let [db (str (tmp "tik-sqlite-ro") "/tik.db")
        _ (sqlite/sqlite-store db)
        ro (sqlite/read-only-store db)
        b (utf8 "x")
        h (canonical/address-of-bytes b)]
    (is (= :store/read-only (refusal #(store/put-definition! ro h b))))
    (is (= :store/read-only (refusal #(store/put-trust-input! ro "actors" b))))
    (is (= :store/read-only (refusal #(store/delete-trust-input! ro "actors"))))
    (is (= :store/read-only (refusal #(store/put-blob! ro (random-uuid) h b))))
    (is (= :store/read-only (refusal #(store/delete-blob! ro (random-uuid) h))))
    (is (nil? (store/definition-bytes ro h)))))

(deftest file-store-event-bytes-survives-packing
  ;; pack! deletes the loose <id>.edn after folding it into events.pack;
  ;; event-bytes must return the pack slice, or verify/sign/witness see nil
  ;; for a still-present event (signatures endorse those exact bytes).
  (let [root (tmp "tik-pack")
        store (fstore/file-store root)
        events (ge/ops->events [[:assert "seb" [:category] :technical 60]
                                [:assert "seb" [:severity] :high 120]])
        tid (:event/ticket (first events))]
    (doseq [e events] (store/append! store e))
    (let [before (into {} (for [e events]
                            [(:event/id e)
                             (String. ^bytes (store/event-bytes store tid
                                                                (:event/id e))
                                      "UTF-8")]))]
      (fstore/pack! root tid)
      (doseq [e events]
        (is (= (before (:event/id e))
               (String. ^bytes (store/event-bytes store tid (:event/id e)) "UTF-8"))
            (str "event-bytes after pack for " (:event/id e)))
        (is (= (:event/id e)
               (str "sha256-" (canonical/sha256-hex (before (:event/id e)))))
            "the bytes still hash to the id")))))

(deftest file-store-skips-stray-non-ticket-entries
  ;; tickets/ may hold entries that are not tickets — a stray directory,
  ;; a .gitkeep. A ticket directory's name IS its uuid identity, so only a
  ;; uuid names a ticket; a non-uuid entry is skipped rather than throwing
  ;; from UUID/fromString and taking down every whole-store lens at once.
  (let [root (tmp "tik-stray")
        store (fstore/file-store root)
        e (first (ge/ops->events [[:assert "seb" [:category] :technical 60]]))
        tid (:event/ticket e)]
    (store/append! store e)
    (.mkdirs (io/file root "tickets" "not-a-uuid"))
    (.mkdirs (io/file root "tickets" ".git"))
    (spit (io/file root "tickets" ".gitkeep") "x")
    (is (= [tid] (store/ticket-ids store))
        "only the uuid-named directory names a ticket; strays are skipped")))

(deftest sqlite-db-errors-fail-well-not-as-a-bug
  ;; the embedded driver surfaces db problems as SQLException; the store
  ;; turns every one — opening the connection or running a statement —
  ;; into a data-carrying ex-info, never a raw throw reported as an
  ;; internal bug. A garbage (non-database) file is one such case.
  (let [f (str (tmp "tik-badsqlite") "/x.db")]
    (spit (io/file f) "this is not a sqlite database")
    (is (thrown-with-msg?
         clojure.lang.ExceptionInfo #"SQLite error"
         (sqlite/sqlite-store f)))))

(defspec ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} backends-derive-identically 30
  (prop/for-all [events ge/gen-events]
    (let [[a b] (backends)
          tid (:event/ticket (first events))]
      (doseq [e events]
        (store/append! (:store a) e)
        (store/append! (:store b) e))
      (= (red/ticket-state (store/events (:store a) tid))
         (red/ticket-state (store/events (:store b) tid))))))

(deftest packing-is-all-or-nothing
  ;; pack! deletes the loose events on the strength of the pack being
  ;; installed. An install that does not happen must leave them alone —
  ;; the failure mode being guarded is an index describing a pack that is
  ;; not there, with no originals left to rebuild from.
  (let [{:keys [root store]} (h/temp-store!)
        events (ge/ops->events [[:assert "seb" [:category] :technical 60]
                                [:assert "seb" [:severity] :high 90]])
        tid (:event/ticket (first events))]
    (doseq [e events] (store/append! store e))
    (let [dir (io/file root "tickets" (str tid) "events")
          loose #(count (filter (fn [^java.io.File f]
                                  (str/ends-with? (.getName f) ".edn"))
                                (.listFiles dir)))
          before (loose)]
      (is (pos? before))
      (testing "a failing install leaves every loose event in place"
        (is (= :briko.fs/failed
               (try (fstore/pack! root tid {:ops (fsfake/failing :move 1)})
                    (catch clojure.lang.ExceptionInfo e (:type (ex-data e))))))
        (is (= before (loose)) "loose events survive a failed pack")
        (is (= (count events) (count (store/events store tid)))
            "and the ticket still reads back in full"))
      (testing "a successful install consolidates and still reads back"
        (fstore/pack! root tid)
        (is (zero? (loose)))
        (is (= (count events) (count (store/events store tid))))))))

(deftest a-torn-event-file-heals-on-the-next-append
  (let [root (tmp "tik-torn")
        store (fstore/file-store root)
        events (ge/ops->events [[:assert "seb" [:category] :technical 60]])
        tid (:event/ticket (first events))
        e (last events)
        f (io/file root "tickets" (str tid) "events" (str (:event/id e) ".edn"))]
    (doseq [x events] (store/append! store x))
    (let [good (slurp f)]
      (spit f (subs good 0 (quot (count good) 2)))
      (testing "re-appending the same event replaces the torn bytes"
        (store/append! store e)
        (is (= good (slurp f))))
      (testing "and the ticket reads back"
        (is (= (count events) (count (store/events store tid))))))))

(deftest an-append-leaves-no-partial-file-under-the-event-name
  (let [root (tmp "tik-atomic")
        store (fstore/file-store root)
        events (ge/ops->events [[:assert "seb" [:category] :technical 60]])
        tid (:event/ticket (first events))
        e (last events)
        dir (io/file root "tickets" (str tid) "events")]
    (store/append! store (first events))
    (is (= :briko.fs/failed
           (try (store/append! (fstore/file-store root {:ops (fsfake/failing :move 1)}) e)
                (catch clojure.lang.ExceptionInfo x (:type (ex-data x))))))
    (is (not (.exists (io/file dir (str (:event/id e) ".edn"))))
        "a failed write never leaves a file under the event's name")
    (is (= 1 (count (store/events store tid))) "the ticket still reads back")))

(deftest a-repack-interrupted-before-the-index-loses-nothing
  (let [root (tmp "tik-repack")
        store (fstore/file-store root)
        events (vec (sort-by :event/id
                             (ge/ops->events [[:assert "seb" [:a] 1 10] [:assert "seb" [:b] 2 20]
                                              [:assert "seb" [:c] 3 30] [:assert "seb" [:d] 4 40]])))
        tid (:event/ticket (first events))
        [small large] (split-at 3 events)
        original (into {} (for [e events] [(:event/id e) (canonical/emit (dissoc e :event/id))]))
        read-back #(into {} (for [e (store/events store tid)]
                              [(:event/id e) (String. ^bytes (store/event-bytes store tid (:event/id e)) "UTF-8")]))]
    (doseq [e large] (store/append! store e))
    (fstore/pack! root tid)
    (doseq [e small] (store/append! store e))
    (testing "a re-pack that dies before its index is installed"
      (let [ops (fsfake/failing :move 2)]
        (is (= :briko.fs/failed
               (try (fstore/pack! root tid {:ops ops})
                    (catch clojure.lang.ExceptionInfo e (:type (ex-data e))))))
        (is (= [:move :move] (mapv first (filter #(= :move (first %)) (fsfake/steps ops))))
            "the pack was installed and the index was not"))
      (is (= original (read-back)) "every event reads back with its own bytes"))
    (testing "and the next pack completes from that state"
      (is (= (count events) (:packed (fstore/pack! root tid))))
      (is (= original (read-back))))))

(deftest a-slice-that-does-not-hash-to-its-id-fails-well
  (let [root (tmp "tik-slice")
        store (fstore/file-store root)
        events (ge/ops->events [[:assert "seb" [:a] 1 10] [:assert "seb" [:b] 2 20]])
        tid (:event/ticket (first events))
        dir (io/file root "tickets" (str tid) "events")]
    (doseq [e events] (store/append! store e))
    (fstore/pack! root tid)
    (let [idx (io/file dir "events.pack.idx")
          {:keys [entries] :as index} (fstore/read-pack-index dir)
          [a b] entries]
      ;; swap two ids: offsets still slice valid EDN, under the wrong names
      (spit idx (pr-str (assoc index :entries [(assoc a :id (:id b)) (assoc b :id (:id a))])))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not hash to"
                            (doall (store/events store tid)))))))

(deftest a-file-a-killed-write-staged-is-no-sidecar
  (let [root (tmp "tik-staged")
        store (fstore/file-store root)
        e (first (ge/ops->events [[:assert "seb" [:category] :technical 60]]))
        tid (:event/ticket e)
        sidecar (str (:event/id e) ".sig.0123456789abcdef")]
    (store/append! store e)
    (store/put-sidecar! store tid sidecar (.getBytes "sig" "UTF-8"))
    (spit (io/file root "tickets" (str tid) "events"
                   (str "." sidecar ".briko-" (str/join (repeat 32 "a")) ".tmp"))
          "torn")
    (is (= [sidecar] (store/sidecar-names store tid)))))
