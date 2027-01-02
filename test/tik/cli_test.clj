;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more in a build slot of the Mac mini"} tik.cli-test
  "The porcelain's parsing contract — the H9 surface: values people
  actually type must round-trip without EDN knowledge."
  (:require [tik.harness :as h]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli :as cli]
            [tik.cli-core]
            [tik.bridge]
            [tik.storeops]
            [tik.args :as args]
            [tik.event :as event]
            [tik.store.protocol :as store]))

(def parse-value args/parse-value)
(def parse-args args/parse-args)

(deftest flags_accept_the_equals_form
  ;; --flag=value is the near-universal CLI convention; parse-args must
  ;; bind :flag to the value, not the junk key :flag=value. Parsing it
  ;; wrong silently drops authorship (--actor), the signing key (--key),
  ;; or the derivation clock (--at) and falls back exit-0, no diagnostic.
  (testing "the value rides in the same token"
    (is (= {:actor "alice"} (:opts (parse-args ["set" "id" "n=1" "--actor=alice"]))))
    (is (= {:format "json"} (:opts (parse-args ["ls" "--format=json"]))))
    (is (= {:key "/p/k"} (:opts (parse-args ["set" "id" "--key=/p/k"])))))
  (testing "positionals carrying = (key=value facts) are untouched"
    (is (= ["set" "id" "note=hi"]
           (:pos (parse-args ["set" "id" "note=hi" "--actor=alice"])))))
  (testing "the space form still works, and a bare flag is boolean true"
    (is (= {:actor "bob"} (:opts (parse-args ["next" "--actor" "bob"]))))
    (is (= {:apply true} (:opts (parse-args ["plan" "--apply"])))))
  (testing "an empty value (--flag=) is the empty string, not a junk key"
    (is (= {:title ""} (:opts (parse-args ["new" "--title="]))))))

(deftest switches_never_take_the_next_token
  (testing "a switch before a positional leaves the positional alone"
    (is (= {:pos ["review" "00c050ab" "10c97fae"] :opts {:yes true}}
           (parse-args ["review" "--yes" "00c050ab" "10c97fae"])))
    (is (= {:pos ["review" "review.verdict=approved" "00c050ab"] :opts {:list true}}
           (parse-args ["review" "review.verdict=approved" "--list" "00c050ab"])))
    (is (= {:pos ["verify" "0a52622f"] :opts {:changed true}}
           (parse-args ["verify" "--changed" "0a52622f"])))
    (is (= {:pos ["ls" "x"] :opts {:all true :long true}}
           (parse-args ["ls" "--all" "--long" "x"]))))
  (testing "a switch keeps the equals form"
    (is (= {:yes "true"} (:opts (parse-args ["review" "--yes=true"])))))
  (testing "a valued flag still takes the next token"
    (is (= {:pos ["review" "00c050ab"] :opts {:yes true :key "/k"}}
           (parse-args ["review" "--yes" "--key" "/k" "00c050ab"])))
    (is (= {:actor "bob"} (:opts (parse-args ["next" "--actor" "bob"]))))
    (is (= {:links ":stage"} (:opts (parse-args ["status" "--links" ":stage"])))
        "--links takes an optional value, so it is no switch"))
  (testing "every switch is a flag some command reads"
    (is (empty? (remove (set @#'cli/known-flags) args/switch-flags)))))

(deftest values_people_actually_type
  (testing "one complete EDN form stays EDN"
    (is (= 120 (parse-value "120")))
    (is (= :green (parse-value ":green")))
    (is (= "quoted" (parse-value "\"quoted\"")))
    (is (= [1 2] (parse-value "[1 2]"))))
  (testing "bare single words become keywords (facts over strings)"
    (is (= :billing (parse-value "billing")))
    (is (= :tik-author (parse-value "tik-author"))))
  (testing "everything else is the literal string, never a die"
    (is (= "tik author: guided interview" (parse-value "tik author: guided interview")))
    (is (= "31ffd53" (parse-value "31ffd53")))
    (is (= "hello world" (parse-value "hello world")))
    (is (= "a,b{" (parse-value "a,b{")))))

(defn- in
  "run-argv against a fresh store: the private root accessor is
  redirected at its var so every command resolves the temp dir, no
  TIK_ROOT env needed."
  [root & argv]
  (with-redefs-fn {#'tik.cli-core/root (constantly (str root))}
    (fn [] (cli/run-argv (mapv str argv)))))

(deftest run_argv_is_the_in_process_entry_point
  ;; the second entry beside -main: same dispatch, output captured, and
  ;; every exit! trapped into a CODE instead of killing the process —
  ;; this is what lets a test or an embedder drive the whole CLI without
  ;; a subprocess
  (let [root (h/temp-dir! "tik-runargv")]
    (System/setProperty "user.name" "tester")
    (testing "a successful command returns exit 0 and captures stdout"
      (let [_ (in root "new" "track" "--title" "in-process ticket")
            r (in root "ls" "--edn")]
        (is (zero? (:exit r)))
        (is (str/includes? (:out r) "in-process ticket"))))
    (testing "a die (unknown id) is trapped: nonzero exit, message on err"
      (let [r (in root "explain" "nomatch" "--edn")]
        (is (= 1 (:exit r)))
        (is (str/includes? (:err r) "no ticket starting with"))
        (is (str/blank? (:out r)))))
    (testing "a gated refusal is trapped with the frontier's exit code"
      (let [id (-> (in root "ls" "--edn") :out
                   (str/split #"[^0-9a-f-]") (->> (filter #(= 36 (count %))))
                   first)
            r (in root "agent" "set" id "x=1" "--actor" "outsider")]
        (is (= 3 (:exit r)))
        (is (re-find #"REFUSED|admissible|not admitted"
                     (str (:out r) (:err r))))))
    (testing "an unknown command does not throw out of the process"
      (let [r (in root "no-such-command")]
        (is (integer? (:exit r)))
        (is (str/includes? (str (:out r) (:err r)) "not a command"))))))

(deftest an_unknown_flag_stops_the_command_instead_of_widening_it
  ;; parse-args puts an unrecognised token in :opts and leaves :pos
  ;; empty — and empty :pos means "the whole store" to probe, ls and
  ;; verify. So a misread argument does not narrow a command, it widens
  ;; it to every ticket: `tik probe --help` swept the store and wrote
  ;; signed facts. Nothing may run until the arguments are understood.
  (let [root (h/temp-dir! "tik-unknownflag")]
    (System/setProperty "user.name" "tester")
    (testing "the flag is named, and nothing ran"
      (let [r (in root "probe" "--typo")]
        (is (= 1 (:exit r)))
        (is (re-find #"unknown flag --typo" (str (:out r) (:err r))))
        (is (re-find #"nothing ran" (str (:out r) (:err r))))
        (is (not (re-find #"derived from the world" (:out r))))))
    (testing "several unknown flags are all named at once"
      (let [r (in root "ls" "--nope" "--alsonope")]
        (is (= 1 (:exit r)))
        (is (re-find #"--alsonope, --nope" (str (:out r) (:err r))))))
    (testing "--help on a command prints usage and does NOT run it"
      (let [r (in root "probe" "--help")]
        (is (zero? (:exit r)))
        (is (re-find #"tik probe" (:out r)))
        (is (not (re-find #"derived from the world" (:out r))))))
    (testing "a known flag still reaches its command"
      (let [r (in root "ls" "--edn")]
        (is (zero? (:exit r)))))))

(deftest a-valued-flag-without-a-value-stops-the-command
  (let [root (h/temp-dir! "tik-novalue")]
    (System/setProperty "user.name" "tester")
    (in root "new" "track" "--title" "x")
    (let [id (-> (in root "ls" "--edn") :out
                 (str/split #"[^0-9a-f-]") (->> (filter #(= 36 (count %))))
                 first)
          events-before (:out (in root "log" id))]
      (doseq [argv [["retract" id "x" "--reason"]
                    ["dispute" id "x" "--reason" "--actor" "tester"]
                    ["status" id "--at"]
                    ["dupes" "--threshold"]
                    ["bundle" id "--out"]]]
        (let [r (apply in root argv)]
          (is (= 1 (:exit r)) (pr-str argv))
          (is (re-find #"--\S+ needs a value" (str (:out r) (:err r))) (pr-str argv))
          (is (not (re-find #"unexpected error" (str (:out r) (:err r)))) (pr-str argv))))
      (is (= events-before (:out (in root "log" id))) "nothing was written"))
    (testing "a switch still stands alone, and --flag=value still binds"
      (is (zero? (:exit (in root "ls" "--all"))))
      (is (zero? (:exit (in root "ls" "--format=edn")))))))

(deftest a-missing-or-malformed-positional-fails-well
  (let [root (h/temp-dir! "tik-positional")]
    (System/setProperty "user.name" "tester")
    (in root "new" "track" "--title" "x")
    (let [id (-> (in root "ls" "--edn") :out
                 (str/split #"[^0-9a-f-]") (->> (filter #(= 36 (count %))))
                 first)
          log-before (:out (in root "log" id))]
      (doseq [argv [["test"] ["sim"] ["attach" id]
                    ["work" "record" id] ["work" "record" id "notedn{"] ["work" "record" id "42"]
                    ["agent" "set" id "outcome" "--actor" "tester"]
                    ["dupes" "--threshold" "abc"]
                    ["whatif" id "outcome"]]]
        (let [r (apply in root argv)
              out (str (:out r) (:err r))]
          (is (= 1 (:exit r)) (pr-str argv))
          (is (not (str/blank? out)) (pr-str argv))
          (is (h/clean-output? out) (str (pr-str argv) "\n" out))
          (is (not (re-find #"unexpected error|bug in tik" out)) (str (pr-str argv) "\n" out))))
      (is (= log-before (:out (in root "log" id))) "nothing was written"))))

(deftest every-flag-a-command-reads-reaches-it
  (let [root (h/temp-dir! "tik-readflags")]
    (System/setProperty "user.name" "tester")
    (in root "new" "track" "--title" "x")
    (let [id (-> (in root "ls" "--edn") :out
                 (str/split #"[^0-9a-f-]") (->> (filter #(= 36 (count %))))
                 first)
          f (doto (io/file (str root) "note.txt") (spit "n"))
          pricing (doto (io/file (str root) "p.edn") (spit "{}"))]
      (doseq [argv [["attach" id (str f) "--derived-from" "sha256-abc"]
                    ["work" "week" "--actor" "tester" "--sign"]
                    ["work" "cost" "--pricing" (str pricing)]]]
        (let [r (apply in root argv)]
          (is (not (re-find #"unknown flag" (str (:out r) (:err r)))) (pr-str argv))
          (is (not (re-find #"needs a value" (str (:out r) (:err r)))) (pr-str argv)))))))

(deftest no-command-reads-a-flag-check-flags-refuses
  ;; identity_trust's binding-status and bundle's re-derive take internal
  ;; options maps whose keys are not all CLI flags
  (let [internal #{"leeway" "policy" "key-commitment" "register-root"}
        read (into #{}
                   (comp (filter #(str/ends-with? (.getName ^java.io.File %) ".clj"))
                         (mapcat #(re-seq #"\(:([a-z][a-z-]*) opts\)" (slurp %)))
                         (map second))
                   (file-seq (io/file "cli")))]
    (is (empty? (remove (some-fn @#'tik.cli/known-flags internal) read)))))

(deftest an-omitted-ticket-id-is-asked-for-not-guessed
  (let [root (h/temp-dir! "tik-noid")]
    (System/setProperty "user.name" "tester")
    (in root "new" "track" "--title" "the only one")
    (let [id (-> (in root "ls" "--edn") :out
                 (str/split #"[^0-9a-f-]") (->> (filter #(= 36 (count %))))
                 first)
          log-before (:out (in root "log" id))]
      (doseq [argv [["comment"] ["status"] ["explain"] ["comment" ""]]]
        (let [r (apply in root argv)]
          (is (= 1 (:exit r)) (pr-str argv))
          (is (re-find #"which ticket" (str (:out r) (:err r))) (pr-str argv))))
      (testing "a comment needs text"
        (let [r (in root "comment" id)]
          (is (= 1 (:exit r)))
          (is (re-find #"comment needs text" (str (:out r) (:err r))))))
      (is (= log-before (:out (in root "log" id))) "nothing was written"))))

(deftest actor_add_rejects_a_name_that_would_corrupt_the_registry
  ;; the name is written verbatim into the OpenSSH allowed-signers file;
  ;; whitespace/quote/newline would split it into a second attacker-shaped
  ;; line or widen the namespace restriction. Reject before writing.
  (let [root (h/temp-dir! "tik-actorname")]
    (with-redefs-fn {#'tik.cli-core/root (constantly (str root))}
      (fn []
        (doseq [bad ["evil namespaces=\"*\"" "two words" "line\nbreak" "quote\"x" "*" "seb,ci" "!seb"]]
          (let [r (cli/run-argv ["actor" "add" bad "k.pub"])]
            (is (= 1 (:exit r)) (pr-str bad))
            (is (re-find #"invalid actor name" (str (:out r) (:err r)))
                (pr-str bad))))
        (is (not (.exists (io/file root "actors")))
            "no corrupt registry line was written")))))

(deftest oidc_password_prefers_a_secret_source_over_argv
  ;; the resource-owner password must not ride in argv (ps/proc); it
  ;; resolves — through the unified briko.secret resolver — from a password
  ;; manager command, a file, the environment, or (last, with a warning)
  ;; a literal flag. nil when none is given (the caller uses device flow).
  (let [resolve-pw #'tik.bridge/resolve-oidc-password]
    (testing "--password-command runs a secret manager (first line)"
      (is (= "pwFromPass"
             (resolve-pw {:password-command "printf 'pwFromPass\\nmeta'"}))))
    (testing "--password-file reads the file's first line"
      (let [f (io/file (h/temp-dir! "tik-oidcpw") "pw")]
        (spit f "pwFromFile\n")
        (is (= "pwFromFile" (resolve-pw {:password-file (str f)})))))
    (testing "a literal --password still works, but warns to stderr"
      (let [err (java.io.StringWriter.)]
        (binding [*err* err]
          (is (= "literalpw" (resolve-pw {:password "literalpw"}))))
        (is (re-find #"visible to other users" (str err)))))
    (testing "the command source wins over a literal when both are given"
      (binding [*err* (java.io.StringWriter.)]
        (is (= "cmdWins"
               (resolve-pw {:password-command "printf cmdWins"
                            :password "literalpw"})))))
    (testing "nothing given -> nil (device flow)"
      (is (nil? (resolve-pw {}))))))

(deftest recur_is_idempotent_per_period
  ;; recurrence is porcelain, not a kernel scheduler (§19): `recur` mints
  ;; the current period's ticket ONLY if none already carries that period
  ;; fact — so a cron/timer can fire it repeatedly and a missed run
  ;; self-heals, all without tik storing or enforcing a schedule.
  (let [root (h/temp-dir! "tik-recur")]
    (System/setProperty "user.name" "tester")
    (testing "first fire mints; a repeat fire for the same period is a no-op"
      (is (re-find #"created track for 2026-W29"
                   (:out (in root "recur" "track" "--period" "2026-W29"))))
      (is (re-find #"already have track for 2026-W29"
                   (:out (in root "recur" "track" "--period" "2026-W29")))))
    (testing "a new period mints again"
      (is (re-find #"created track for 2026-W30"
                   (:out (in root "recur" "track" "--period" "2026-W30")))))
    (testing "exactly one ticket per period — no duplicate from re-fires"
      (let [edn (:out (in root "ls" "--all" "--edn"))]
        (is (= 1 (count (re-seq #"2026-W29" edn))))
        (is (= 1 (count (re-seq #"2026-W30" edn))))))
    (testing "the kernel has no clock, so --period is required"
      (let [r (in root "recur" "track")]
        (is (= 1 (:exit r)))
        (is (re-find #"needs --period" (str (:out r) (:err r))))))))

(deftest recur_mints_byte_identical_events_on_independent_stores
  ;; the leaderless exactly-once property: two backends that cannot see
  ;; each other (separate stores, no sync) firing recur for the SAME
  ;; (process, period) mint BYTE-IDENTICAL events — same deterministic
  ;; ticket id AND same content-addressed event ids — so a later union
  ;; merge keeps ONE ticket with no lock, leader, or single writer. This
  ;; is what removes the last coordination point from a horizontally
  ;; scaled backend.
  (System/setProperty "user.name" "tester")
  (let [rootA (h/temp-dir! "tik-recurA")
        rootB (h/temp-dir! "tik-recurB")
        ;; the deterministic per-store identity: asserts exactly one ticket,
        ;; sorts event names — never depends on `.listFiles` order.
        fingerprint h/sole-ticket-fingerprint]
    (doseq [root [rootA rootB]]
      (is (re-find #"created track for 2026-W29"
                   (:out (in root "recur" "track" "--period" "2026-W29"
                             "--actor" "tik-backend")))))
    (is (= (fingerprint rootA) (fingerprint rootB))
        "same (process, period) → identical ticket id and event ids across nodes")
    (testing "a different period diverges (no accidental id collision)"
      (let [rootC (h/temp-dir! "tik-recurC")]
        (in rootC "recur" "track" "--period" "2026-W30" "--actor" "tik-backend")
        (is (not= (first (fingerprint rootA)) (first (fingerprint rootC))))))
    (testing "a different delegate or title mints a different ticket, never
              a second create event under the same id"
      (doseq [args [["--actor" "other-backend"]
                    ["--actor" "tik-backend" "--title" "weekly sync"]]]
        (let [root (h/temp-dir! "tik-recurD")]
          (apply in root "recur" "track" "--period" "2026-W29" args)
          (is (not= (first (fingerprint rootA)) (first (fingerprint root)))
              (pr-str args)))))))

(deftest recur_pins_its_id_to_the_definition
  ;; the create event pins the process hash, so two replicas holding
  ;; different definitions under one name mint different tickets
  (System/setProperty "user.name" "tester")
  (let [[a b] (repeatedly 2 #(h/temp-dir! "tik-recurH"))
        proc {:process/id :weekly :process/version 1
              :process/guard-vocab 1 :lint {:runbooks :off}
              :process/stages [{:stage/id :open :guards []}]}]
    (doseq [[root p] [[a proc]
                      [b (assoc proc :process/purpose "a later revision")]]]
      (.mkdirs (io/file root "processes"))
      (spit (io/file root "processes" "weekly.edn") (pr-str p))
      (is (re-find #"created weekly for 2026-W29"
                   (:out (in root "recur" "weekly" "--period" "2026-W29"
                             "--actor" "tik-backend")))))
    (is (not= (first (h/sole-ticket-fingerprint a))
              (first (h/sole-ticket-fingerprint b))))))

(deftest recur_refuses_a_valueless_option
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! "tik-recurV")]
    (doseq [args [["--period"] ["--period" "2026-W29" "--title"]]]
      (let [r (apply in root "recur" "track" args)]
        (is (= 1 (:exit r)) (pr-str args))
        (is (h/clean-output? (str (:out r) (:err r))) (pr-str args))))))

(deftest recur_derives_a_deterministic_period_start
  ;; porcelain (never the kernel) parses the ISO period forms schedules
  ;; fire on into a canonical UTC start instant, so `:at` is deterministic
  ;; and the minted events stay byte-identical across nodes. The happy
  ;; forms are pure; the refusals (a freeform label with no --at, an
  ;; out-of-range component) die, so they run through the CLI where exit
  ;; is trapped into a code.
  (let [ps #'tik.storeops/period-start
        inst #(java.time.Instant/parse %)]
    (testing "the ISO forms parse to their UTC period start"
      (is (= (inst "2026-01-01T00:00:00Z") (ps "2026" nil)))
      (is (= (inst "2026-07-01T00:00:00Z") (ps "2026-Q3" nil)))
      (is (= (inst "2026-07-01T00:00:00Z") (ps "2026-07" nil)))
      (is (= (inst "2026-07-14T00:00:00Z") (ps "2026-07-14" nil)))
      ;; ISO week 29 of 2026 begins Monday 2026-07-13
      (is (= (inst "2026-07-13T00:00:00Z") (ps "2026-W29" nil))))
    (testing "--at pins any freeform label deterministically"
      (is (= (inst "2026-07-14T09:00:00Z")
             (ps "nightly-42" "2026-07-14T09:00:00Z")))))
  (System/setProperty "user.name" "tester")
  (let [root (h/temp-dir! "tik-recurps")]
    (testing "a freeform label with no --at is refused, not guessed"
      (let [r (in root "recur" "track" "--period" "nightly-42")]
        (is (= 1 (:exit r)))
        (is (re-find #"not a recognized calendar label" (str (:out r) (:err r))))))
    (testing "an out-of-range component fails cleanly, never a raw exception"
      (let [r (in root "recur" "track" "--period" "2026-13")]
        (is (= 1 (:exit r)))
        (is (re-find #"out-of-range date component" (str (:out r) (:err r))))))
    (testing "--at pins a freeform label end to end"
      (is (re-find #"created track for nightly-42"
                   (:out (in root "recur" "track" "--period" "nightly-42"
                             "--at" "2026-07-14T09:00:00Z")))))))

(defn- at [s] (java.time.Instant/parse s))

(deftest verify_changed_catches_a_pruned_inner_ancestor
  ;; --changed fingerprints the present event-id SET, not just the DAG
  ;; heads: deleting a diamond-INTERIOR event leaves the tips unchanged
  ;; (it stays referenced by the merge that named it a parent), so a
  ;; head-only drift check would skip the ticket and report PASS on a
  ;; store whose signed history was silently pruned. The id-set
  ;; fingerprint forces a re-verify, which catches the missing parent.
  (let [{:keys [root store]} (h/temp-store!)
        _ (io/copy (io/file (System/getProperty "user.dir")
                            "processes/support-request.edn")
                   (io/file (doto (io/file root "processes") (.mkdirs))
                            "support-request.edn"))
        tid (java.util.UUID/fromString "018f2f6e-7c1a-7000-8000-0000000000d1")
        c (event/create-ticket {:ticket tid :actor "seb" :at (at "2026-07-08T10:00:00Z")
                                :title "diamond" :process :support-request})
        a (event/assert-fact {:ticket tid :actor "seb" :parents #{(:event/id c)}
                              :at (at "2026-07-08T10:01:00Z") :path [:p] :value 1})
        b (event/assert-fact {:ticket tid :actor "seb" :parents #{(:event/id c)}
                              :at (at "2026-07-08T10:02:00Z") :path [:q] :value 1})
        m (event/assert-fact {:ticket tid :actor "seb"
                              :parents #{(:event/id a) (:event/id b)}
                              :at (at "2026-07-08T10:03:00Z") :path [:r] :value 1})]
    (doseq [e [c a b m]] (store/append! store e))
    (with-redefs-fn {#'tik.cli-core/root (constantly (str root))}
      (fn []
        (is (zero? (:exit (cli/run-argv ["verify"])))
            "the honest diamond verifies and writes the drift cache")
        (.delete (io/file root "tickets" (str tid) "events"
                          (str (:event/id a) ".edn")))
        (let [r (cli/run-argv ["verify" "--changed"])]
          (is (= 1 (:exit r))
              "a pruned interior ancestor forces a re-verify, not a skip"))))))
