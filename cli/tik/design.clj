;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.design
  "Designing and probing PROCESS DEFINITIONS, not tickets: sim (a live
  scratch ticket against an auto-reloading definition), test (scripted
  step-in/expected-stage-out cases), whatif (a counterfactual stage diff
  from hypothetical facts/elapsed time, nothing written), and debug (the
  fixpoint with its working shown). Read-only over a scratch or real
  ticket; porcelain over tik.cli-core and the kernel derivation."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.admit :as admit]
            [tik.args :refer [actor parse-key parse-value read-edn-file]]
            [tik.canonical :as canonical]
            [tik.dag :as dag]
            [tik.cli-core :refer [die exit! load-process-arg load-ticket now
                                  parse-when resolve-file resolve-id-soft
                                  role-register stage-delta the-store]]
            [tik.event :as event]
            [tik.explain :as explain]
            [tik.lint :as lint]
            [tik.process :as process]
            [tik.reduce :as red]
            [tik.render :refer [emit-data print-problems shash tint]]
            [tik.stage :as stage])
  (:import (java.io File)
           (java.time Instant)))

(def sim-help
  "  set k=v [k=v ...]   assert facts        retract <k>      withdraw a fact
  dispute <k> <why>   dispute a fact      attach <name>    fake artifact
  attest <claim>      record a claim (:attested-within reads it)
  now +PT48H | <inst> move evaluation time                 actor <name>
  reset               fresh scratch ticket                 quit
  (empty line re-renders; the process file reloads automatically on change)")

(def test-epoch (Instant/parse "2026-01-01T00:00:00Z"))

(defn apply-step
  "One scripted step against sim/test state {:events :now :actor}. Steps:
  [:actor \"x\"] [:now \"+PT48H\"|\"<inst>\"] [:set path value]
  [:retract path] [:dispute path reason] [:attach path]
  [:attest {:claim :x, ...}]. Appended events get strictly increasing claimed
  times so supersedes never lose ties.

  :attest exists because a process using :attested-within is otherwise
  untestable — the guard reads attestation events, and a scripted case that
  cannot mint one can only assert that the stage stays unreached."
  [{:keys [events now actor] :as st} step]
  (when-not (sequential? step)
    (die (str "each step must be a list like [:set [:path] value], got "
              (pr-str step))))
  (let [[op & args] step
        tick (.plusMillis ^Instant now 1)
        arg {:ticket (:event/ticket (first events)) :actor actor :at tick
             ;; every head, as a real write takes: on a forked ticket
             ;; (whatif) the last-ordered event is only one branch, and a
             ;; write on it would read as concurrent with the others
             :parents (dag/heads events)}
        append (fn [e] (-> st (update :events conj e) (assoc :now tick)))]
    (case op
      :actor (assoc st :actor (first args))
      :now (assoc st :now (parse-when now (first args)))
      :set (append (event/assert-fact (assoc arg :path (first args)
                                             :value (second args))))
      :retract (append (event/retract-fact (assoc arg :path (first args))))
      :dispute (append (event/dispute-fact (assoc arg :path (first args)
                                                  :reason (second args))))
      :attach (append (event/attach-artifact
                       (assoc arg :path (first args)
                              :hash (canonical/address-of-text (first args)))))
      ;; the body is the claim map verbatim, exactly as `tik attest` writes
      ;; it, so a case exercises the same shape a pipeline produces
      :attest (append (event/add-attestation (assoc arg :claim (first args))))
      (die (str "unknown step op " (pr-str op)
                " — use :actor :now :set :retract :dispute :attach"
                " :attest")))))

(defn sim-render [proc events sim-now]
  (let [roles (:process/roles proc {})
        reached (stage/effective-reached proc events sim-now roles)
        current (stage/current-stages proc reached)
        state (red/ticket-state events)]
    (println (str "now:   " sim-now))
    (println (str "stage: " (str/join ", " (map name (sort-by str current)))
                  "  (reached: "
                  (str/join ", " (map name (sort-by str reached))) ")"))
    (doseq [[path _] (sort-by (comp pr-str first) (:facts state))
            :let [{:keys [status value by]} (red/fact-status state path)]]
      (println "  " path "=" (pr-str value)
               (if (= :present status) (str "(by " by ")")
                   (str "[" (name status) "]"))))
    (print (explain/render
            (explain/explain proc events sim-now roles reached)))))

(defn sim-load [^File f]
  (let [p (read-edn-file f)]
    (when-not (print-problems (lint/lint p)) p)))

(defn cmd-sim
  "Live process design: a scratch ticket in memory, a definition that
  reloads whenever its file changes. Assert facts and watch stages
  derive; edit the EDN in another window and the next render uses the
  new rules. Pure derivation each round — nothing is stored."
  [{:keys [pos opts]}]
  (when-not (first pos) (die "usage: tik sim <process.edn>"))
  (let [f (resolve-file (first pos))]
    (when-not (.exists f) (die "no such file:" (str f)))
    (let [tid (random-uuid)
          base (now)
          create (event/create-ticket {:ticket tid :actor "sim" :at base
                                       :title "sim" :process :sim})]
      (println sim-help)
      (loop [proc (or (sim-load f) (die "process has errors"))
             mtime (.lastModified f)
             st {:events [create] :now base :actor (actor opts)}]
        (let [changed? (not= mtime (.lastModified f))
              proc (if changed? (or (sim-load f) proc) proc)
              mtime (.lastModified f)]
          (when changed? (println "(process reloaded)"))
          (println)
          (sim-render proc (:events st) (:now st))
          (print "sim> ")
          (flush)
          (when-let [line (read-line)]
            (let [words (remove str/blank? (str/split (str/trim line) #"\s+"))
                  cmd (first words)
                  ;; string command -> apply-step step vectors
                  steps (case cmd
                          "actor" [[:actor (second words)]]
                          "now" [[:now (second words)]]
                          "set" (for [kv (rest words)
                                      :let [[k v] (str/split kv #"=" 2)]]
                                  [:set (parse-key k) (parse-value v)])
                          "retract" [[:retract (parse-key (second words))]]
                          "dispute" [[:dispute (parse-key (second words))
                                      (str/join " " (drop 2 words))]]
                          "attach" [[:attach (second words)]]
                          ;; `attest :sbom` mints the claim map an
                          ;; :attested-within guard reads, so a freshness
                          ;; window can be exercised here as well as in a
                          ;; scripted case: attest, then `now +P2D`
                          "attest" [[:attest {:claim (parse-value
                                                      (second words))}]]
                          nil)]
              (cond
                (= "quit" cmd) nil
                (= "reset" cmd) (recur proc mtime
                                       {:events [create] :now base
                                        :actor (:actor st)})
                (nil? cmd) (recur proc mtime st)
                steps (recur proc mtime (reduce apply-step st steps))
                :else (do (println sim-help)
                          (recur proc mtime st))))))))))

(defn- gate-problem
  "Why `gate` is not {:actors [\"actor\" …] :roles [:role …]} naming
  somebody under the resolved `roles`, or nil. A gate that judges nobody
  is refused, because its cases would pass without the check they ask
  for."
  [gate roles]
  (let [list-of? (fn [pred xs] (and (sequential? xs) (every? pred xs)))]
    (cond
      (not (map? gate)) "it is not a map"
      (seq (remove #{:actors :roles} (keys gate)))
      (str "it has unknown keys "
           (str/join ", " (map pr-str (remove #{:actors :roles} (keys gate)))))
      (not (list-of? string? (:actors gate []))) ":actors is not a list of names"
      (not (list-of? keyword? (:roles gate []))) ":roles is not a list of keywords"
      (and (empty? (:actors gate)) (empty? (:roles gate))) "it names nobody"
      :else (when-let [r (first (remove #(seq (get-in roles [% :members]))
                                        (:roles gate)))]
              (str "role " r " has no members")))))

(defn- gated-actors
  "The set of actors `gate` names, its roles expanded through `roles`;
  empty for nil and false."
  [gate roles]
  (into (set (:actors gate))
        (mapcat #(get-in roles [% :members]))
        (:roles gate)))

(def ^:private write-ops
  "The step ops that append an event, and so can be refused."
  #{:set :retract :dispute :attach :attest})

(defn- step-judgement
  "How the frontier judges the write `step` in state `st`: {:next the
  state after it, :admitted? bool, :actions what it admits for the
  actor}. The write is judged at its own claimed time over the events
  before it, as store admission judges one; a write that is neither a
  fact assertion nor an attestation is never admitted."
  [proc roles {:keys [events actor] :as st} step]
  (let [after (apply-step st step)
        action (admit/gated-action (peek (:events after)))
        actions (mapv :action (admit/admissible-actions
                               (:event/ticket (first events)) proc events
                               (:now after) roles actor))]
    {:next after
     :admitted? (boolean (and action (some #{action} actions)))
     :actions (vec (distinct actions))}))

(defn- run-step
  "The state after step number `n` of a case, with :problem when the
  frontier refuses a write of an actor in `gated`, or admits one the case
  expects refused."
  [proc roles gated {:keys [events actor] :as st} n step]
  (let [op (when (sequential? step) (first step))]
    (cond
      (= :refused op)
      (let [write (second step)]
        (when-not (and (= 2 (count step)) (sequential? write)
                       (write-ops (first write)))
          (die (str ":refused takes one :set, :retract, :dispute, :attach or"
                    " :attest step, got " (pr-str step))))
        (cond-> st
          (:admitted? (step-judgement proc roles st write))
          (assoc :problem (str "step " n " expected " (pr-str write) " by " actor
                               " to be refused, the frontier admits it"))))

      (and (write-ops op) (contains? gated actor))
      (let [{:keys [next admitted? actions]} (step-judgement proc roles st step)]
        (if admitted?
          next
          (let [reached (stage/effective-reached proc events (:now next) roles)]
            (assoc st :problem
                   (str "step " n " " (pr-str step) " by " actor
                        " is not admitted: at stages "
                        (pr-str (stage/current-stages proc reached))
                        " the frontier admits " actor " " (pr-str actions))))))

      :else (apply-step st step))))

(defn- expectation-problems
  "What of a case's :case/expect the derived stages do not meet."
  [expect reached current]
  (concat
   (when (and (:reached expect) (not= (:reached expect) reached))
     [(str "reached " (pr-str reached)
           ", expected " (pr-str (:reached expect)))])
   (when (and (:current expect) (not= (:current expect) current))
     [(str "current " (pr-str current)
           ", expected " (pr-str (:current expect)))])
   (for [s (:includes expect) :when (not (contains? reached s))]
     (str "expected " s " to be reached"))
   (for [s (:excludes expect) :when (contains? reached s)]
     (str "expected " s " NOT to be reached"))))

(defn run-case
  "One test case against `proc` under the resolved `roles`: {:problems
  [text …] :events :now :reached}. `gate` is the file's :test/gated, which
  a :case/gated replaces. The case stops at the first step whose admission
  is not what it asks for, and then its expectations are not judged."
  [proc roles {:case/keys [name steps expect] :as test-case} gate]
  (let [create (event/create-ticket {:ticket (random-uuid) :actor "test"
                                     :at test-epoch :title name
                                     :process (:process/id proc)})
        gated (gated-actors (get test-case :case/gated gate) roles)
        {:keys [events now problem]}
        (reduce (fn [st [n step]]
                  (let [st (run-step proc roles gated st n step)]
                    (cond-> st (:problem st) reduced)))
                {:events [create] :now test-epoch :actor "test"}
                (map-indexed (fn [i step] [(inc i) step]) steps))
        reached (stage/effective-reached proc events now roles)]
    {:problems (if problem
                 [problem]
                 (vec (expectation-problems expect reached
                                            (stage/current-stages proc reached))))
     :events events :now now :reached reached}))

(defn cmd-test
  "Process tests: scripted inputs, expected derived outcomes. The file is
  {:test/process \"<path relative to this file>\"
   :test/roles   {:role {:members [\"actor\" …]}}   ; optional staffing
   :test/gated   {:actors [\"actor\" …] :roles [:role …]}   ; optional
   :test/cases [{:case/name … :case/steps [[:set [:category] :technical] …]
                 :case/expect {:reached #{…} :current #{…}
                               :includes #{…} :excludes #{…}}
                 :case/gated {…}|false} …]}
  A write of an actor :test/gated names, directly or by role, is judged as
  store admission judges a gated actor's: a :set or :attest the frontier
  does not admit fails the case, and so does every :retract, :dispute and
  :attach. Everyone else writes unjudged. :case/gated replaces it for one
  case. The step [:refused <step>] asserts the frontier does not admit the
  write to the current actor, gated or not, and does not apply it.
  Deterministic: fixed epoch, pure derivation. A failing case prints
  explain — the process tells you WHY the stage did not derive."
  [{:keys [pos]}]
  (let [f (resolve-file (or (first pos) (die "usage: tik test <tests.edn>")))
        _ (when-not (.exists f) (die "no such file:" (str f)))
        spec (read-edn-file f)
        _ (when-not (map? spec)
            (die "test file must be a map with :test/process and :test/cases"))
        {:test/keys [process cases]} spec
        _ (when-not (string? process)
            (die (str "test file needs :test/process: a path to the process"
                      " definition, relative to this file")))
        _ (when-not (or (nil? cases) (sequential? cases))
            (die ":test/cases must be a list of cases"))
        proc (read-edn-file (io/file (.getParentFile (.getAbsoluteFile f))
                                     process))
        _ (when-not (map? proc)
            (die (str "the :test/process path holds no process definition: "
                      process)))
        ;; a run that asserts nothing must not print PASS: a CI gate would
        ;; go green on a typo
        _ (when (empty? cases)
            (die (str "test file has no cases — :test/cases is missing or empty"
                      (when-let [other (seq (remove #{:test/process :test/roles :test/gated :test/cases}
                                                    (keys spec)))]
                        (str " (it carries " (str/join ", " (map pr-str other)) ")")))))
        _ (doseq [c cases]
            (when-not (map? c) (die (str "each case must be a map: " (pr-str c))))
            (let [{:case/keys [name expect]} c
                  label (pr-str name)
                  unknown (remove #{:case/name :case/steps :case/expect :case/gated} (keys c))]
              (when (seq unknown)
                (die (str "case " label " carries unknown keys "
                          (str/join ", " (map pr-str unknown))
                          " — a case has :case/name, :case/steps, :case/expect and :case/gated")))
              (when-not (and (map? expect) (seq expect))
                (die (str "case " label " asserts nothing — give :case/expect"
                          " one of :reached, :current, :includes, :excludes")))
              (when-let [bad (seq (remove #{:reached :current :includes :excludes} (keys expect)))]
                (die (str "case " label " expects unknown keys "
                          (str/join ", " (map pr-str bad))
                          " — :case/expect takes :reached, :current, :includes, :excludes")))))
        ;; A definition that ships its roles EMPTY — the shape anyone can
        ;; adopt without inheriting somebody else's org chart — cannot have
        ;; its `:signed-by` stages tested against declared members, because
        ;; there are none. So a test states the staffing it needs, exactly
        ;; as a store's register does, and stays self-contained: no store
        ;; is read, and the same file derives the same answer anywhere.
        register (:test/roles spec)
        _ (when-not (or (nil? register) (process/valid-role-bindings? register))
            (die ":test/roles must be {:role {:members [\"actor\" …]} …}"))
        roles (process/resolve-roles (:process/roles proc {}) register)
        gate-check (fn [label gate]
                     (when-let [why (gate-problem gate roles)]
                       (die (str label " {:actors [\"actor\" …] :roles"
                                 " [:role …]}: " why))))
        _ (when (contains? spec :test/gated)
            (gate-check ":test/gated must be" (:test/gated spec)))
        _ (doseq [{:case/keys [name gated] :as c} cases
                  :when (and (contains? c :case/gated) (not (false? gated)))]
            (gate-check (str "case " (pr-str name) ": :case/gated must be false or") gated))
        failures (atom 0)]
    (when (print-problems (lint/lint proc))
      (die "process definition has lint errors"))
    (doseq [{:case/keys [name] :as test-case} cases]
      (let [{:keys [problems events now reached]} (run-case proc roles test-case (:test/gated spec))]
        (if (empty? problems)
          (println "  ok   " name)
          (do (swap! failures inc)
              (println "  FAIL " name)
              (doseq [p problems] (println "        " p))
              (print (str/replace
                      (explain/render
                       (explain/explain proc events now roles reached))
                      #"(?m)^" "        "))))))
    (if (zero? @failures)
      (println "test: PASS")
      (do (println (str "test: FAIL (" @failures ")")) (exit! 1)))))

(defn- debug-args
  "debug's positionals as [process-arg ticket-ref]. Two arguments are
  unambiguous; a lone argument is a TICKET when it resolves in this
  store, so `tik debug <id>` shows the working of the fixpoint the
  ticket actually has — the one `status` reports — and naming a
  definition stays the deliberate act of asking about a different one."
  [s pos]
  (let [[a b] pos]
    (cond
      b [a b]
      (nil? a) (die "usage: tik debug <process>|<id> [<id>]")
      (and (not (str/ends-with? a ".edn")) (resolve-id-soft s a)) [nil a]
      :else [a nil])))

(defn cmd-debug
  "The fixpoint with its working shown: every sweep, every stage, every
  guard verdict against the sweep-start snapshot. tik's EXPLAIN plan."
  [{:keys [pos opts]}]
  (let [s (the-store)
        [proc-arg tid] (debug-args s pos)
        {pinned :process pinned-state :state events :events} (when tid (load-ticket s tid))
        proc (if proc-arg (load-process-arg proc-arg) pinned)
        pinned-hash (:process-hash pinned-state)
        hash (process/process-hash proc)
        state (or pinned-state red/empty-state)
        ;; who is in a role comes from the store's register, as for status
        roles (process/resolve-roles (:process/roles proc {}) (role-register))
        t (now)
        ;; status seeds the fixpoint with every sticky stage the fold ever
        ;; reached; without that carry this lens shows a different answer
        carry (if events (:sticky-ever (stage/evolve proc events roles t)) #{})
        ;; a named definition that is not the ticket's pin derives a
        ;; fixpoint the ticket does not have — say so, or this lens and
        ;; `status` disagree with nothing to explain the disagreement
        drift (when (and tid pinned-hash (not= hash pinned-hash))
                {:debugged hash :pinned pinned-hash})
        {:keys [reached sweeps]} (stage/trace-sweeps proc state t roles carry)]
    (when drift
      (binding [*out* *err*]
        (println (str "note: debugging against " (:process/name proc)
                      " v" (:process/version proc) " (" (shash hash) "…);"
                      " ticket pins " (shash pinned-hash) "…"
                      " — `tik status` derives under the pin,"
                      " `tik reprocess` moves the ticket onto this one"))))
    (when-not (emit-data opts (cond-> {:reached reached :sweeps sweeps}
                                drift (assoc :version-drift drift)))
      (doseq [{:keys [sweep snapshot evaluated carried added]} sweeps]
        (println (tint "1" (str "sweep " sweep))
                 (tint "2" (str "against " (pr-str (vec (sort-by str snapshot))))))
        (doseq [{:keys [stage prereqs-met? guards]} evaluated]
          (if-not prereqs-met?
            (println (tint "2" (str "  " stage " prerequisites not reached — not evaluated")))
            (do (println (str "  " stage))
                (doseq [{:keys [guard verdict]} guards]
                  (println (if (:satisfied? verdict)
                             (tint "32" (str "    ✓ " (pr-str guard)))
                             (tint "31" (str "    ✗ " (pr-str guard)))))))))
        (when (seq carried)
          (println (tint "2" (str "  carried (sticky, reached before) "
                                  (pr-str (vec (sort-by str carried)))))))
        (println (str "  => added " (pr-str (vec (sort-by str added))))))
      (println (tint "1" (str "fixpoint: " (pr-str (vec (sort-by str reached)))))))))

(defn cmd-whatif
  "Counterfactuals: apply hypothetical steps to a ticket IN MEMORY and
  show what would change. Nothing is written — derivation over a
  hypothetical event set is the same pure function (PLAN §19)."
  [{:keys [pos opts]}]
  (let [s (the-store)
        {:keys [events process roles]} (load-ticket s (first pos))
        t (now)
        steps (for [kv (rest pos)]
                (cond
                  (str/starts-with? kv "+") [:now (str kv)]
                  (str/starts-with? kv "retract:") [:retract (parse-key (subs kv 8))]
                  (not (str/includes? kv "="))
                  (die (str "usage: tik whatif <id> key=value | retract:key | +PT48H …"
                            " — '" kv "' is none of them"))
                  :else (let [[k v] (str/split kv #"=" 2)]
                          [:set (parse-key k) (parse-value v)])))
        before (stage/effective-reached process events t roles)
        st (reduce apply-step
                   {:events (vec (red/ordered events)) :now t
                    :actor (actor opts)}
                   steps)
        after (stage/effective-reached process (:events st) (:now st) roles)
        {:keys [gained lost]} (stage-delta before after)
        data {:steps (vec (rest pos)) :gained (vec gained) :lost (vec lost)}]
    (when-not (emit-data opts data)
      (println (tint "2" (str "whatif " (str/join " " (rest pos))
                              "  (nothing recorded)")))
      (doseq [g gained]
        (println (tint "32" (str "  + " g " would become derivable"))))
      (doseq [l lost]
        (println (tint "31" (str "  - " l " would no longer derive"))))
      (when (= before after)
        (println "  no derived change")))))

