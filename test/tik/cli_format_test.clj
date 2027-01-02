;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.cli-format-test
  "The --format axis is UNIVERSAL over data commands, enforced by a DERIVED
  sweep — the CLI analog of the kernel totality meta-check
  (every_registered_boundary_is_total). WHY it exists: 20 rounds of fuzzing
  never noticed status/log silently IGNORING --format json, because the
  fuzz oracle is crash-freedom (a no-op flag is not a crash) and the JSON
  test was a hardcoded allowlist, not a sweep. Here every command in the
  usage text is FORCED into a taxonomy — machine-output (must emit valid
  JSON under --format json) or human-only — so a new or forgotten command
  cannot slip past."
  (:require [clojure.edn :as edn]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [tik.cli]
            [tik.dag]
            [tik.event :as event]
            [tik.harness :as h]
            [tik.store.protocol :as store])
  (:import (java.time Instant)))

(defn- commands-from-usage []
  (->> (re-seq #"(?m)^\s{2}tik (\S+)" @#'tik.cli/usage)
       (map second) (remove #{"<command>"}) distinct set))

(def ^:private human-only
  "Commands that do not produce queryable data — actions, servers, visual
  renderers, or pass/fail audits — so --format does not apply."
  #{"actor" "admit" "adopt" "anchor" "attach" "attest" "author" "board" "bridge" "bundle"
    "clone" "comment" "debug" "dispute" "effects" "export" "gallery" "gc" "import" "init" "key"
    "lint" "mcp-auth" "migrate" "new" "notify" "outbox" "pack" "prepare" "probe" "process" "quarantine" "recur" "rederive" "register" "retract"
    "remote" "reprocess" "rollout" "root" "set" "sign" "sim" "skill" "store" "submit"
    "sync" "test" "verify" "version" "witness"})

(def ^:private machine-invocations
  "Data commands and an argv that exercises each as a query — :id is filled
  with a seeded ticket at runtime. Every one must emit valid JSON under
  --format json."
  {"ls" [] "dupes" [] "search" ["fodder"] "next" []
   "explain" [:id] "status" [:id] "log" [:id] "plan" [] "diff" [:id]
   "whatif" [:id "sev=high"] "roles" [] "causal" [:id]
   "stats" ["--by" "kind" "--until" ":done"]
   "work" ["week" "--actor" "seb"] "agent" ["actions" :id "--actor" "seb"]
   "show" ["track"]
   "review" ["review.verdict=approved" "--list"]
   "reporter" ["stats" "--table" "/nonexistent/tik-reporter-table"]
   "dispatch" ["status" "--role" "cli-format-test"]})

(deftest every_documented_flag_is_accepted
  ;; check-flags! refuses any flag nothing reads, and refusing one the
  ;; usage text advertises is the worst of both: a documented invocation
  ;; that dies before it runs. That shipped once — `tik bridge workload
  ;; --github` was documented and unregistered, and the release pipeline
  ;; found it. Derived from the usage text so a new flag cannot repeat it.
  (let [usage @#'tik.cli/usage
        documented (into #{} (map second)
                         (re-seq #"--([a-z][a-z0-9-]*)" usage))
        known (set @#'tik.cli/known-flags)
        missing (sort (remove known documented))]
    (is (empty? missing)
        (str "these flags appear in `tik help` but check-flags! would"
             " refuse them: " (str/join ", " (map #(str "--" %) missing))))))

(deftest every_command_is_classified_for_output
  (let [derived (commands-from-usage)
        classified (set/union (set (keys machine-invocations)) human-only)]
    (is (empty? (set/difference derived classified))
        (str "commands with NO output classification (add to machine-invocations"
             " or human-only): " (set/difference derived classified)))
    (is (empty? (set/difference classified derived))
        (str "classified commands not in usage (stale): "
             (set/difference classified derived)))))

(deftest every_machine_command_emits_valid_json
  (let [{:keys [root store]} (h/temp-store!)
        id (random-uuid)
        t (Instant/parse "2026-01-01T00:00:00Z")
        parse-json (requiring-resolve 'cheshire.core/parse-string)]
    (h/seed-ticket! store {:ticket id :at t :title "json fodder"})
    (h/sign-event! store (store/append! store (event/assert-fact
                                               {:ticket id :actor "seb" :at (.plusSeconds t 1)
                                                :parents (tik.dag/heads (store/events store id))
                                                :path [:sev] :value :low})))
    (h/with-cli-root root
      (fn []
        (doseq [[cmd args] machine-invocations
                :let [argv (conj (into [cmd] (map #(if (= :id %) (str id) %) args))
                                 "--format" "json")
                      r (tik.cli/run-argv argv)]]
          (is (zero? (:exit r)) (str argv " -> " (:err r)))
          (doseq [line (remove str/blank? (str/split-lines (:out r)))]
            (is (try (parse-json line) true (catch Exception _ false))
                (str (pr-str argv) " printed invalid JSON:\n" line))))))))

(deftest status-names-the-ticket-id-as-ls-does
  (let [{:keys [root store]} (h/temp-store!)
        parse-json (requiring-resolve 'cheshire.core/parse-string)
        parse-edn #(edn/read-string {:default (fn [_ v] v)} %)
        [id other] (repeatedly 2 random-uuid)]
    (doseq [t [id other]]
      (h/seed-ticket! store {:ticket t :at (Instant/parse "2026-01-01T00:00:00Z") :title (str "ticket " t)}))
    (h/with-cli-root root
      (fn []
        (doseq [[flags parse id-key ticket-key] [[["--format" "json"] parse-json "id" "ticket"]
                                                 [["--edn"] parse-edn :id :ticket]]
                :let [out (fn [& argv]
                            (let [r (tik.cli/run-argv (into (vec argv) flags))]
                              (is (zero? (:exit r)) (:err r))
                              (parse (:out r))))
                      listed (into #{} (map #(get % id-key)) (out "ls" "--all"))]]
          (is (= 2 (count listed)) (str flags))
          (is (= listed
                 (into #{} (map #(get (out "status" (str %)) id-key)) [id other]))
              (str flags))
          (doseq [t [id other]
                  :let [status (out "status" (str t))]]
            (is (= (str t) (str (get status id-key))) (str flags))
            (is (= (get status id-key) (get status ticket-key)) (str flags))))))))
