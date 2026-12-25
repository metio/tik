;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.linting
  "The lint and show surfaces for PROCESS DEFINITIONS and the store: lint
  a definition (or, with no argument, the whole store — open tickets
  missing descriptions/titles/signatures), and show a definition as a
  vertical stage graph, optionally overlaying a ticket's progress.
  Porcelain over tik.cli-core, the linter (tik.lint), and the renderer
  (tik.draw)."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [read-edn-file]]
            [tik.cli-core :refer [all-ticket-ctx die exit! load-process-arg load-ticket
                                  now resolve-file role-register roles-file root
                                  signed-event-ids store-established? the-store]]
            [tik.draw :as draw]
            [tik.guard :as guard]
            [tik.lint :as lint]
            [tik.next :as next-lens]
            [tik.process :as process]
            [tik.reduce :as red]
            [tik.render :refer [print-problems sid tint]]
            [tik.stage :as stage]
            [tik.text :refer [safe-name]])
  (:import (java.io File)))

(defn definition-identity
  "A definition's content address — the value a ticket pins, a bundle
  files under `processes/by-hash/`, and `tik rederive
  --expect-definition` compares against.

  Worth asking for by name because it is NOT the file's checksum: the
  address is taken over the PARSED definition, so comments, whitespace
  and key order do not count, and two files that read the same are the
  same definition. A publisher who runs `sha256sum` over the source file
  publishes a value that matches nothing.

  Total: a definition carrying a value with no byte-stable written form
  has no address, and says so rather than raising in a lens."
  [proc]
  (try (process/process-hash proc)
       (catch clojure.lang.ExceptionInfo e
         (str "<no content address: " (ex-message e) ">"))))

(defn lint-store
  "Hygiene over every open ticket — the things verify (integrity) and
  explain (derivation) don't check because they're not wrong, just
  unkempt: a board line without a description, a blank title, events
  nobody signed. Derived on read like everything else; findings name
  the command that fixes them."
  []
  (let [s (the-store)
        t (now)
        findings
        (vec
         (for [{:keys [id events state process roles]} (all-ticket-ctx s)
               :let [short (sid id)
                     fm (guard/fact-map state)]
               :when (not (next-lens/settled? process events t roles))
               :let [desc (red/fact-status state [:description])
                     commit-fact (red/fact-status state [:commit])]
               problem
               [(when (str/blank? (:title state))
                  (str short " has no title — tik set " short " … happened at create; open a fresh ticket with --title"))
                (when-not (some fm [[:description] [:summary] [:statement]])
                  (str short " has no description — tik set " short " description=<one line: what is this ticket about?>"))
                ;; prose about the world can't be derived, but its AGE
                ;; can: a description older than the ticket's latest
                ;; landing is the prose most likely to be stale
                (when (and (= :present (:status desc))
                           (= :present (:status commit-fact))
                           (< (inst-ms (:at desc))
                              (inst-ms (:at commit-fact))))
                  (str short " description predates its latest landing — re-read it, then re-assert or amend"))
                ;; status reports about OTHER work belong in link facts
                ;; (derived live), never in prose (rots silently)
                (when (and (= :present (:status desc))
                           (string? (:value desc))
                           (re-find #"(?i)\b(?:shipped|landed|fixed) in\b|(?<![\w-])[0-9a-f]{8}(?![\w-])"
                                    (:value desc)))
                  (str short " description reports another ticket's status — that rots; record tik set " short " link.<rel>=<ticket-id> and let the board derive it live"))
                (let [signed (signed-event-ids s id)]
                  (when-let [n (seq (remove #(contains? signed (:event/id %)) events))]
                    (str short " has " (count n) " unsigned event(s) — tik sign " short " (or export TIK_KEY to sign as you write)")))]
               :when problem]
           problem))]
    (doseq [f findings] (println (str "[warning] " f)))
    (if (empty? findings)
      (println "store: clean")
      (do (println (str (count findings) " finding(s)"))
          (exit! 1)))))

(defn ticket-stage-status
  "{stage-id -> :reached|:frontier|:blocked} for `tid` under `proc` — the
  overlay `show <proc> <id>` draws. Frontier = prereqs met, guards still
  missing (actionable now); blocked = an :after prerequisite not reached."
  [s proc tid]
  ;; evaluate the SHOWN definition against its OWN roles — not the roles of
  ;; the ticket's pinned process (load-ticket's :roles), which may differ
  ;; from the definition being drawn (`tik show ./other.edn <id>`).
  (let [{:keys [events]} (load-ticket s tid)
        reached (stage/effective-reached proc events (now)
                                         (process/resolve-roles
                                          (:process/roles proc {})
                                          (role-register)))]
    (into {} (for [st (:process/stages proc)
                   :let [id (:stage/id st)]]
               [id (cond (reached id) :reached
                         (every? reached (:after st [])) :frontier
                         :else :blocked)]))))

(defn cmd-show
  "show <process|file.edn> [<id>]: draw the process as a vertical stage
  graph — a pure picture of the definition (stages, guards, forks, joins).
  With a ticket id, overlay that ticket's derived progress: ✓ reached,
  ◆ frontier (actionable now), · blocked. Reads a .edn path directly, or a
  process name from this store's processes/."
  [{:keys [pos]}]
  (let [arg (or (first pos) (die "usage: tik show <process|file.edn> [<id>]"))
        proc (load-process-arg arg)
        ;; show draws from an unlinted definition — :process/roles may be
        ;; any shape; only a map has role names to list.
        roles (when (map? (:process/roles proc)) (keys (:process/roles proc)))
        status (when-let [tid (second pos)]
                 (ticket-stage-status (the-store) proc tid))
        lines (draw/process proc status)]
    (println (tint "1" (str (safe-name (:process/id proc))
                            (when-let [v (:process/version proc)] (str "  (v" v ")")))))
    ;; the identity, under the label: the version number is what people
    ;; call it, the content address is what a ticket actually pins
    (println (tint "2" (str "  " (definition-identity proc))))
    (when-let [p (:process/purpose proc)] (println (tint "2" (str "  " p))))
    (when (seq roles)
      (println (tint "2" (str "  roles: " (str/join ", " (map safe-name roles))))))
    (when status
      (println (tint "2" "  ✓ reached · ◆ actionable now · · blocked")))
    (println)
    (if (seq lines)
      (doseq [l lines] (println l))
      (println "(no stages)"))))

(defn- actor-names
  "The actors the store's `actors` file text registers: the principals
  field of every line, OpenSSH and composite alike, which may list
  several names separated by commas."
  [text]
  (into #{}
        (comp (map str/trim)
              (remove #(or (str/blank? %) (str/starts-with? % "#")))
              (mapcat #(str/split (first (str/split % #"\s+")) #",")))
        (str/split-lines text)))

(defn- register-for-lint
  "The role register in `f` as {:register r}, r nil without a file, or
  {:problem finding} for a malformed one: derivation refuses that
  register, and a linter's job is to say so."
  [^File f]
  (let [malformed (fn [why]
                    {:problem {:level :warning
                               :msg (str "malformed role register " f " — " why
                                         "; role members are not checked")}})]
    (if-not (.exists f)
      {:register nil}
      (try
        (let [register (read-edn-file f)]
          (if (process/valid-role-bindings? register)
            {:register register}
            (malformed "expected {:role {:members [\"actor\" ...]} ...}")))
        (catch clojure.lang.ExceptionInfo e
          (malformed (ex-message e)))))))

(defn role-findings
  "What keeps the roles `proc` names from being acted for: a finding, in
  the shape of tik.lint/lint, for each role a :signed-by or :waits-on
  names whose members, resolved against the store's `register` (or nil),
  are not all in the set `actors`. A role nobody can act for is a
  :warning, one with some members unknown an :info."
  [proc register actors]
  (let [roles (process/resolve-roles (:process/roles proc {}) register)
        named (reduce (fn [m [role id]] (update m role (fnil conj []) id))
                      {}
                      (for [{:keys [guards waits-on] :stage/keys [id]} (:process/stages proc)
                            role (distinct (cond-> (vec (mapcat process/signing-roles guards))
                                             waits-on (conj waits-on)))
                            :when role]
                        [role id]))]
    (vec
     (for [[role stages] (sort-by (comp str key) named)
           :let [members (get-in roles [role :members])
                 unknown (vec (remove actors members))
                 subject (str "role " role ", named by "
                              (str/join ", " stages) ",")
                 finding
                 (cond
                   (not (contains? roles role))
                   [:warning (str subject " is declared in neither :process/roles"
                                  " nor roles.edn, so nobody can act for it")]
                   (empty? members)
                   [:warning (str subject " has no members, so nobody can act for it")]
                   (= (count unknown) (count members))
                   [:warning (str subject " has no member the store's actors file"
                                  " registers (" (str/join ", " members)
                                  "), so nobody can act for it")]
                   (seq unknown)
                   [:info (str subject " has members the store's actors file does"
                               " not register: " (str/join ", " unknown))])]
           :when finding]
       {:level (first finding) :msg (second finding)}))))

(defn- store-role-findings
  "`role-findings` of `proc` in the store at hand, or nil outside a store
  and in one without an actors file, where membership has nothing to be
  judged against."
  [proc]
  (when (store-established?)
    (let [actors (io/file (root) "actors")]
      (when (.isFile actors)
        (let [{:keys [register problem]} (register-for-lint (roles-file))]
          (if problem
            [problem]
            (role-findings proc register (actor-names (slurp actors)))))))))

(defn cmd-lint
  "lint [<process.edn>]: the findings of a definition, or without an
  argument of the store. In a store, a definition's roles are also judged
  against roles.edn and the actors file. That judgement adds the level
  :info to the linter's :error and :warning: worth knowing, and still
  clean. Only an :error exits 1."
  [{:keys [pos]}]
  (if (empty? pos)
    (lint-store)
    (let [f (resolve-file (first pos))
          _ (when-not (.exists f)
              (die (str "no such file: " (first pos)
                        " — `tik lint` with no argument lints the store")))
          proc (read-edn-file f)
          missing-runbooks (for [s (:process/stages proc)
                                 :let [h (:hint s)]
                                 :when (and h (not (.exists (io/file h))))]
                             {:level :warning
                              :msg (str "stage " (:stage/id s) " :hint "
                                        h " does not exist on disk")})
          problems (concat (lint/lint proc) missing-runbooks
                           (when (process/valid? proc) (store-role-findings proc)))]
      (when (print-problems problems) (exit! 1))
      (when (every? #(= :info (:level %)) problems) (println "clean"))
      ;; what a publisher needs beside a definition, and what a consumer
      ;; pins with `tik rederive --expect-definition`
      (println (str "identity " (definition-identity proc))))))


