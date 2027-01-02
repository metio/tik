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
            [tik.args :refer [actor read-edn-file]]
            [tik.cli-core :refer [all-ticket-ctx create-refusal die exit! load-process-arg load-ticket
                                  now resolve-file role-source roles-for root vouched-event-ids
                                  the-store]]
            [tik.definition :as definition]
            [tik.draw :as draw]
            [tik.guard :as guard]
            [tik.lint :as lint]
            [tik.next :as next-lens]
            [tik.process :as process]
            [tik.reduce :as red]
            [tik.render :refer [emit-data output-format print-problems sid tint]]
            [tik.role-source :as membership]
            [tik.stage :as stage]
            [tik.text :refer [safe-name]]))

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
  (definition/address-text (definition/address proc)))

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
                (let [vouched (vouched-event-ids s id events)]
                  (when-let [n (seq (remove #(contains? vouched (:event/id %)) events))]
                    (str short " has " (count n) " unsigned event(s) — tik sign " short " (or export TIK_KEY to sign as you write)")))]
               :when problem]
           problem))
        ;; a role's kind is store-wide and the strictest declaration wins,
        ;; so a weaker one reads as if it applied when it does not
        definitions (membership/definitions (root))
        findings (into (vec findings)
                       (for [[role by-kind] (process/role-kind-disagreements definitions)]
                         (str "role " (name role) " is declared "
                              (str/join " and " (for [[k ids] by-kind]
                                                  (str ":admits " k " by " (str/join ", " (map str ids)))))
                              " - the store treats it as " (get (process/role-kinds definitions) role)
                              "; declare the same kind everywhere")))]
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
                                         (roles-for proc (role-source) {:store s :id tid :events events}))]
    (into {} (for [st (:process/stages proc)
                   :let [id (:stage/id st)]]
               [id (cond (reached id) :reached
                         (every? reached (:after st [])) :frontier
                         :else :blocked)]))))

(defn cmd-show
  "show <process|file.edn> [<id>]: draw the process as a vertical stage
  graph — a pure picture of the definition (stages, guards, forks, joins)
  under who published it and whether the acting actor may pin it. --edn
  and --format json print that standing as one record in place of the
  picture. Writes nothing.
  With a ticket id, overlay that ticket's derived progress: ✓ reached,
  ◆ frontier (actionable now), · blocked. Reads a .edn path directly, or a
  process name from this store's processes/."
  [{:keys [pos opts]}]
  (let [arg (or (first pos) (die "usage: tik show <process|file.edn> [<id>]"))
        format (output-format opts)
        _ (when (and (second pos) (not= :human format))
            (die definition/no-ticket-record))
        proc (load-process-arg arg)
        file? (str/ends-with? (str arg) ".edn")
        {:keys [hash] :as address} (definition/address proc)
        who (actor opts)
        standing (definition/record
                  {:proc proc :source (if file? {:file arg} {:name arg})
                   :actor who :address address
                   :publication (definition/publication hash)
                   :pin (when hash
                          (create-refusal {:label (if file? (:process/id proc) (keyword arg))
                                           :hash hash :definition proc :actor who}
                                          {}))})
        ;; show draws from an unlinted definition — :process/roles may be
        ;; any shape; only a map has role names to list.
        roles (when (map? (:process/roles proc)) (keys (:process/roles proc)))
        status (when-let [tid (second pos)]
                 (ticket-stage-status (the-store) proc tid))
        lines (draw/process proc status)]
    (when-not (emit-data opts standing)
      (println (tint "1" (str (safe-name (:process/id proc))
                              (when-let [v (:process/version proc)] (str "  (v" v ")")))))
      ;; the identity, under the label: the version number is what people
      ;; call it, the content address is what a ticket actually pins
      (definition/print-standing! standing)
      (when-let [p (:process/purpose proc)] (println (tint "2" (str "  " p))))
      (when (seq roles)
        (println (tint "2" (str "  roles: " (str/join ", " (map safe-name roles))))))
      (when status
        (println (tint "2" "  ✓ reached · ◆ actionable now · · blocked")))
      (println)
      (if (seq lines)
        (doseq [l lines] (println l))
        (println "(no stages)")))))

(defn cmd-lint [{:keys [pos]}]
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
          problems (concat (lint/lint proc) missing-runbooks)]
      (when (print-problems problems) (exit! 1))
      (when (empty? problems) (println "clean"))
      ;; what a publisher needs beside a definition, and what a consumer
      ;; pins with `tik rederive --expect-definition`
      (println (str "identity " (definition-identity proc))))))


