;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.adopt
  "tik adopt: bring a library process or template into this store. A plain
  definition is copied; a template (:tik/params) is filled — interactively
  by default, its own malli spec driving typed, validated prompts, or from
  --params — then expanded, linted, and written with its runbooks. The
  expanded EDN is authoritative; nothing runs the template as code."
  (:require [briko.edn :as bedn]
            [briko.fs :as bfs]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [read-edn-file]]
            [tik.canonical :as canonical]
            [tik.cli-core :refer [die root]]
            [tik.lint :as lint]
            [tik.process :as process]
            [tik.render :refer [print-problems]]
            [tik.template :as template]
            [tik.verify :as verify]
            [malli.core :as m])
  (:import (java.io File)
           (java.nio.file Files LinkOption Path Paths)))
(defn field-hint
  "A short type hint for prompting one template parameter."
  [child]
  (case (m/type child)
    :boolean "(y/N)"
    (:vector :sequential :set) "(one or more, space-separated)"
    (:int :double) "(a number)"
    :enum (str "(one of: " (str/join ", " (m/children child)) ")")
    ""))

(defn coerce-param
  "Coerce a raw string answer to a template parameter's declared type."
  [child raw]
  (let [raw (str/trim raw)]
    (case (m/type child)
      :boolean (contains? #{"y" "yes" "true" "1"} (str/lower-case raw))
      :int (parse-long raw)
      :double (parse-double raw)
      :string raw
      :keyword (keyword raw)
      (:vector :sequential) (mapv #(coerce-param (first (m/children child)) %)
                                  (remove str/blank? (str/split raw #"[\s,]+")))
      :set (set (mapv #(coerce-param (first (m/children child)) %)
                      (remove str/blank? (str/split raw #"[\s,]+"))))
      :enum (let [vs (m/children child)]
              (or (some #(when (= raw (str %)) %) vs) (keyword raw)))
      (canonical/parse raw))))

(defn template-fields
  "Prompt specs for a template's :tik/params — one per :map entry."
  [tmpl]
  (when-let [schema (template/params-schema tmpl)]
    (for [[k props child] (m/children schema)]
      {:key k :optional? (boolean (:optional props))
       :desc (:description props) :child child :hint (field-hint child)})))

(defn prompt-params
  "Interactively ask for each parameter, typed and validated by the
  template's own :tik/params spec — no hand-writing EDN. Eager (a
  reduce, not a lazy for) so the prompt/read side effects stay ordered."
  [proc-name fields]
  (println (str "\n" proc-name " needs a few choices:\n"))
  (reduce (fn [acc {:keys [key optional? desc child hint]}]
            (print (str "  " (format "%-14s" (name key))
                        (when desc (str desc "  ")) hint "\n              > "))
            (flush)
            (let [raw (or (read-line) "")]
              (if (and optional? (str/blank? raw))
                acc
                (assoc acc key (coerce-param child raw)))))
          {}
          fields))

(defn collect-params
  "Parameters for a template: from --params <file.edn>, else interactive
  prompts driven by the template's spec."
  [tmpl proc-name opts]
  (if-let [pf (:params opts)]
    (read-edn-file (io/file pf))
    (prompt-params proc-name (template-fields tmpl))))

(defn source-root
  "Where a bundle's :hint paths resolve: the store-root above a
  processes/ or templates/ file, else the file's own directory."
  ^File [^File f]
  (let [parent (.getParentFile (.getCanonicalFile f))]
    (if (#{"processes" "templates"} (.getName parent))
      (.getParentFile parent)
      parent)))

(def ^:private no-follow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))

(defn- as-path ^Path [s] (Paths/get (str s) (make-array String 0)))

(defn- within
  "{:path p} for `hint` below `root` as bfs/resolve-within finds it, or
  {:refusal ex-info} when briko refuses. Any other exception propagates,
  so this never hides a bug."
  [root hint]
  (try
    {:path (as-path (bfs/resolve-within root hint))}
    (catch clojure.lang.ExceptionInfo e
      (if (bfs/refusal? e) {:refusal e} (throw e)))))

(defn- judge-hint
  "{:copy entry}, {:reason string} or nil for a quiet skip, for one
  :hint. The source must be a regular file below src-root reached
  through no symbolic link; a missing source is skipped. The
  destination must lie below dest-root through no symbolic link; a
  destination where anything already is, a dangling link included, is
  skipped, so the store keeps its own and nothing is written through a
  link."
  [hint src-root dest-root]
  (let [{src :path srefusal :refusal} (within src-root hint)]
    (cond
      (and srefusal (= ::bfs/no-directory (:type (ex-data srefusal)))) nil
      srefusal {:reason (ex-message srefusal)}
      (not (Files/exists src no-follow)) nil
      (Files/isSymbolicLink src) {:reason "is a symbolic link in the library"}
      (not (Files/isRegularFile src no-follow)) {:reason "is not a regular file in the library"}
      :else
      (let [{dest :path drefusal :refusal} (within dest-root hint)]
        (cond
          drefusal {:reason (ex-message drefusal)}
          (Files/exists dest no-follow) nil
          :else {:copy {:hint hint :source (str src) :dest (str dest)}})))))

(defn runbook-plan
  "Which runbooks a definition's stages :hint would bring into this
  store, judged before anything is written: {:copy [{:hint :source
  :dest}] :refused [{:hint :stage :reason}]}, in stage order, each hint
  once. A hint that is absolute, climbs with .., leads through a
  symbolic link or names something other than a regular file is
  refused. Reads the file system, writes nothing."
  [definition ^File src-root dest-root]
  (dissoc
   (reduce (fn [acc {:keys [hint] :as s}]
             (if (contains? (:seen acc) hint)
               acc
               (let [{:keys [copy reason]} (judge-hint hint src-root dest-root)
                     acc (update acc :seen conj hint)]
                 (cond
                   copy (update acc :copy conj copy)
                   reason (update acc :refused conj {:hint hint :stage (:stage/id s) :reason reason})
                   :else acc))))
           {:copy [] :refused [] :seen #{}}
           (filter :hint (:process/stages definition)))
   :seen))

(defn adopt-runbooks!
  "Copy the runbooks a `runbook-plan` admits into the store at
  dest-root. Directories are created one at a time without entering a
  symbolic link, and each file is created whole, never through anything
  already at its path; one that appeared since the plan is skipped.
  Returns how many were copied."
  [plan dest-root]
  (reduce (fn [n {:keys [hint source]}]
            (let [dest (bfs/create-parents-within! dest-root hint)]
              (try
                (bfs/atomic-create! dest (Files/readAllBytes (as-path source))
                                    {:mode "rw-r--r--"})
                (inc n)
                (catch clojure.lang.ExceptionInfo e
                  (if (= ::bfs/exists (:type (ex-data e))) n (throw e))))))
          0
          (:copy plan)))

(defn adopt-publication!
  "Bring the library's ARCHIVED definition and its publication signature
  across, so a ticket pinning this definition carries the publisher's
  word for the rules that judged it — into evidence bundles, where a
  recipient checks it with ssh-keygen and nothing of ours (ADR 0015).

  Copying the definition itself is free of consequence: it is
  content-addressed, so bytes that do not hash to the name are refused by
  every reader.

  A SIGNATURE is different, and travels only when this store can already
  verify it. `verify` fails a definition whose signature checks against
  no registered principal, so copying one for an unregistered publisher
  would hand back a store that fails its own audit — and a bundle whose
  recipient's verify.sh fails on a sidecar we chose to include. The same
  rule the workload bridge follows: do not write what `verify` would
  refuse. Returns what happened, for the caller to report."
  [definition ^File src-root dest-root]
  (let [hash (try (process/process-hash definition) (catch Exception _ nil))
        src-dir (io/file src-root "processes" "by-hash")
        archived (when hash (io/file src-dir (str hash ".edn")))]
    (if-not (and archived (.isFile archived))
      {:archived? false}
      (let [dest-dir (io/file dest-root "processes" "by-hash")
            dest (io/file dest-dir (str hash ".edn"))
            judged (verify/definition-signatures src-dir hash (io/file dest-root "actors"))
            [ok skipped] [(mapv :file (filter :ok? judged)) (remove :ok? judged)]]
        (io/make-parents dest)
        (when-not (.exists dest) (io/copy archived dest))
        (doseq [^File sig ok
                :let [df (io/file dest-dir (.getName sig))]
                :when (not (.exists df))]
          (io/copy sig df))
        {:archived? true :hash hash
         :signatures (count ok)
         :unverifiable (count skipped)
         :library (io/file src-root "actors")}))))

(defn cmd-adopt
  "adopt <process-or-template.edn> [--params <p.edn>]: bring a process
  from a library into this store. A plain definition is copied; a
  template (carries :tik/params) is filled — interactively by default,
  its own spec driving typed, validated prompts — expanded to a
  definition, linted, and written to processes/, with its runbooks
  copied alongside. The expanded EDN is authoritative; nothing runs the
  template as code (§19)."
  [{:keys [pos opts]}]
  (let [src (or (first pos)
                (die "usage: tik adopt <process-or-template.edn> [--params p.edn]"))
        srcf (io/file src)
        _ (when-not (.exists srcf) (die (str "no such file: " src)))
        raw (read-edn-file srcf)
        tmpl? (template/template? raw)
        body (if tmpl? (:tik/template raw) raw)
        nameable? #(or (keyword? %) (string? %) (symbol? %))
        ;; a label for the prompts only — the body's id may be a param
        ;; marker (a vector), resolved only by expansion, so fall back to
        ;; the file stem rather than calling `name` on a non-name
        label (let [pid (:process/id body)]
                (if (nameable? pid)
                  (name pid)
                  (str/replace (.getName srcf) #"\.(tmpl\.)?edn$" "")))
        definition (if tmpl? (template/expand raw (collect-params raw label opts)) raw)
        ;; the authoritative id comes from the EXPANDED definition, and
        ;; must be a real name — a template that expands to no usable id
        ;; is rejected here, not cast-crashed downstream
        _ (when-not (and (map? definition) (nameable? (:process/id definition)))
            (die "not a process or template (its :process/id is missing or not a name)"))
        _ (when (print-problems (lint/lint definition))
            (die "refusing to adopt a definition with lint errors"))
        pname (name (:process/id definition))
        plan (runbook-plan definition (source-root srcf) (root))
        _ (when (seq (:refused plan))
            (die (str/join "\n" (for [{:keys [hint stage reason]} (:refused plan)]
                                  (str "refusing to adopt: stage " stage " :hint "
                                       (pr-str hint) " " reason)))))
        dest (io/file (root) "processes" (str pname ".edn"))]
    (io/make-parents dest)
    (spit dest (bedn/write-pretty definition {:width 72}))
    (let [copied (try
                   (adopt-runbooks! plan (root))
                   (catch clojure.lang.ExceptionInfo e
                     (if (bfs/refusal? e)
                       (die (str "refusing to copy a runbook: " (ex-message e)))
                       (throw e))))
          pub (adopt-publication! definition (source-root srcf) (root))]
      (println (str "✓ " (if tmpl? "expanded" "adopted") " · lint clean → processes/"
                    pname ".edn"
                    (when (pos? copied) (str "  (+ " copied " runbook(s))"))))
      (when (:archived? pub)
        (println (str "  " (:hash pub)))
        (if (pos? (:signatures pub))
          (println (str "  publication signature travels ("
                        (:signatures pub) ") — your evidence bundles will"
                        " carry the publisher's word for these rules"))
          (when (pos? (:unverifiable pub))
            (println (str "  the library signs this definition, but no key in"
                          " your `actors` verifies it, so the signature stays"
                          " behind"))
            (println (str "    register the publisher (its key is in "
                          (:library pub) "), then adopt again")))))
      (when (some #(empty? (:members (val %) [])) (:process/roles definition))
        (println "  fill in the empty roles (tik actor add …), then:"))
      (println (str "  tik new " pname)))))
