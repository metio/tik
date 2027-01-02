;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.storeops
  "Whole-store operations, beyond any single ticket: rollout (one ticket
  per member of a population — the git repos under the store, or one
  declared in populations.edn — wired as a parent checklist), probe
  (auto-derive facts by running each ticket's probe), pack (consolidate
  settled tickets), gc (drop unpinned archived definitions), init (mark a
  directory a store), and store migrate (convert the backend in place).
  Porcelain over tik.cli-core."
  (:require [briko.fs :as bfs]
            [briko.paths :as paths]
            [briko.process :as proc]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.bridge-commit :as bridge-commit]
            [tik.context :as context]
            [tik.canonical :as canonical]
            [tik.args :refer [actor parse-key read-edn-file typed-value]]
            [tik.cli-core :as cli-core :refer [all-ticket-ctx append!* archive-process! available-processes blob-dir
                                  cache-flush! credited-events current-definition
                                  db-path die display-title exit! git-tracked? link-lines
                                  load-process load-ticket now parse-instant process-file
                                  process-name repo-key resolve-file resolve-id role-source roles-for
                                  root store-holder the-store ticket-ctx]]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.lint :as lint]
            [tik.next :as next-lens]
            [tik.probe-record :as record]
            [tik.sync-wire :as wire]
            [tik.process :as process]
            [tik.query :as query]
            [tik.reclaim :as reclaim]
            [tik.reduce :as red]
            [tik.render :refer [emit-data output-format shash sid tint]]
            [tik.verify :as verify]
            [tik.role-source :as membership]
            [tik.stage :as stage]
            [tik.store.file :as fstore]
            [tik.store.protocol :as store]
            [tik.store.sqlite :as sqlite]
            [tik.store-registry :as registry]
            [tik.text :refer [safe-name]])
  (:import (java.io File)
           (java.nio.file CopyOption Files StandardCopyOption)
           (java.time Instant LocalDate ZoneOffset)))

(defn- minted-id
  "A ticket id that is a pure function of every byte its create event
  carries, under a per-verb namespace (`kind`, e.g. \"rollout\"). Two
  replicas that form the same intent mint the same create event, so a
  union merge keeps ONE ticket (ADR 0021). Any input that differs yields
  a different ticket, never a second create event under one id. The parts
  are stringified before printing, so the encoding is injective (a title
  may hold spaces) and stable (pr-str of a string, never of an Instant)."
  [kind & parts]
  (java.util.UUID/nameUUIDFromBytes
   (.getBytes (pr-str (into [(str "tik/" kind)] (map str) parts)) "UTF-8")))

(defn- write-at
  "The claimed instant of a write a replica mints on its own (rollout,
  probe) onto a log: the run's base instant, or just after the latest
  event the write observed when that is later. Deterministic for a given
  base and log, and never ordered before an event it saw — a backdated
  re-assert of a link a human retracted later the same day, or a probe's
  fact over one dated ahead of this host's clock, would fold before that
  event, lose, and be written again on every run. The base is compared at
  the precision an event stores, or one inside a stored millisecond would
  count as later than the event and then tie with it."
  ^Instant [^Instant base events]
  (reduce (fn [^Instant acc e]
            (let [at (:event/at e)]
              (if (and (instance? Instant at) (not (.isAfter acc ^Instant at)))
                (.plusMillis ^Instant at 1)
                acc)))
          (canonical/normalize-inst base)
          events))

(declare period-start rollout-population! rollout-mint!)

(defn subject-path
  "The fact path that names a rollout child's subject: the definition's
  :subject (a keyword or a vector of keywords), else [:repo] for the git
  walk and [:project] for a declared population. {:path p}, or {:error
  msg} when :subject has another shape."
  [proc population?]
  (let [p (:subject proc)]
    (cond
      (nil? p) {:path (if population? [:project] [:repo])}
      (keyword? p) {:path [p]}
      (and (vector? p) (seq p) (every? keyword? p)) {:path p}
      :else {:error (str ":subject must be a keyword or a vector of keywords, got "
                         (pr-str p))})))

(defn- git-members
  "Every git repository under the store holder, found RECURSIVELY
  (GitLab-style group/subgroup/repo trees work). Descent stops at each
  repository and skips hidden directories. A member's subject and
  directory are both its path relative to the holder."
  [^File holder]
  (let [walk (fn walk [^File d rel]
               (cond
                 (str/starts-with? (.getName d) ".") []
                 (.exists (io/file d ".git")) [rel]
                 :else (mapcat #(walk % (str rel "/" (.getName ^File %)))
                               (filter #(.isDirectory ^File %)
                                       (or (.listFiles d) [])))))]
    (vec (for [r (sort (mapcat #(walk % (.getName ^File %))
                               (filter #(.isDirectory ^File %)
                                       (or (.listFiles holder) []))))]
           {:subject r :repo r}))))

(defn- below-holder
  "The canonical file `c` as {:repo rel}, rel its path relative to the
  holder, or {:error msg} when it is not strictly below the holder. A
  probe runs in the directory a ticket names, so this is the one check
  between a fact and a working directory; whether the directory exists is
  `missing-directory`'s question."
  [^File holder ^File c shown]
  (let [h (str (.getCanonicalFile holder) File/separator)]
    (cond
      (not (str/starts-with? (str c File/separator) h))
      {:error (str shown " is outside " holder)}
      (= (str c File/separator) h)
      {:error (str shown " is the store holder itself, not a directory below it")}
      :else {:repo (subs (str c) (count h))})))

(defn- missing-directory
  "Why no program can run in the directory `d` on this host, or nil."
  [^File d]
  (when-not (.isDirectory d) (str "no such directory: " d)))

(defn repo-under-holder
  "Where a ticket's [:repo] value `repo` points: {:dir File} for a
  relative path that resolves strictly below the holder, whether or not
  the directory exists, else {:error msg}. An absolute path or one that
  climbs out is refused."
  [^File holder repo]
  (let [f (io/file (str repo))]
    (if (.isAbsolute f)
      {:error (str repo " is an absolute path; [:repo] is relative to " holder)}
      (let [r (below-holder holder (.getCanonicalFile (io/file holder (str repo))) repo)]
        (if (:repo r) {:dir (io/file (.getCanonicalFile holder) ^String (:repo r))} r)))))

(defn- member-repo
  "Where a declared member's work happens, as a path relative to the
  holder: {:repo rel}, {} for a member without a directory, or {:error
  msg}. A relative directory is read against the holder. A directory
  outside the holder, or one that does not exist, is an error, since a
  probe could never run there."
  [^File holder dir]
  (if (nil? dir)
    {}
    (let [f (io/file dir)
          c (.getCanonicalFile (if (.isAbsolute f) f (io/file holder dir)))
          r (below-holder holder c dir)
          missing (when (:repo r) (missing-directory c))]
      (if missing {:error missing} r))))

(def script-timeout-ms
  "How long a probe, a scope script or a population command may run
  before it and its process tree are killed: ten minutes. Long enough for
  a probe that asks a forge several questions, short enough that a wedged
  script cannot hold a sweep forever."
  600000)

(def ^:private population-max-bytes
  "The most a population command may print: 16 MiB, room for hundreds of
  thousands of members. More is refused rather than cut, because a cut
  population would read as members leaving."
  (* 16 1024 1024))

(def ^:private probe-max-bytes
  "The most a probe may print: 1 MiB of key=value lines. More is refused
  rather than cut, because a cut line would sign a truncated value."
  (* 1024 1024))

(def ^:private stderr-noise
  "Lines a script's stderr carries that never name why it failed: SLF4J's
  reports about its own setup (`SLF4J: …` in 1.x, `SLF4J(W): …` in 2.x),
  which the native tik prints whenever Jetty's slf4j-api finds no provider."
  #"^SLF4J(\([A-Z]\))?:")

(def ^:private stderr-lines
  "How many of its last stderr lines a script failure is reported by: the
  message, and room for the context printed just before it."
  3)

(def ^:private stderr-max-chars
  "The most characters of stderr a script failure is reported by, so the
  report stays one readable log line."
  400)

(defn stderr-cause
  "The part of a script's stderr `err` that names why it failed, on one
  line: its last three non-empty lines that are not `stderr-noise`, joined
  with \" | \", control characters replaced by spaces, and at most 400
  characters, cut from the front with a leading … so the last line, which
  usually holds the cause, survives. nil when nothing is left."
  [err]
  (let [cause (->> (str/split (str err) #"\r?\n|\r")
                   (map #(str/trim (str/replace % #"\p{Cntrl}" " ")))
                   (remove #(or (str/blank? %) (re-find stderr-noise %)))
                   (take-last stderr-lines)
                   (str/join " | "))
        n (count cause)
        most (long stderr-max-chars)]
    (cond
      (zero? n) nil
      (> n most) (str "…" (subs cause (- n (dec most))))
      :else cause)))

(defn- script-problem
  "Why the briko.process result `r` of a script answered nothing usable,
  or nil when it exited 0 with all its output. One line: a failure is
  named by the stderr-cause of what the script printed."
  [r]
  ;; The runs keep the end of a stderr past its capture limit
  ;; (:err-keep :tail), since a script names its cause last.
  (let [err (stderr-cause (:err r))]
    (cond
      (:timed-out? r) (str "ran longer than " (quot (long script-timeout-ms) 1000)
                           " s and was stopped")
      (not (zero? (long (:exit r)))) (str "exited " (:exit r) (when err (str " — " err)))
      (:out-truncated? r) "printed more than its output limit"
      :else nil)))

(def ^:dynamic *served-probes*
  "Whether the command strings the store itself states - a definition's
  :probe and :scope, a population's :command - name a script the store
  serves below its root, probes/<name>, rather than a file found from the
  working directory or a shell command: true in direct mode, whose root
  holds exactly the scripts the server served. A string a server supplies
  never reaches a shell there."
  false)

(defn- served-script
  "The script `s` names as probes/<name>, when the store serves it below
  its root, else nil."
  ^File [s]
  (let [[_ n] (re-matches #"probes/([^/]+)" (str s))
        f (io/file (str (root)) "probes" (str n))]
    (when (and n (re-matches wire/probe-script-re n) (.isFile f))
      (.getAbsoluteFile f))))

(defn- given-argv
  "The argv that runs `s`, a file it names, else a shell command. The
  program's working directory is a member's or a ticket's, so a file found
  from tik's own travels as an absolute path."
  [s]
  (let [^File f (resolve-file s)]
    (if (.exists f) ["sh" (.getPath (.getAbsoluteFile f))] ["sh" "-c" s])))

(defn- population-argv
  "The argv that runs a population's :command, or {:blocked reason}. Under
  *served-probes* it is a script the store serves with plain arguments,
  `[sh] [./][.tik/]probes/<name> [argument …]`, and runs without a shell
  reading it: .tik/ is where the script lies as seen from the holder of a
  hidden store, so one declaration works on either side."
  [command]
  (if-not *served-probes*
    ["sh" "-c" command]
    (let [words (remove empty? (str/split command #"[ \t]+"))
          [script & args] (if (= "sh" (first words)) (rest words) words)
          f (some->> script (re-matches #"(?:\./)?(?:\.tik/)?(probes/.+)") second served-script)]
      (if (and f (every? #(re-matches #"[A-Za-z0-9_@%+=:,./-]+" %) args))
        (into ["sh" (str f)] args)
        {:blocked (str "direct mode runs a :command only as a script the server serves,"
                       " probes/<name> with plain arguments, got " (pr-str command))}))))

(defn- scope-argv
  "The argv that asks `scope`, or {:blocked reason}. --scope runs as
  given. A definition's scope under *served-probes* runs only as the
  script the store serves."
  [scope from-command?]
  (if (and *served-probes* (not from-command?))
    (if-let [f (served-script scope)]
      ["sh" (str f)]
      {:blocked (str "direct mode runs a :scope only as a script the server serves,"
                     " probes/<name>, got " (pr-str scope))})
    (given-argv scope)))

(defn- command-entries
  "The entries a population's :command prints: one member per line, as
  `subject` or `subject<TAB>dir`; blank lines are skipped. The command
  runs with cwd at the holder, as `population-argv` allows it. A failing
  command dies: an unanswered question about who belongs must never read
  as an empty population, which --retire would act on. The command runs
  through the briko.process Runner `runner` (the local one when nil)."
  [pop-name command ^File holder runner]
  (let [argv (population-argv command)
        _ (when-let [why (:blocked argv)]
            (die (str "population " (safe-name pop-name) ": " why)))
        r (proc/run argv {:dir (str holder)
                          :timeout-ms script-timeout-ms
                          :max-out-bytes population-max-bytes
                          :err-keep :tail
                          :runner runner})]
    (when-let [problem (script-problem r)]
      (die (str "population " (name pop-name) ": command " problem)))
    (vec (for [[n line] (map-indexed vector (str/split-lines (:out r)))
               :when (not (str/blank? line))
               :let [fields (str/split line #"\t" -1)]]
           (case (count fields)
             1 {:subject (first fields)}
             2 {:subject (first fields) :dir (second fields)}
             (die (str "population " (name pop-name) ": line " (inc n) " has "
                       (count fields) " tab-separated fields; print `subject` or"
                       " `subject<TAB>dir`, e.g. `aro list | cut -f1,4`")))))))

(defn- list-entries
  "The entries of a population's :list: strings, or maps of :subject and
  an optional :dir."
  [pop-name entries]
  (when-not (sequential? entries)
    (die (str "population " (name pop-name) ": :list must be a vector, got "
              (pr-str entries))))
  (vec (for [e entries]
         (cond
           (string? e) {:subject e}
           (and (map? e) (string? (:subject e))
                (or (nil? (:dir e)) (string? (:dir e))))
           (select-keys e [:subject :dir])
           :else (die (str "population " (name pop-name)
                           ": an entry is a string or {:subject \"…\" :dir \"…\"}, got "
                           (pr-str e)))))))

(defn- declared-populations
  "{:from text :decls map} of the store's populations.edn, :from naming it
  in a message; dies when it is missing, unreadable or no map. Under
  *served-probes* the file is a private copy of what the server serves,
  so the messages name the server's file and never the copy's path."
  []
  (let [f (io/file (root) "populations.edn")
        from (if *served-probes* "the populations.edn the server serves" (str f))
        decls (try (read-edn-file f)
                   (catch clojure.lang.ExceptionInfo e
                     (if *served-probes*
                       (die (str "malformed EDN in " from " — " (ex-message (or (ex-cause e) e))))
                       (throw e))))]
    (cond
      (map? decls) {:from from :decls decls}
      (some? decls) (die (str from " must hold a map of population names to declarations"))
      *served-probes* (die "the server serves no populations.edn")
      :else (die (str "no populations.edn in " (root)
                      " — declare the population there first")))))

(defn population-members
  "The members of population `pop-name`, declared in the store's
  populations.edn as {name {:list [...]}} or {name {:command \"…\"}}.
  A member is {:subject s} plus :repo when it names a directory below
  the holder. Returns {:members [...] :errors [[subject msg] ...]}: a
  member whose directory is unusable is an error for that member alone.
  A missing file, an undeclared name, a malformed declaration and a
  subject listed twice with different directories die. A :command runs
  through the briko.process Runner `runner` (the local one when nil)."
  ([holder pop-name] (population-members holder pop-name nil))
  ([^File holder pop-name runner]
  (let [{:keys [from decls]} (declared-populations)
        spec (or (get decls (keyword (safe-name pop-name)))
                 (die (str "population " (safe-name pop-name) " is not declared in " from
                           (when (seq decls)
                             (str " — declared: "
                                  (str/join ", " (sort (map safe-name (keys decls)))))))))
        _ (when-not (and (map? spec) (= 1 (count (select-keys spec [:list :command]))))
            (die (str "population " (safe-name pop-name)
                      " must declare exactly one of :list or :command, got " (pr-str spec))))
        _ (when (and (contains? spec :command)
                     (not (and (string? (:command spec)) (seq (:command spec)))))
            (die (str "population " (safe-name pop-name)
                      ": :command must be a shell command string")))
        entries (if (contains? spec :list)
                  (list-entries pop-name (:list spec))
                  (command-entries pop-name (:command spec) holder runner))
        resolved (for [{:keys [subject dir]} entries
                       :let [subject (str/trim subject)]]
                   (do (when (or (str/blank? subject) (re-find #"[\r\n]" subject))
                         (die (str "population " (safe-name pop-name)
                                   ": a subject must be a non-blank single line, got "
                                   (pr-str subject))))
                       (assoc (member-repo holder dir) :subject subject)))
        by-subject (group-by :subject resolved)]
    (doseq [[subject ms] by-subject
            :when (< 1 (count (distinct ms)))]
      (die (str "population " (safe-name pop-name) " lists " subject
                " more than once with different directories")))
    {:members (vec (for [[_ [m]] (sort-by key by-subject) :when (not (:error m))]
                     (select-keys m [:subject :repo])))
     :errors (vec (for [[subject [m]] (sort-by key by-subject) :when (:error m)]
                    [subject (:error m)]))})))

(defn- scope-verdict
  "Whether a member belongs to a rollout's population: run `argv`, the
  rollout's `scope-argv`, with cwd in the member's repository (the holder
  for a member without one), TIK_SUBJECT set, and TIK_REPO set when the
  member has a repository. Exit 0 is :in
  and exit 1 is :out, the convention `test` and `grep -q` follow. Any
  other exit is an unanswered question, returned as {:error msg}, so a
  broken scope script never reads as an empty population. The script
  runs through the briko.process Runner `runner` (the local one when
  nil)."
  [argv ^File holder {:keys [subject repo]} runner]
  (let [r (proc/run argv
                    (merge (context/child-env-options
                            (cond-> {"TIK_SUBJECT" subject}
                              repo (assoc "TIK_REPO" repo)))
                           {:dir (str (if repo (io/file holder repo) holder))
                            :timeout-ms script-timeout-ms
                            :err-keep :tail
                            :runner runner}))]
    (cond
      (:timed-out? r) {:error (str "scope " (script-problem r))}
      (zero? (long (:exit r))) :in
      (= 1 (long (:exit r))) :out
      :else {:error (str "scope " (script-problem r))})))

(defn rollout!
  "The work of `cmd-rollout`; returns how many members went unanswered.

  rollout <process> [--population P] [--parent <id>] [--parent-title T]
          [--period L] [--at I] [--scope C] [--retire]
  One ticket per member of a population, each carrying its subject fact,
  all wired as link facts on a parent — a checklist whose checkmarks
  DERIVE from each child's evidence. Idempotent: re-runs create only
  uncovered members and missing links, and report coverage. The parent's
  own completion stays a human signature; guards never query across
  tickets (ADR 0004 scope).

  Without a population the members are the git repositories under the
  store holder, and the subject fact is [:repo]: a nested repository's
  identity is its relative path, so the [:repo] fact and queries use the
  string \"group/repo\", flat repos keep the keyword. --population (or the
  definition's :population) names a population declared in the store's
  populations.edn instead (see `population-members`); its members need no
  git repository and no directory at all. The definition's :subject names
  their fact, [:project] by default, and a member with a directory below
  the holder also gets [:repo], where its probe runs.

  The minted events are a pure function of their intent: ticket ids
  derive from (role, subject, process hash, actor, base instant) and every
  write claims `write-at` the base. The base is the period start of
  --period (the labels recur reads), --at, or the wall clock. A scheduler
  passes --period, so two backends running the same rollout concurrently
  mint byte-identical events that union-merge to one set (ADR 0021).

  The process's :scope (or --scope, which wins) narrows the population:
  an executable or shell command asked once per member, see
  `scope-verdict`. A member whose scope check fails, or whose declared
  directory is unusable, is reported and left out of this run, the
  others still roll out, and the exit code is 1 so a scheduler logs the
  failure.

  A child whose member is gone, or now outside the scope, is reported;
  with --retire, rollout records it as a signed [:population :left] fact
  naming the reason. A process that gives that fact a sticky terminal
  stage settles such tickets, so the inbox and probe sweeps drop them.
  Retiring is opt-in because a partial checkout looks exactly like
  deleted repositories. Where the holder is only the directory the caller
  stands in (a bound *holder*, direct mode), the repositories below it say
  nothing about who belongs, so --retire needs a declared population."
  [{:keys [pos opts runner]}]
  (let [proc-name (or (first pos)
                      (die "usage: tik rollout <process> [--population P] [--parent <id>] [--parent-title T] [--scope C]"))
        proc (load-process proc-name)
        holder (store-holder)
        pop-name (or (:population opts) (:population proc))
        _ (when (and (some? pop-name)
                     (not (or (and (string? pop-name) (seq pop-name)) (keyword? pop-name))))
            (die (str "rollout population must be a name, got " (pr-str pop-name))))
        _ (when (and (:retire opts) (nil? pop-name) cli-core/*holder*)
            (die (str "--retire needs a declared population in direct mode: the repositories"
                      " below the working directory are not a statement of who belongs")))
        {path :path path-error :error} (subject-path proc (some? pop-name))
        _ (when path-error (die (str "process " proc-name " " path-error)))
        scope (or (:scope opts) (:scope proc))
        _ (when (and (some? scope) (not (and (string? scope) (seq scope))))
            (die (str "rollout scope must be a script path or shell command, got "
                      (pr-str scope))))
        scope-run (when scope (scope-argv scope (some? (:scope opts))))
        _ (when-let [why (:blocked scope-run)]
            (die (str "process " proc-name ": " why)))
        {:keys [members errors]} (if pop-name
                                   (population-members holder pop-name runner)
                                   {:members (git-members holder) :errors []})
        _ (when (and (nil? pop-name) (empty? members))
            (die (str "no git repositories directly under " holder)))
        ;; [:repo] is a member's directory, so a member without one cannot
        ;; be a [:repo] subject
        dirless (when (= path [:repo])
                  (for [m members :when (nil? (:repo m))]
                    [(:subject m) "no directory, and the subject fact is [:repo]"]))
        errors (into errors dirless)
        members (if (seq dirless) (filterv :repo members) members)
        verdicts (into {} (for [m members]
                            [(:subject m) (if scope-run (scope-verdict scope-run holder m runner) :in)]))
        errors (into errors (for [[subject v] verdicts :when (map? v)] [subject (:error v)]))
        _ (doseq [[subject error] errors]
            (binding [*out* *err*]
              (println (str subject ": " error " — left out of this run"))))
        unanswered (set (map first errors))
        outside (count (filter #(= :out (val %)) verdicts))
        noun (if pop-name "subject" "repo")
        scope-note (str (when scope (str ", " outside " outside the scope"))
                        (when (seq errors) (str ", " (count errors) " unanswered")))]
    (rollout-population! {:proc-name proc-name :proc proc :path path :noun noun
                          :pop-name pop-name :members members :verdicts verdicts
                          :unanswered unanswered :opts opts :scope-note scope-note})
    (count errors)))

(defn cmd-rollout
  "`tik rollout`: `rollout!`, then exit 1 when a member went unanswered,
  so a scheduler logs the failure."
  [parsed]
  (when (pos? (long (rollout! parsed))) (exit! 1)))

(defn- rollout-children
  "This process's rollout children, read from the store: every ticket of
  the process carrying the subject fact at `path`, with whether it has
  LEFT the population (a present [:population :left] fact) and whether it
  is settled. A child that has left no longer covers its subject, so a
  subject that returns gets a fresh ticket."
  [all proc-name t path]
  (for [{:keys [id state events process roles]} all
        :when (= (keyword proc-name) (:process state))
        :let [v (red/fact-value state path)]
        :when (some? v)]
    {:id id
     :subject (safe-name v)
     :left? (some? (red/fact-value state [:population :left]))
     :settled? (next-lens/settled? process events t roles)}))

(defn- leave-reason
  "Why a child's subject is no longer in the population, or nil while it
  is: the walk or the declaration no longer lists it, or the scope
  answered 1. An unanswered question — a failed scope check, an unusable
  directory — is no answer, so it never retires anything."
  [{:keys [verdicts unanswered pop-name]} subject]
  (cond
    (contains? unanswered subject) nil
    :else (case (get verdicts subject ::absent)
            ::absent (if pop-name
                       (str "no longer in population " (safe-name pop-name))
                       "repository absent")
            :out "outside the scope"
            nil)))

(defn- rollout-population!
  "The writing half of `rollout!`: retire the children whose subject
  left (only under --retire, otherwise report them), then mint what the
  members in scope lack."
  [{:keys [proc-name path noun verdicts opts scope-note] :as run}]
  (let [in-scope (filterv #(= :in (verdicts (:subject %))) (:members run))
        s (the-store)
        t (now)
        who (actor opts)
        _ (doseq [k [:period :at]
                  :let [v (get opts k)]
                  :when (and (some? v) (not (string? v)))]
            (die (str "rollout --" (name k) " needs a value")))
        base (cond
               (:period opts) (period-start (:period opts) (:at opts))
               (:at opts) (parse-instant (:at opts))
               :else t)
        heads-at (fn [id]
                   (let [evs (store/events s id)]
                     [(dag/heads evs) (write-at base evs)]))
        all (vec (all-ticket-ctx s))
        children (rollout-children all proc-name t path)
        child-of (into {} (for [c children :when (not (:left? c))]
                            [(:subject c) (:id c)]))
        ;; how many earlier tickets of a subject have left: part of a
        ;; returning subject's ticket id, so its new ticket never shares
        ;; an id with the one that left in the same period
        episodes (frequencies (map :subject (filter :left? children)))
        leavers (sort-by :subject
                         (for [c children
                               :when (not (or (:left? c) (:settled? c)))
                               :let [why (leave-reason run (:subject c))]
                               :when why]
                           (assoc c :why why)))
        _ (if (:retire opts)
            (doseq [{:keys [id subject why]} leavers]
              (let [[parents at] (heads-at id)]
                (append!* s (event/assert-fact
                             {:ticket id :actor who :at at :parents parents
                              :path [:population :left] :value why})
                          opts)
                (println (str subject ": " why " — retired " (sid id)))))
            (when (seq leavers)
              (println (str (count leavers) " ticket(s) whose "
                            (if (= noun "repo") "repository" "subject")
                            " left the population"
                            " (pass --retire to record it): "
                            (str/join ", " (map #(str (:subject %) " (" (:why %) ")")
                                                leavers))))))]
    (if (empty? in-scope)
      ;; nothing to roll out mints nothing, a parent included: an empty
      ;; checklist would be a ticket about no subject
      (println (str "0 " noun "(s) in scope" scope-note " — nothing rolled out"))
      (rollout-mint! (assoc run :s s :t t :who who :base base :heads-at heads-at
                            :all all :child-of child-of :episodes episodes
                            :members in-scope)))))

(defn- rollout-mint!
  "Mint the parent if missing, a child per uncovered member in scope, and
  the links that make the parent's checklist. A [:repo] subject keeps the
  id inputs it always had; any other subject path joins them, so the same
  string under two subject facts names two different tickets."
  [{:keys [s t who base heads-at all child-of episodes proc-name proc path
           noun members opts scope-note]}]
  (let [parent-title (or (:parent-title opts) (str proc-name " rollout"))
        ;; refused before the parent is minted, so a definition the
        ;; store does not admit leaves no childless parent behind
        _ (when (some #(nil? (child-of (:subject %))) members)
            (cli-core/require-pinnable! proc-name (archive-process! proc) who opts))
        parent-id
        (or (when-let [p (:parent opts)] (resolve-id s p))
            (some (fn [{:keys [id state events process roles]}]
                    (when (and (= parent-title (display-title state))
                               (not (next-lens/settled? process events t roles)))
                      id))
                  all)
            (let [track (load-process "track")
                  track-hash (archive-process! track)
                  e (event/create-ticket
                     {:ticket (minted-id "rollout" "parent" parent-title track-hash who base)
                      :actor who :at base
                      :title parent-title :process :track
                      :version (:process/version track)
                      :process-hash track-hash})]
              (append!* s e opts)
              (println (str "parent " (sid (:event/ticket e))
                            " \"" parent-title "\""))
              (:event/ticket e)))
        proc-hash (archive-process! proc)
        repo-subject? (= path [:repo])
        assert! (fn [id fpath value]
                  (let [[parents at] (heads-at id)]
                    (append!* s (event/assert-fact
                                 {:ticket id :actor who :at at :parents parents
                                  :path fpath :value value})
                              opts)))
        created (atom 0)]
    (doseq [{:keys [subject repo]} members]
      (let [child-title (str proc-name ": " subject)
            child (or (child-of subject)
                      (let [id (apply minted-id "rollout" "child" proc-name proc-hash
                                      (concat (when-not repo-subject? [path])
                                              [subject who base]
                                              (when-let [n (episodes subject)] [n])))
                            e (event/create-ticket
                               {:ticket id :actor who :at base
                                :title child-title
                                :process (keyword proc-name)
                                :version (:process/version proc)
                                :process-hash proc-hash})]
                        (append!* s e opts)
                        (assert! id path (if repo-subject? (repo-key subject) subject))
                        (when (and repo (not repo-subject?))
                          (assert! id [:repo] (repo-key repo)))
                        (swap! created inc)
                        id))
            {:keys [state]} (ticket-ctx s parent-id)]
        ;; re-runs converge names too: retitling is a superseding fact
        (let [cstate (:state (ticket-ctx s child))]
          (when-not (= child-title (display-title cstate))
            (assert! child [:title] child-title)))
        ;; the link rel is the subject's OWN identity (a keyword when it
        ;; reads as one, the string otherwise) — an injective key, so a
        ;; flat `a.b` and a nested `a/b` never collapse to the same [:link]
        ;; path and drop a child from the checklist.
        (let [rel (repo-key subject)]
          (when-not (= (str child)
                       (red/fact-value state [:link rel]))
            (assert! parent-id [:link rel] (str child))))))
    (println (str @created " ticket(s) created, "
                  (- (count members) @created) " already covered, "
                  (count members) " " noun "(s) total" scope-note
                  " — the living checklist:"))
    (let [{:keys [state]} (ticket-ctx s parent-id)]
      (doseq [line (link-lines s t state)]
        (println "  " line)))
    (println (str "watch it: tik status " (sid parent-id)))))

(defn- period-start
  "Porcelain-only: the canonical UTC start instant of a recurring PERIOD
  label, so the minted events carry a deterministic `:at` and stay
  byte-identical across nodes (the content-address dedup above needs every
  field deterministic, `:at` included — wall-clock `now` would differ per
  fire and defeat it). Only porcelain reads a calendar; the kernel stays
  clockless. Recognizes the ISO forms schedules use — year, quarter,
  month, day, and ISO week (Monday 00:00Z of the week). A freeform label
  that matches none needs an explicit --at to pin its instant."
  [label at-opt]
  (if at-opt
    (parse-instant at-opt)
    (letfn [(utc [^LocalDate d] (.toInstant (.atStartOfDay d ZoneOffset/UTC)))
            (iso-week [y w]
              (let [jan4 (LocalDate/of (int y) 1 4)              ; ISO week 1 always contains Jan 4
                    monday1 (.minusDays jan4 (dec (.getValue (.getDayOfWeek jan4))))]
                (.plusWeeks monday1 (dec w))))]
      (try
        (condp re-matches label
          #"(\d{4})"                 :>> (fn [[_ y]] (utc (LocalDate/of (Integer/parseInt y) 1 1)))
          #"(\d{4})-Q([1-4])"        :>> (fn [[_ y q]] (utc (LocalDate/of (Integer/parseInt y)
                                                                          (int (inc (* 3 (dec (Integer/parseInt q))))) 1)))
          #"(\d{4})-(\d{2})"         :>> (fn [[_ y m]] (utc (LocalDate/of (Integer/parseInt y) (Integer/parseInt m) 1)))
          #"(\d{4})-(\d{2})-(\d{2})" :>> (fn [[_ y m d]] (utc (LocalDate/of (Integer/parseInt y) (Integer/parseInt m) (Integer/parseInt d))))
          #"(\d{4})-W(\d{2})"        :>> (fn [[_ y w]] (utc (iso-week (Integer/parseInt y) (Integer/parseInt w))))
          (die (str "period " label " is not a recognized calendar label"
                    " (yyyy, yyyy-Qn, yyyy-MM, yyyy-MM-dd, yyyy-Www);"
                    " pass --at <ISO-8601 instant> to pin a freeform label")))
        (catch java.time.DateTimeException _
          (die (str "period " label " has an out-of-range date component")))))))

(defn cmd-recur
  "recur <process> --period <label> [--at <inst>] [--title T] [--actor A]
  Idempotently mint the CURRENT period's ticket for a recurring process:
  create one only if no ticket for this process already carries
  period=<label>, else report the existing one. The cadence lives OUTSIDE
  the log — a cron/systemd timer runs this on schedule; tik never stores
  or enforces a schedule (§19), it only derives \"does this period's
  ticket exist yet?\" and mints on a miss. So re-running is safe and a
  missed run self-heals on the next fire. The label is the caller's word
  (2026-W29, 2026-Q3) — the kernel supplies no clock. Sibling of rollout:
  the same idempotent-create-what-is-missing shape.

  The minted events are a PURE FUNCTION of their intent: the ticket id
  derives from every byte the create event carries (process and its hash,
  period, title, actor, claimed instant — see `minted-id`) and `:at` is
  the period start (derived from the label, or --at for a freeform one).
  So two backends that cannot see each other yet — firing the same
  schedule concurrently — mint byte-identical events that union-merge
  into ONE ticket. That is the leaderless exactly-once path: no lock, no
  single writer needed to avoid duplicates. Backends that differ in
  delegate or definition mint distinct tickets, each with one create."
  [{:keys [pos opts]}]
  (let [proc-name (or (first pos)
                      (die "usage: tik recur <process> --period <label> [--at <inst>] [--title T]"))
        period (or (:period opts)
                   (die (str "recur needs --period <label> (e.g. 2026-W29):"
                             " the kernel has no clock, so the caller names"
                             " the period")))
        _ (doseq [k [:period :at :title]
                  :let [v (get opts k)]
                  :when (and (some? v) (not (string? v)))]
            (die (str "recur --" (name k) " needs a value")))
        proc (load-process proc-name)
        pk (keyword proc-name)
        s (the-store)
        existing (some (fn [{:keys [id state]}]
                         (when (and (= pk (:process state))
                                    (= period (str (red/fact-value state [:period]))))
                           id))
                       (all-ticket-ctx s))]
    (if existing
      (println (str "already have " proc-name " for " period ": " (sid existing)
                    " — nothing recorded"))
      (let [at (period-start period (:at opts))
            who (actor opts)
            title (or (:title opts) (str proc-name " " period))
            proc-hash (archive-process! proc)
            id (minted-id "recur" proc-name proc-hash period title who at)
            e (event/create-ticket {:ticket id :actor who :at at
                                    :title title
                                    :process pk
                                    :version (:process/version proc)
                                    :process-hash proc-hash})]
        (append!* s e opts)
        (append!* s (event/assert-fact {:ticket id :actor who :at at
                                        :parents #{(:event/id e)}
                                        :path [:period] :value period})
                  opts)
        (cache-flush!)
        (println (str "created " proc-name " for " period ": " (sid id)))))))

(defn- env-name
  "A fact path as an environment variable name: segments joined with
  `__`, upper-cased, every character outside [A-Z0-9_] replaced with
  `_`, under the `TIK_FACT_` prefix — so [:candidate :repo] becomes
  TIK_FACT_CANDIDATE__REPO. Path segments are rendered without `name`,
  which throws on the non-keyword a hostile log can carry."
  [path]
  (str "TIK_FACT_"
       (-> (str/join "__" (map #(str/replace (str %) #"^:" "") path))
           str/upper-case
           (str/replace #"[^A-Z0-9_]" "_"))))

(defn- env-value
  "A fact value as a shell would want it: a keyword loses its colon
  (:carry -> carry), an Instant its object wrapper, and anything with no
  flat form keeps its EDN so the probe can parse what it asked for."
  [v]
  (cond
    (keyword? v) (subs (pr-str v) 1)
    (string? v) v
    (or (number? v) (boolean? v) (uuid? v) (instance? Instant v)) (str v)
    :else (pr-str v)))

(defn fact-env
  "The ticket's own PRESENT facts as environment variables, so a probe
  whose subject is a fact rather than a repository can tell WHICH
  subject this invocation is about. One repository holding many
  subjects — a package, a service, a tenant, a workload per ticket — is
  otherwise unprobeable: cwd and TIK_REPO are identical across every one
  of those tickets, and the discriminator sits in a fact the probe
  cannot see.

  Only :present facts are exported: a retracted fact lingering in the
  environment would answer a question the log no longer answers.

  Returns {:env {name value} :collisions [[name [path ...]] ...]}.
  Sanitising is lossy — [:a-b] and [:a_b] both yield TIK_FACT_A_B — and
  colliding names are DROPPED rather than resolved by an arbitrary
  winner, because a probe silently reading the wrong subject's value has
  no way to notice, while a missing variable announces itself on the
  first run. The reserved TIK_TICKET and TIK_REPO cannot be shadowed: a
  fact named `ticket` exports as TIK_FACT_TICKET, a different name by
  construction."
  [state]
  (let [entries (for [path (sort-by pr-str (keys (:facts state)))
                      :let [{:keys [status value]} (red/fact-status state path)]
                      :when (= :present status)]
                  {:name (env-name path) :value (env-value value) :path path})
        by-name (group-by :name entries)]
    {:env (into {} (for [[n [e :as es]] by-name
                         :when (= 1 (count es))]
                     [n (:value e)]))
     :collisions (vec (for [[n es] (sort-by key by-name)
                            :when (< 1 (count es))]
                        [n (mapv :path es)]))}))

(defn- probe-argv
  "The argv that runs `probe`, or {:blocked reason}. --command runs as
  given: a file it names, else a shell command. A definition's probe
  under *served-probes* runs only as the script the store serves."
  [probe from-command?]
  (if (and *served-probes* (not from-command?))
    (if-let [f (served-script probe)]
      ["sh" (str f)]
      {:blocked (str "the server serves no probe script " probe)})
    (given-argv probe)))

(def ^:dynamic *acting-entry*
  "The registry entry a command in direct mode acts through, {:name :actor
  :key}, or nil. Its store is on a server, and the bound root is a private
  copy of the fetched tickets that no probe may take for a store."
  nil)

(defn- store-variables
  "The variables that tell a probe its store, {:set {name value} :unset
  #{name}}. In direct mode they name the acting entry together with its
  actor and key, because an inherited TIK_ACTOR or TIK_KEY can belong to
  another actor, whom the server would answer or refuse instead."
  []
  (if-let [{:keys [name actor key]} *acting-entry*]
    {:set {"TIK_STORE" (str name)
           "TIK_ACTOR" (str actor)
           "TIK_KEY" (.getAbsolutePath (io/file (str key)))}
     :unset #{"TIK_ROOT"}}
    (cli-core/store-variables-of-probe)))

(defn- scratch-parent!
  "The directory below tik's state home that holds the scratch
  directories, made private to this account; throws an ex-info when that
  is not possible."
  []
  (bfs/ensure-private-directory! (str (io/file (paths/state-home) "tik" "probe"))
                                 {:existing :narrow}))

(defn- no-scratch
  "The reason a ticket is blocked by `e`, what creating its scratch
  directory threw."
  [e]
  (str "no scratch directory: " (ex-message e)))

(defn- missing-scratch
  "Why no scratch directory can be created and removed on this host, or
  nil."
  []
  (try (bfs/with-private-temp-dir {:dir (scratch-parent!) :prefix "check-"} (constantly nil))
       (catch clojure.lang.ExceptionInfo e (no-scratch e))))

(defn- in-scratch
  "Call `f` with the path of a new directory rwx------ named after ticket
  `id`, which is removed with everything in it when f returns or throws, or
  when the JVM exits first. {:result r}, with :left-behind, the path, when
  the removal failed after f returned; or {:problem why} when no directory
  could be created and f was not called."
  [id f]
  (let [dir (volatile! nil)
        result (volatile! nil)]
    (try
      (bfs/with-private-temp-dir {:dir (scratch-parent!) :prefix (str (sid id) "-")}
        (fn [d]
          (vreset! dir d)
          (vreset! result (f d))))
      {:result @result}
      (catch clojure.lang.ExceptionInfo e
        (cond
          (nil? @dir) {:problem (no-scratch e)}
          @result {:result @result :left-behind @dir}
          :else (throw e))))))

(def ^:dynamic *clone-wait-s*
  "How many seconds a probe waits for another one that runs in the same
  clone. A change-family probe takes a few seconds, so a minute is a queue
  of several; a longer wait would hold up every other ticket of a sweep."
  60)

(defn- clone-lock-file
  "The lock file of the clone `dir`: below tik's state home, never in the
  clone, where it would show as an untracked file, and named by a hash of
  the canonical path, so every way to spell the clone takes one lock."
  ^File [dir]
  (io/file (paths/state-home) "tik" "clone-locks"
           (str (subs (canonical/sha256-hex (.getCanonicalPath (io/file (str dir)))) 0 32) ".lock")))

(defn- in-clone
  "Call `f` while no other probe of this account runs in the clone `dir`:
  {:result r}, or {:busy why} when another probe held the clone for the
  whole wait and f was not called. Probes fetch a pull request into the
  clone of their repository and read FETCH_HEAD, which every ticket of the
  repository shares, so two at once could sign a fact about the other's
  commit. The lock guards a working tree of one host. No event depends on
  it, and a replica elsewhere has its own clone (ADR 0021). A host on which
  the lock cannot be taken at all still probes, with a warning."
  [dir f]
  (let [lock (clone-lock-file dir)]
    (.mkdirs (.getParentFile lock))
    (try {:result ((bridge-commit/file-lock lock *clone-wait-s*) f)}
         (catch clojure.lang.ExceptionInfo e
           (let [{::bridge-commit/keys [unavailable cause]} (ex-data e)]
             (case cause
               ::bridge-commit/held {:busy (str "another probe holds the clone " dir ": " unavailable)}
               ::bridge-commit/unusable
               (do (binding [*out* *err*]
                     (println (str "warning: " unavailable ", so nothing keeps another probe out of " dir)))
                   {:result (f)})
               (throw e)))))))

(def ^:private needs-in-order
  "What a probe can need of this host or its configuration, in the order
  an unmet need is reported in."
  [:definition :script :checkout :scratch])

(defn probe-plan
  "What running the probe of the ticket context `ctx` takes, decided
  without running it and without writing to the store:

    {:nothing reason}  there is nothing to probe: neither a [:repo] fact
                       nor a declared subject, or no probe
    {:refused reason}  the ticket's [:repo] value names no directory below
                       `holder`, which is the ticket's own fault
    {:needs {need problem} :argv :cwd :label :repo-name :subject}
                       otherwise; a problem of nil says this host meets
                       the need

  A need is this host's or its configuration's to meet. A plan holds only
  the needs its ticket has:

    :definition  the definition's :probe-cwd is one tik knows
    :script      the server serves the script a definition names in direct
                 mode
    :checkout    the ticket's repository directory exists
    :scratch     a scratch directory can be created and removed

  :cwd is the repository directory, the holder for a ticket whose subject
  has no repository, which needs no checkout, or :scratch when the
  definition as it stands in processes/ now says :probe-cwd :scratch. That
  key describes the script beside it, so it is read where the script is
  named and not from the definition the ticket pins, and a --command
  ignores it."
  [^File holder {:keys [state]} opts]
  (let [repo (red/fact-value state [:repo])
        repo-name (when repo (safe-name repo))
        definition (current-definition state)
        command (:command opts)
        probe (or command (:probe definition))
        placed? (and (nil? command) (map? definition) (contains? definition :probe-cwd))
        place (if placed? (:probe-cwd definition) :repo)
        known? (contains? lint/probe-cwds place)
        ;; only a :subject the definition declares lets a ticket
        ;; without a repository be probed
        spath (when (some? (:subject definition))
                (:path (subject-path definition true)))
        subject (when (and spath (not= spath [:repo]))
                  (some-> (red/fact-value state spath) safe-name))]
    (cond
      (and (nil? repo) (nil? subject))
      {:nothing (str "no [:repo] fact"
                     (when spath (str " and no " (pr-str spath) " subject"))
                     " — a probe runs for a ticket's repository or declared subject")}
      (nil? probe)
      {:nothing (str "process " (process-name state)
                     " declares no :probe — pass --command to run one")}
      :else
      (let [{:keys [dir error]} (when repo-name (repo-under-holder holder repo-name))]
        (if error
          {:refused error}
          (let [argv (probe-argv probe (some? command))]
            {:needs (cond-> {}
                      placed? (assoc :definition
                                     (when-not known?
                                       (str "process " (process-name state) " says :probe-cwd "
                                            (pr-str place) ", which is none of "
                                            (str/join ", " (sort (map pr-str lint/probe-cwds))))))
                      (and *served-probes* (nil? command)) (assoc :script (:blocked argv))
                      (and dir (= :repo place)) (assoc :checkout (missing-directory dir))
                      (= :scratch place) (assoc :scratch (missing-scratch)))
             :argv argv
             :cwd (if (= :scratch place) :scratch (or dir holder))
             :label (or repo-name subject)
             :repo-name repo-name
             :subject subject}))))))

(defn- unmet
  "The first need of the probe plan `plan` this host does not meet, as
  [need problem], or nil."
  [plan]
  (some (fn [need] (when-let [problem (get-in plan [:needs need])] [need problem]))
        needs-in-order))

(def ^:private stranded-lines
  "What a sweep says about a need that no open ticket has met."
  {:definition "the definition of none of the %d open ticket(s) whose process sets :probe-cwd holds a value tik knows"
   :scratch "this host can create a scratch directory for none of the %d open ticket(s) whose probe runs in one"
   :script "the server serves the probe script of none of the %d open ticket(s) that name one"
   :checkout "this host holds the repository directory of none of the %d open ticket(s) whose probe runs in one"})

(defn stranded
  "One message for each of `needs`, the needs that blocked a ticket of a
  sweep, that this host meets for no ticket of `ctxs` unsettled at `t`
  that has it. A need is judged against its own tickets only: a missing
  clone never blocks a ticket that runs in the holder, so such a ticket
  says nothing about the clones. Runs no probe, and stops at the first
  ticket whose need is met. A ticket whose definition cannot be read is
  left out, because what it needs is unknown."
  [holder ctxs opts t needs]
  (vec (for [need needs-in-order
             :when (contains? needs need)
             :let [unmet-by (reduce (fn [n {:keys [events process roles] :as ctx}]
                                      (let [plan (when-not (next-lens/settled? process events t roles)
                                                   (try (probe-plan holder ctx opts)
                                                        (catch clojure.lang.ExceptionInfo _ nil)))]
                                        (cond
                                          (not (contains? (:needs plan) need)) n
                                          (get-in plan [:needs need]) (inc (long n))
                                          :else (reduced nil))))
                                    0 ctxs)]
             :when (and unmet-by (pos? (long unmet-by)))]
         (format (stranded-lines need) unmet-by))))

(defn probe-ticket!
  "Run the probe of one ticket, `ctx` as all-ticket-ctx gives it, and
  assert each value it prints that differs from the ticket's current one
  as a fact signed by (actor opts) with the key in `opts`. With a role
  keyword as :reclaim of the last argument, a printed value equal to the
  current one is asserted again when tik.reclaim takes it back for that
  role under the ticket's pinned definition.

  A fact claims `base`, an instant every replica of the run shares, or
  1 ms after the latest event of the log when that is later (`write-at`).
  The log is read again before each fact and the facts are written in the
  order of their paths, not of the lines, so replicas that hold the same
  log and read the same values write the same events (ADR 0021).

  The probe comes from (:command opts) or the :probe of the ticket's process
  definition; it runs through the briko.process Runner `runner` (the
  local one when nil) with cwd in the ticket's repository below
  `holder`, in `holder` itself for a ticket whose subject has no
  repository, or in a scratch directory with TMPDIR set to it when the
  definition says :probe-cwd :scratch (`in-scratch`). In a repository it
  runs alone among the probes of this account (`in-clone`). Its environment
  names the store (`store-variables`) and lacks tik.context/bridge-secret-variables and the names in :withhold of
  the last argument, so a probe never sees the token of the bridge that
  started it. That hides variables and is no sandbox: the probe runs as
  this account. Never prints and never exits, so a sweep, `tik probe` and
  `bridge github` share it. Returns a map with :id, :label, :collisions
  (fact names exported for neither path, see `fact-env`) and :outcome:

    :unprobeable  there is nothing to probe; :reason says why
    :blocked      the probe did not run; :reason says why, and :need names
                  the unmet need of `probe-plan` when the cause is this
                  host's or its configuration's and not the ticket's.
                  :busy? says that another probe held the ticket's clone
                  for longer than *clone-wait-s*, which passes by itself
    :failed       the probe ran and answered nothing usable; :problem
    :ran          the probe ran; :facts [[key value] ...] it asserted
                  because they changed, :reclaimed those it took back for
                  the role, :appended, the ids of the events that hold
                  either, and :gained, the stages the ticket reached
                  through them

  :left-behind is the path of a scratch directory that could not be
  removed after the probe ran."
  [s ^File holder {:keys [id events state process roles] :as ctx} opts runner ^Instant base & [{role :reclaim :keys [withhold]}]]
  (let [{:keys [nothing refused argv cwd label repo-name subject] :as plan} (probe-plan holder ctx opts)
        [need problem] (unmet plan)
        answer {:id id :label label :collisions []}]
    (cond
      nothing (assoc answer :outcome :unprobeable :reason nothing)
      refused (assoc answer :outcome :blocked :reason refused)
      need (assoc answer :outcome :blocked :reason problem :need need)
      :else
      (let [{facts :env collisions :collisions} (fact-env state)
            before (stage/effective-reached process events (now) roles)
            {store :set other-store :unset} (store-variables)
            run (fn [dir more]
                  (proc/run argv
                            (merge (context/child-env-options
                                    ;; the reserved names land LAST: a fact can
                                    ;; add to the probe's world, never rewrite
                                    ;; which ticket it is
                                    (cond-> (merge facts store more {"TIK_TICKET" (str id)})
                                      repo-name (assoc "TIK_REPO" repo-name)
                                      subject (assoc "TIK_SUBJECT" subject))
                                    (into context/bridge-secret-variables (concat withhold other-store)))
                                   {:dir (str dir)
                                    :timeout-ms script-timeout-ms
                                    :max-out-bytes probe-max-bytes
                                    :err-keep :tail
                                    :runner runner})))
            {r :result :keys [problem busy left-behind]}
            (cond
              (= :scratch cwd) (in-scratch id (fn [d] (run d {"TMPDIR" d})))
              (contains? (:needs plan) :checkout) (in-clone cwd #(run cwd nil))
              :else {:result (run cwd nil)})
            answer (cond-> (assoc answer :collisions collisions)
                   left-behind (assoc :left-behind left-behind))]
        (cond
          problem (assoc answer :outcome :blocked :reason problem :need :scratch)
          busy (assoc answer :outcome :blocked :reason busy :busy? true)
          (script-problem r) (assoc answer :outcome :failed :problem (script-problem r))
          :else
          (let [lines (for [line (str/split-lines (:out r))
                             :let [[_ k v] (re-matches #"\s*([^=\s]+)=(.*)" line)]
                             :when k
                             :let [path (parse-key k)]]
                         {:k k :path path :value (typed-value process path (str/trim v))})
                ;; stable, so a key printed twice keeps its last value last
                printed (vec (sort-by (comp pr-str :path) lines))
                current #(red/ticket-state (credited-events s id))
                write! (fn [{:keys [k path value]}]
                         (let [log (store/events s id)
                               e (append!* s (event/assert-fact
                                              {:ticket id :actor (actor opts)
                                               :at (write-at base log)
                                               :parents (dag/heads log)
                                               :path path :value value})
                                           opts)]
                           {:fact [k value] :event (:event/id e)}))
                asserted (vec (for [{:keys [path value] :as line} printed
                                    :when (not= value (red/fact-value (current) path))]
                                (write! line)))
                ;; Judged after every changed value is stored: a probe may
                ;; print both paths of a [:different-person a b], and a
                ;; reclaim before the other path's write would leave both
                ;; with one signer.
                rule (when role (reclaim/rule process roles role (actor opts)))
                reclaimed (vec (for [{:keys [path value] :as line} printed
                                     :when (contains? (:trusted rule) path)
                                     :when (reclaim/reclaims? rule (current) path value)]
                                 (write! line)))
                after (let [events (credited-events s id)]
                        (stage/effective-reached process events (now)
                                                 (roles-for process (role-source) {:store s :id id :events events})))]
            (assoc answer :outcome :ran :facts (mapv :fact asserted)
                   :reclaimed (mapv :fact reclaimed)
                   :appended (mapv :event (into asserted reclaimed))
                   :gained (vec (sort-by str (remove before after))))))))))

(defn probe-recorded!
  "`probe-ticket!` with the same arguments and answer, keeping what the
  probe read (tik.probe-record) once it ran: the log of `ctx`, as it was
  before the run, and the events the probe appended. An event somebody
  else stored meanwhile is in neither, so it leaves the ticket due, and so
  does a probe that was blocked or failed. Nothing is kept for a --command,
  which is not the ticket's own probe, or in direct mode, whose root is a
  private copy that goes away. A record that cannot be written costs one
  more probe, so it is a warning and the facts stand."
  [s holder ctx opts runner base & [{role :reclaim :as more}]]
  (let [{:keys [id outcome appended] :as result} (probe-ticket! s holder ctx opts runner base more)]
    (when (and (= :ran outcome) (nil? (:command opts)) (nil? *acting-entry*))
      (try (record/record! (root) (actor opts) role id
                           (record/events-digest (concat (map :event/id (:log ctx)) appended)))
           (catch Exception e
             (binding [*out* *err*]
               (println (str "warning: what the probe of " (sid id) " read was not recorded: "
                             (ex-message e)))))))
    result))

(defn left-behind-line
  "The warning about the scratch directory the probe-ticket! result
  `result` left, or nil."
  [{:keys [id left-behind]}]
  (when left-behind
    (str "warning: the scratch directory of " (sid id) " could not be removed: " left-behind)))

(def ^:private ids-shown
  "How many tickets a line about one host cause names."
  20)

(defn- print-causes!
  "Print one line per host cause of `blocked`, probe-ticket! results that
  name a :need: how many tickets it blocks and which."
  [blocked]
  (doseq [[reason results] (sort-by key (group-by :reason blocked))
          :let [more (- (count results) (long ids-shown))]]
    (println (str "cannot probe " (count results) " ticket(s): " reason ": "
                  (str/join ", " (map (comp sid :id) (take ids-shown results)))
                  (when (pos? more) (str " and " more " more"))))))

(defn- where-selection
  "The ticket contexts of `ctxs` whose row (`row-of` applied to the
  context) satisfies the selector predicate `pred`, in their order, as
  :matched, and [id message] for every context whose row could not be
  built, as :unreadable. One ticket whose derivation throws never hides
  the others, and is named rather than dropped, because a sweep that
  quietly loses a ticket reads as one that probed it."
  [pred row-of ctxs]
  (reduce (fn [acc ctx]
            (try (if (pred (row-of ctx))
                   (update acc :matched conj ctx)
                   acc)
                 (catch clojure.lang.ExceptionInfo e
                   (update acc :unreadable conj [(:id ctx) (ex-message e)]))))
          {:matched [] :unreadable []}
          ctxs))

(defn probe-answer
  "The probe-ticket! result `result` as `tik probe <id> --edn` prints it:
  one map, every key present only when it says something."
  [{:keys [id] :as result}]
  (into {:ticket id}
        (filter (comp some? val))
        (select-keys result [:outcome :need :reason :problem :facts :reclaimed :gained :busy?])))

(defn one-ticket-format!
  "Die when `opts` ask for a machine format of a sweep: a sweep's lines
  cover many tickets and the host, and no single answer stands for them."
  [named opts]
  (when (and (not named) (not= :human (output-format opts)))
    (die "probe --edn and --format print the answer of one ticket; name its id")))

(defn probe!
  "probe [<id> | --where SELECTOR] [--command C] [--reclaim ROLE] [--at I | --period L]
  Auto-derive facts from the world: for every open ticket carrying a
  [:repo] fact or the :subject fact its definition declares (or just
  <id>), run the probe — an executable printing key=value lines — with
  cwd set to that ticket's repository under the store holder, or the
  holder itself for a ticket whose subject has no repository, or, when the
  definition as it stands now says :probe-cwd :scratch, a new directory
  below $XDG_STATE_HOME/tik/probe that TMPDIR names too and that is removed
  after the run, and assert
  each CHANGED value as an ordinary signed fact. The probe comes from --command or the :probe field of the
  ticket's process definition (looked up by name — a porcelain
  convenience, never derivation semantics). In direct mode a
  definition's probe probes/<name> runs only as the script the server
  serves beside the definitions, checked against the digest it states. Idempotent by
  construction: unchanged values assert nothing; stages derive from
  whatever landed.

  `--reclaim ROLE` names the role the probe speaks for. A printed value
  equal to the current one is then signed again when the pinned definition
  reads its path through [:signed-by ROLE path] and the current signer
  holds none of the roles that read it that way (tik.reclaim). An actor
  who may not speak for ROLE is refused before any probe runs. Whoever
  names a role signs as its member whatever the probe prints, so a member
  of :verifier passing --reclaim verifier signs as the verifier what the
  probe reports for another role.

  `--at INSTANT` or `--period LABEL` (a label recur reads, for its first
  instant) is the base every fact of the run claims its time from: that
  instant, or 1 ms after the latest event of the ticket when that is
  later. A scheduler that fires on several replicas passes one of them, so
  replicas that read the same values from the same log write the same
  events. Without either the base is this run's own clock.

  Naming an id refuses with exit 1 and the reason when its probe cannot
  run, because \"0 fact(s) derived\" for a probe that never ran is an
  unperformed measurement wearing the shape of a clean one. A sweep goes
  on, counts and tells three cases apart:

  - nothing to probe: the ticket carries neither a [:repo] fact nor its
    definition's :subject fact, or its process declares no :probe and no
    --command supplies one. A ticket without either fact stays
    unprobeable on purpose: a change minted with --no-repo has nowhere its
    probe means anything.
  - the ticket's own fault: its [:repo] value is absolute or not strictly
    below the store holder. Each such ticket gets a line.
  - this host or its configuration: the repository is absent under the
    store holder although the probe runs in it, no scratch directory can
    be created, the server serves no such script, or :probe-cwd holds a
    value tik does not know. Each cause gets one line with its tickets.

  Blocked tickets alone do not fail a sweep. It exits 1 when a need that
  blocked one of its tickets is met here for no open ticket of the store
  that has it (`stranded`), whatever --where selected: this host can then
  run no such probe at all. In direct mode a sweep with --where fetches
  only the matching tickets and cannot tell, so it prints the causes and
  exits 0. A failed probe leaves the exit code of a sweep at 0.

  `--where SELECTOR` restricts the sweep to the tickets the selector
  picks, in the grammar of `tik ls --where` (tik.select), so a schedule
  for one process (`--where process=tls-chain`) runs no other process's
  probe. Everything else stays as in the whole-store sweep: settled
  tickets are left alone, unprobeable and blocked ones are counted. A
  selector that picks nothing is a clean run that says so. A blank
  selector is refused, because it would match every ticket, and so is a
  selector together with an id, since the id already chooses the one
  ticket.

  The probe's environment carries TIK_TICKET, TIK_REPO when the ticket
  has a repository, TIK_SUBJECT when it has a declared subject, and every
  present fact as TIK_FACT_<PATH> (see `fact-env`) — the facts are the
  ergonomic path, the id the escape hatch for a probe that needs more
  than them (`tik status \"$TIK_TICKET\" --format json`). TIK_STORE or
  TIK_ROOT names the store this command acts on, so that a bare tik in the
  probe reads the same one, and the variables a bridge falls back to for
  its token are removed.

  With --edn or --format edn|json a named ticket is answered by one map
  on stdout (`probe-answer`) in place of the lines, whatever the outcome,
  and the exit code says the same as without it. A sweep refuses both.

  Returns the exit code of a sweep, so that a caller with work left after
  the last probe ends the command itself. Naming an id whose probe did not
  run or failed ends the command here."
  [{:keys [pos opts runner]}]
  (let [named (first pos)
        where (:where opts)
        _ (when (:server opts)
            (die (str "probe --server asks the server of a store in direct mode, and this"
                      " store is not one; leave it out to run the probe here")))
        _ (one-ticket-format! named opts)
        data? (not= :human (output-format opts))
        _ (when (and named where)
            (die (str "probe takes either a ticket id or --where, not both"
                      " — the id already chooses the ticket")))
        ;; the empty selector matches everything, so a blank value (an
        ;; unset variable in a schedule) would quietly widen the run to
        ;; the whole store
        _ (when (and (string? where) (str/blank? where))
            (die "probe --where needs a selector; omit --where to probe every open ticket"))
        role (when (contains? opts :reclaim)
               (or (reclaim/role-named (:reclaim opts))
                   (die (str "probe --reclaim needs a role name, not " (pr-str (:reclaim opts))))))
        _ (doseq [k [:period :at]
                  :let [v (get opts k)]
                  :when (and (some? v) (not (string? v)))]
            (die (str "probe --" (name k) " needs a value")))
        given-base (cond
                     (:period opts) (period-start (:period opts) (:at opts))
                     (:at opts) (parse-instant (:at opts)))
        ;; compiled before the store is read, so a malformed selector
        ;; refuses with nothing probed
        pred (when where (query/compiled-selector where))
        s (the-store)
        t (now)
        holder (store-holder)
        ;; a named ticket derives strictly (die if it cannot); the whole
        ;; store isolates per ticket, so one poison never aborts the sweep
        all (when-not named (all-ticket-ctx s))
        {selected :matched unreadable :unreadable}
        (when pred
          (where-selection pred #(query/selector-row t %) all))
        _ (doseq [[id message] unreadable]
            (binding [*out* *err*]
              (println (str "skipping " (sid id) ": " message))))
        ctxs (cond
               named [(load-ticket s named)]
               pred selected
               :else all)
        ;; the sweep leaves settled tickets alone; a named ticket is
        ;; probed on request, settled or not
        probed? (fn [{:keys [events process roles]}]
                  (or named (not (next-lens/settled? process events t roles))))
        _ (when-let [why (when role
                           (reclaim/refusal role (actor opts) (membership/bindings (role-source)) (filter probed? ctxs)))]
            (die (str "probe --reclaim refused, nothing probed: " why)))
        changed (atom 0)
        ran (atom 0)
        failed (atom 0)
        unprobeable (atom 0)
        blocked (atom [])]
    (doseq [ctx ctxs
            :when (probed? ctx)
            :let [{:keys [id label outcome reason need problem facts reclaimed gained collisions]
                   :as result}
                  (probe-recorded! s holder ctx opts runner (or given-base t) {:reclaim role})]]
      (when-let [line (left-behind-line result)]
        (binding [*out* *err*] (println line)))
      (doseq [[n paths] collisions]
        (binding [*out* *err*]
          (println (str (sid id) " " label ": " n
                        " is ambiguous between "
                        (str/join " and " (map pr-str paths))
                        " — exported for neither"))))
      (when data?
        (emit-data opts (probe-answer result))
        (when-not (= :ran outcome) (exit! 1)))
      (case (if data? :answered outcome)
        :answered nil
        ;; Naming an id asks for THIS ticket's probe; when it cannot run,
        ;; the answer is why, not a summary line that reads like success.
        (:unprobeable :blocked)
        (cond
          named (die (str "cannot probe " (sid id) " — " reason))
          (= :unprobeable outcome) (swap! unprobeable inc)
          :else (do (swap! blocked conj result)
                    (when-not need
                      (println (str "cannot probe " (sid id) ": " reason)))))
        :failed (do (swap! failed inc)
                    (println (str (sid id) " " label ": probe failed — " problem))
                    ;; one bad repo must not abort a store sweep, but a
                    ;; named ticket whose probe failed did not measure
                    ;; anything
                    (when named (exit! 1)))
        :ran (do (swap! ran inc)
                 (doseq [[facts note] [[facts nil]
                                       [reclaimed (str " (reclaimed for " role ")")]]
                         [k value] facts]
                   (swap! changed inc)
                   (println (str (sid id) " " label ": " k " = " (pr-str value) note)))
                 (when (seq gained)
                   (println (str (sid id) " " label " -> "
                                 (tint "32" (str/join ", " (map name gained)))))))))
    (print-causes! (filter :need @blocked))
    ;; the count of facts alone cannot separate "every probe ran and the
    ;; world had not moved" from "no probe ran"; both are 0, and only one
    ;; of them measured anything
    (cond
      data? nil
      (and pred (empty? ctxs))
      (println (str "no ticket matches --where " where " — nothing probed"))
      :else
      (println (str @changed " fact(s) derived from the world — signed like"
                    " any other claim"
                    " (" @ran " probe(s) ran"
                    (when (pos? @failed)
                      (str ", " @failed " failed"))
                    (when (seq @blocked)
                      (str ", " (count @blocked) " ticket(s) blocked"))
                    (when (pos? @unprobeable)
                      (str ", " @unprobeable " ticket(s) had nothing to probe"))
                    (when pred
                      (str ", " (count ctxs) " ticket(s) matched --where"))
                    ")")))
    (let [needs (into #{} (keep :need) @blocked)
          messages (when-not (and *acting-entry* pred)
                     (stranded holder all opts t needs))]
      (binding [*out* *err*]
        (doseq [m messages] (println (str "tik: " m))))
      (if (seq messages) 1 0))))

(defn cmd-probe
  "probe [<id> | --where SELECTOR] [--command C] [--reclaim ROLE] [--at I | --period L]
  `probe!`, ending the command with its exit code when that is not 0."
  [parsed]
  (let [code (probe! parsed)]
    (when-not (zero? (long code)) (exit! code))))

(defn cmd-pack
  "pack [<id>]: consolidate settled tickets' loose event files into
  one content-addressed events.<hash>.pack + index per ticket (given an id,
  pack that ticket regardless of settledness). The pack holds the
  exact per-event hashed byte regions, so verify still checks every
  event against its id — as a slice. Appends after packing land loose
  and merge on read; re-packing folds them in. Fewer inodes, fewer
  git objects, and the board fingerprints a packed ticket by the pack's
  content-addressed name in the listing it reads anyway."
  [{:keys [pos]}]
  (when (db-path)
    (die "pack is for the file store — the SQLite backend is already one file"))
  (let [s (the-store)
        t (now)
        ids (if (seq pos)
              [(resolve-id s (first pos))]
              (for [{:keys [id events process roles]} (all-ticket-ctx s)
                    :when (next-lens/settled? process events t roles)]
                id))
        packed (atom 0)]
    (doseq [id ids
            :let [r (fstore/pack! (root) id)]
            :when r]
      (swap! packed inc)
      (println (str (sid id) " packed " (:packed r)
                    " event(s) -> " (shash (:pack r)) "…")))
    (println (str @packed " ticket(s) packed"))
    (cache-flush!)))

(defn cmd-gc
  "gc [--apply]: collect ORPHANED archived process definitions — files
  in processes/by-hash/ that NO ticket currently pins (every ticket that
  once used one has since migrated away) and that are not the current
  version of a named definition in processes/, together with their
  publication signatures, which sign nothing once the bytes they cover
  are gone. Dry-run BY DEFAULT (ADR 0002 caution): lists candidates and
  states the one cost.

  Removing an orphan is safe for the load-bearing surfaces: `verify`
  stays PASS and every CURRENT derivation is unchanged — the pinned hash
  of every live ticket still resolves, because an orphan is by definition
  pinned by none. The only thing lost is historical time-travel: `status
  <id> --at <before the migration that abandoned it>` then derives under
  the current named rules with a warning, instead of the exact old
  definition. The store is a git repo, so a removed definition is
  recoverable from history. Value is tidiness, not disk — definitions are
  a few KB."
  [{:keys [opts runner]}]
  (let [s (the-store)
        ;; live = every process-hash a ticket currently pins, and the
        ;; current version of every named definition: a published
        ;; definition nobody has minted a ticket against yet is the one
        ;; the next `tik new` pins, and its archive carries the signature
        live (into (into #{}
                         (keep #(:process-hash (red/ticket-state (store/events s %))))
                         (store/ticket-ids s))
                   (map #(process/process-hash (read-edn-file (process-file %))))
                   (available-processes))
        dir (io/file (root) "processes" "by-hash")
        archives (when (.isDirectory dir)
                   (filter #(str/ends-with? (.getName ^File %) ".edn")
                           (.listFiles dir)))
        orphans (remove #(contains? live (str/replace (.getName ^File %)
                                                      #"\.edn$" ""))
                        archives)]
    (if (empty? orphans)
      (println (str "gc: no orphaned definitions — every archived process"
                    " is pinned by a ticket or is a named definition's"
                    " current version"))
      (do
        (println (str (count orphans) " orphaned definition(s), pinned by no"
                      " ticket and current in no named definition:"))
        (doseq [^File f (sort-by #(.getName ^File %) orphans)]
          (println (str "  " (str/replace (.getName f) #"\.edn$" ""))))
        (println (str "removing these keeps `verify` PASS and every current"
                      " derivation intact;"))
        (println (str "only `status --at <before a migration>` degrades to a"
                      " warning + current-"))
        (println "rules fallback for tickets that once used them.")
        (if (:apply opts)
          (let [sigs (mapcat #(verify/definition-signature-files
                               dir (str/replace (.getName ^File %) #"\.edn$" ""))
                             orphans)]
            (doseq [^File f (concat orphans sigs)] (io/delete-file f))
            (println (str "removed " (count orphans) " definition(s)"
                          (when (seq sigs)
                            (str " and " (count sigs) " signature(s)"))
                          "."
                          (if (git-tracked? (root) runner)
                            " Recoverable from git history if needed."
                            (str " This store is NOT version-controlled —"
                                 " back up first (or `git init` the store)"
                                 " if you might ever need the old rules.")))))
          (println "dry run — nothing deleted. Re-run with --apply to remove."))))))


(defn cmd-init
  "init [--sqlite] [--hidden]: mark this directory as a store. The
  backend is the store's own shape (ADR 0020): the default is the
  file/git store (a `tickets/` tree, sha256sum-auditable); --sqlite is
  the single-file operational store (a `tik.db`). --hidden puts
  everything inside .tik/ (one dot-entry beside your repos — the
  portfolio-store shape); without it the store is the classic visible
  layout. Either marker makes every tik command work from ANY
  directory beneath this one. Switch backends later with `tik store
  migrate`."
  [{:keys [opts]}]
  (let [here (.getCanonicalFile (io/file "."))
        store (if (:hidden opts) (io/file here ".tik") here)
        tickets (io/file store "tickets")
        db (io/file store "tik.db")
        hidden-dir (io/file here ".tik")
        fresh-hidden? (and (:hidden opts) (not (.exists hidden-dir)))]
    ;; discovery prefers .tik/ over tickets/ in the same directory, so a
    ;; second store of the other layout here would hide the first
    (when-let [existing (first (filter #(.exists ^File %)
                                       [(io/file here "tickets") (io/file here "tik.db")
                                        (io/file hidden-dir "tickets") (io/file hidden-dir "tik.db")]))]
      (die (str "already a store: " (.getParentFile ^File existing))))
    (.mkdirs store)
    (try
      (if (:sqlite opts)
        (do (sqlite/sqlite-store (str db))       ; creates the database with its schema
            (println (str "SQLite store initialized at " db)))
        (do (.mkdirs tickets)
            (println (str "store initialized at " store))))
      (catch Throwable e
        ;; a bare .tik/ left behind would win discovery as an empty store
        (when fresh-hidden? (cli-core/delete-tree-quietly! hidden-dir))
        (throw e)))
    (println (str "every tik command run at or below " here
                  " now uses it — try:"))
    (println "  tik new track --title \"the first thing\"")
    (println "  tik author --template bug")))

(defn- open-destination
  "Opens the store a migration writes into, under the staging root `dir`."
  [^File dir to]
  (case to
    :sqlite (sqlite/sqlite-store (str (io/file dir "tik.db")))
    :file (fstore/file-store dir)))

(defn- close-databases!
  "Close the connections this process keeps to the SQLite database of
  the store root `r` and to the one a migration stages under `staging`."
  [r staging]
  (doseq [dir [r staging]
          :let [db (io/file dir "tik.db")]
          :when (.isFile db)]
    (sqlite/close-kept! (str db))))

(def ^:dynamic *open-destination*
  "How a migration opens its destination. A seam for tests, which wrap
  the real store to fail mid-copy."
  open-destination)

(defn- staged-entries
  "The names a backend occupies in a store root: what a migration builds
  under its staging directory and then moves into place."
  [to]
  (case to
    :sqlite ["tik.db" "tik.db-journal" "tik.db-wal" "tik.db-shm" "blobs"]
    :file ["tickets"]))

(defn- public-entry
  "What `tik store` shows of a registry entry: never its key settings."
  [e]
  (select-keys e [:name :root :url :org :actor]))

(defn- store-which
  "store which [--edn]: the registered store this invocation acts on, or
  exit 1 when the registry does not name it. A wrapper that must sign only
  in a registered store asks this first."
  [opts]
  (let [r (root)
        e (when (cli-core/store-established?)
            (registry/entry-for-root (registry/read-registry) r))]
    (cond
      (nil? e) (die (str "the store at " (registry/canonical-root r) " is not named in " (registry/path)))
      (:edn opts) (prn (public-entry e))
      :else (println (:name e)))))

(defn- store-ls
  "store ls [--edn]: every store the host's registry names; `*` marks the
  one this invocation acts on."
  [opts]
  (let [reg (registry/read-registry)
        here (when (cli-core/store-established?) (:name (registry/entry-for-root reg (root))))
        rows (for [[n e] (sort-by (comp name key) (:stores reg))]
               (assoc (public-entry e) :name (name n)))]
    (cond
      (:edn opts) (prn (vec rows))
      (nil? reg) (println (str "no store registry at " (registry/path)))
      :else (doseq [{sname :name :keys [root url org actor]} rows]
              (println (str (if (= sname here) "* " "  ") sname "  " (or root url)
                            "  org " org "  as " actor))))))

(defn- store-migrate
  "store migrate --to sqlite|file: convert THIS store's event backend in
  place (ADR 0020). Reads every event AND every detached sidecar
  (signatures/witnesses) from the current backend, writes them to the
  other (append is idempotent by id), verifies the full event-id and
  sidecar-name sets carried over, then removes the source. Lossless —
  authorship and countersignatures travel with the events (both backends
  hold sidecars, ADR 0007). Blobs move to the destination's layout
  (cli-core/blob-dir) and are checked before the source goes; the actors
  registry and processes are untouched.

  The destination is built in a staging directory inside the store and
  moved into place only once it verifies. A migration that fails,
  however it fails, removes the staging directory and leaves the source
  as the store's only backend, so the store keeps working and the same
  command can run again; both backends side by side would make every
  command refuse the store as ambiguous."
  [opts]
  (let [to (some-> (:to opts) str keyword)
        _ (when-not (#{:sqlite :file} to)
            (die "usage: tik store migrate --to sqlite|file"))
        r (root)
        db (io/file r "tik.db")
        tickets (io/file r "tickets")
        from (if (.isFile db) :sqlite :file)
        staging (io/file r ".tik-migrating")]
    (when (= from to)
      (die (str "this store is already " (name to) "-backed")))
    (when (.exists staging)
      (die (str staging " exists, left by an interrupted migration; remove it"
                " and run the migration again")))
    (let [src (the-store)
          ids (vec (store/ticket-ids src))
          events (vec (mapcat #(store/events src %) ids))
          src-ids (set (map :event/id events))
          sidecars (vec (for [id ids, name (store/sidecar-names src id)]
                          [id name]))
          moved? (volatile! false)]
      (.mkdirs staging)
      (try
        (let [dst (*open-destination* staging to)
              ;; blobs follow the backend's layout (cli-core/blob-dir)
              ;; and are copied by name, which is their hash
              blob-moves (vec (for [id ids
                                    :let [from-dir (blob-dir r from id)]
                                    :when (.isDirectory from-dir)
                                    ^File b (.listFiles from-dir)
                                    :when (.isFile b)]
                                [b (io/file (blob-dir staging to id) (.getName b))]))]
          ;; move bytes only — no re-signing (migration preserves
          ;; authorship, it does not re-author); events then their
          ;; endorsements
          (doseq [e events] (store/append! dst e))
          (doseq [[id name] sidecars]
            (store/put-sidecar! dst id name (store/read-sidecar src id name)))
          (doseq [[^File b ^File dest] blob-moves]
            (io/make-parents dest)
            (io/copy b dest))
          (let [dst-ids (set (mapcat #(map :event/id (store/events dst %))
                                     (store/ticket-ids dst)))
                dst-sidecars (reduce + (map #(count (store/sidecar-names dst %)) ids))
                blobs-ok (count (filter (fn [[^File b ^File dest]]
                                          (and (.isFile dest) (= (.length b) (.length dest))))
                                        blob-moves))]
            (when-not (and (= src-ids dst-ids) (= (count sidecars) dst-sidecars)
                           (= (count blob-moves) blobs-ok))
              (die (str "migration incomplete: " (count src-ids) " event(s)/"
                        (count sidecars) " sidecar(s)/" (count blob-moves) " blob(s) read, "
                        (count dst-ids) "/" dst-sidecars "/" blobs-ok
                        " written — source left intact for retry")))
            ;; a kept connection would hold the database file while it
            ;; is moved or deleted
            (close-databases! r staging)
            (case from
              :sqlite (do (doseq [suffix ["" "-journal" "-wal" "-shm"]]
                            (.delete (io/file (str db suffix))))
                          (cli-core/delete-tree! (io/file r "blobs")))
              :file (cli-core/delete-tree! tickets))
            (vreset! moved? true)
            (doseq [entry (staged-entries to)
                    :let [f (io/file staging entry)]
                    :when (.exists f)]
              (Files/move (.toPath f) (.toPath (io/file r entry))
                          (into-array CopyOption [StandardCopyOption/ATOMIC_MOVE])))
            (cli-core/delete-tree! staging)
            (println (str "moved " (count blob-moves) " blob(s)"))))
        (finally
          ;; until the source is removed the staging tree holds only
          ;; copies and goes; once it is removed the staging tree holds
          ;; the store's only copy, so it stays for the operator
          (close-databases! r staging)
          (when-not @moved? (cli-core/delete-tree-quietly! staging))))
      (println (str "migrated " (count ids) " ticket(s), " (count src-ids)
                    " event(s), " (count sidecars) " sidecar(s) to the "
                    (name to) " backend"))
      (println "run `tik verify` to confirm the derivation is unchanged"))))

(defn cmd-store
  "store migrate|ls|which: convert this store's backend, list the stores
  the host's registry names, or name the registered store this invocation
  acts on."
  [{:keys [pos opts]}]
  (case (first pos)
    "which" (store-which opts)
    "ls" (store-ls opts)
    "migrate" (store-migrate opts)
    (die "usage: tik store migrate --to sqlite|file | tik store ls [--edn] | tik store which [--edn]")))
