;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-cmd
  "The commands that write the role register (ADR 0039): `tik register
  init`, `tik register pin`, `tik roles add` and `tik roles remove`.

  Every write is an event on the register's ticket, signed by an
  authority. A write the register would not count is refused before
  anything is stored: a log never deletes, and an edit that counts for
  nothing is not what its author meant."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [actor]]
            [tik.canonical :as canonical]
            [tik.cli-core :as core :refer [append!* die exit! now role-source root signing-key the-store]]
            [tik.composite-key :as ck]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.event-signature :as event-signature]
            [tik.identity :as identity]
            [tik.process :as process]
            [tik.register :as register]
            [tik.render :refer [emit-data]]
            [tik.replica-store :as replica]
            [tik.review :as review]
            [tik.role-source :as membership]
            [tik.sign :as sign]
            [tik.store-registry :as registry]
            [tik.store.protocol :as store]))

;; ------------------------------------------------------------ keys

(defn- key-line
  "The composite public key line of the key file `file`; dies without one."
  [file]
  (try (ck/public-key-line (ck/public-key-of file))
       (catch clojure.lang.ExceptionInfo e
         (die (str file ": " (ex-message e) " - nothing was written")))))

(defn- touch-line
  "The public key line of the security key `file`, without its comment;
  dies when it is no security key."
  [file]
  (let [line (try (str/join " " (take 2 (str/split (str/trim (sign/pubkey file)) #"\s+")))
                  (catch Exception e (die (str file ": " (or (ex-message e) (str e)) " - nothing was written"))))]
    (when-not (register/touch-key-id line)
      (die (str file " is not a security key, so it adds no touch - nothing was written")))
    line))

(defn- values-of
  "Every value the flag `k` was given, in order."
  [{:keys [opts repeated]} k]
  (or (get repeated k) (when-let [v (get opts k)] [v])))

(defn- sidecars-for
  "The signatures of the event `e` by every signer in `signers`
  ({:key file :touch-key file-or-nil}), leaving out the names in `held`:
  a composite signature and, where a touch key is named, its touch."
  [e signers held]
  (let [bytes (.getBytes ^String (canonical/emit (dissoc e :event/id)) "UTF-8")]
    (into []
          (mapcat (fn [{:keys [key touch-key]}]
                    (let [id (:event/id e)
                          fpr (register/key-id (key-line key))]
                      (cond-> []
                        (not (held (event-signature/sidecar-name id fpr)))
                        (conj (try (event-signature/signed key id bytes)
                                   (catch clojure.lang.ExceptionInfo ex
                                     (die (str (ex-message ex) " - nothing was written")))))
                        (and touch-key
                             (not (held (str id ".sig." (sign/fingerprint (touch-line touch-key))))))
                        (conj (review/touch-signature touch-key e))))))
          signers)))

(defn- write-signed!
  "Store `e` on the register's ticket with the signatures of every signer,
  or, when the store holds it already, the signatures it lacks."
  [s e signers opts]
  (let [t (:event/ticket e)]
    (if (store/has-event? s t (:event/id e))
      (doseq [{:keys [name signature]} (sidecars-for e signers (set (store/sidecar-names s t)))]
        (store/put-sidecar! s t name signature))
      (let [[own & others] (sidecars-for e signers #{})]
        (append!* s e opts (cons own others))))
    (membership/forget! t)
    e))

(defn- not-in-force
  "Why no edit can be added to the register with `events` now, or nil: an
  edit builds on every one before it, and counts from the latest instant
  any of them claims."
  [events]
  (when-let [waiting (seq (register/not-yet events (now)))]
    (let [{:keys [event from]} (last (sort-by :from waiting))]
      (str "the role register holds " (count waiting) " event(s) dated ahead of this clock, and an edit"
           " made now would not be in force before " from " (" event ")"))))

(defn- assertion
  "The edit of the register `id` that sets `path` to `value`."
  [s id who path value]
  (event/assert-fact {:ticket id :actor who :at (now)
                      :parents (dag/heads (store/events s id))
                      :path path :value value}))

;; ------------------------------------------------------------ init

(def ^:private init-usage
  (str "usage: tik register init --key K [--touch-key T] [--key K2 [--touch-key T2]]"
       " [--threshold N] [--human ACTOR=FINGERPRINT,…] [--dry-run]"))

(defn- init-signers
  "The signers `tik register init` names, one per --key. Touch keys pair
  with keys by their order, so there are as many of them or none."
  [{:keys [opts] :as parsed}]
  (let [ks (or (seq (values-of parsed :key)) (some-> (signing-key opts) list) (die init-usage))
        ts (values-of parsed :touch-key)]
    (when-not (or (empty? ts) (= (count ks) (count ts)))
      (die (str "give one --touch-key for each --key, or none; got " (count ks) " key(s) and "
                (count ts) " touch key(s) - nothing was written")))
    (mapv (fn [k t] (cond-> {:key k} t (assoc :touch-key t)))
          ks (concat ts (repeat nil)))))

(defn- declared-humans
  "{actor [fingerprint …]} of every --human flag."
  [parsed]
  (into {}
        (for [v (values-of parsed :human)
              :let [[a fprs] (str/split (str v) #"=" 2)
                    fprs (vec (sort (distinct (remove str/blank? (str/split (str fprs) #",")))))]]
          (if (and (identity/principal? a) (seq fprs) (every? register/fingerprint? fprs))
            [a fprs]
            (die (str "--human takes ACTOR=FINGERPRINT[,FINGERPRINT…], each fingerprint the 64 hex"
                      " characters tik key public prints, not " (pr-str v)))))))

(defn- uncountable
  "The members of `bindings` a register with `humans` would never count,
  because no definition opens their role to agents:
  [{:role :kind :members [actor …]}]. `kinds` as tik.process/role-kinds."
  [bindings humans kinds]
  (vec (for [[role {:keys [members]}] (sort-by key bindings)
             :let [kind (get kinds role)
                   dropped (when (contains? #{nil :humans} kind)
                             (vec (sort (distinct (remove #(contains? humans %) members)))))]
             :when (seq dropped)]
         {:role role :kind kind :members dropped})))

(defn- uncountable-text
  "What one entry of `uncountable` says, and how to repair it."
  [{:keys [role kind members]}]
  (str "role " (name role) ": " (str/join ", " members) " would never count, because "
       (if kind "a definition reserves the role for humans"
           "no definition declares whom it admits, which reserves it for humans")
       " - declare it :admits :agents or :anyone in a definition version, or name the human with --human"))

(defn- init-plan
  "What `tik register init` would write for the signers it was given."
  [{:keys [opts] :as parsed} signers]
  (let [who (actor opts)
        _ (when-not (identity/principal? who) (die (str "not an actor name: " who)))
        entries (mapv (fn [{:keys [key touch-key]}]
                        (cond-> {:actor who :key (key-line key)}
                          touch-key (assoc :touch-key (touch-line touch-key))))
                      signers)
        threshold (or (if-let [n (:threshold opts)] (parse-long (str n)) 1) 0)
        authorities {:threshold threshold :authorities entries}
        _ (when-not (register/authorities-value? authorities)
            (die (str "these keys make no authority set: the keys must differ and --threshold lie"
                      " between 1 and their number - nothing was written")))
        roots (register/roots entries)
        humans (update (declared-humans parsed) who #(vec (sort (distinct (concat % roots)))))
        bindings (or (try (membership/read-file (root))
                          (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
                     {})
        kinds (process/role-kinds (membership/definitions (root)))]
    {:ticket (register/register-id roots)
     :actor who
     :roots roots
     :authorities authorities
     :humans humans
     :roles (into (sorted-map) (for [[r {:keys [members]}] bindings] [r (vec (sort (distinct members)))]))
     :uncountable (uncountable bindings humans kinds)}))

(defn- unregistered
  "What the store's `actors` file lacks of the keys in `plan`: the gate
  that admits the register's events judges their signatures by it."
  [{:keys [actor authorities]}]
  (let [f (io/file (root) "actors")
        text (if (.isFile f) (slurp f) "")
        granted (event-signature/registry text)]
    (vec (for [{:keys [key touch-key]} (:authorities authorities)
               line [(let [{a :actor ns :namespaces} (get granted (register/key-id key))]
                       (when-not (and (= a actor) (contains? ns event-signature/context)) key))
                     (when (and touch-key
                                (not-any? #(and (str/starts-with? % (str actor " "))
                                                (str/includes? % (second (str/split touch-key #" "))))
                                          (str/split-lines text)))
                       touch-key)]
               :when line]
           (str (subs line 0 (min 48 (count line))) "…")))))

(defn- same-authorities?
  "Whether two authorities values name the same entries under the same
  threshold, in whatever order."
  [a b]
  (and (= (:threshold a) (:threshold b))
       (= (set (:authorities a)) (set (:authorities b)))))

(defn- differing
  "Where the register `fold` (tik.role-source/fold-ticket) already decides
  something other than the plan, as one text each. init completes a
  register and never changes what an authority signed into it."
  [{:keys [genesis events credited] :as fold} {:keys [authorities humans roles]}]
  (when genesis
    (let [counted (into #{} (comp (filter #(contains? credited (:event/id %)))
                                  (map #(get-in % [:event/body :fact/path])))
                        events)
          names #(if (seq %) (str/join ", " %) "nobody")]
      (vec (concat
            (when-not (same-authorities? authorities fold)
              ["its authorities, their touch keys or its threshold are others than these flags give"])
            (when (and (counted register/path-humans) (not= humans (:humans fold)))
              [(str "it declares the humans " (names (sort (keys (:humans fold)))) " with keys other than"
                    " these flags give for " (names (sort (keys humans)))
                    " - repeat the --human flags it was created with")])
            (for [[role members] roles
                  :let [held (get-in fold [:roles role :members])]
                  :when (and (contains? (:roles fold) role) (not= members held))]
              (str "role " (name role) " holds " (names held) ", and roles.edn says " (names members)
                   " - remove the stale roles.edn, and change a role with tik roles add or remove")))))))

(defn- print-plan [{:keys [ticket roots authorities humans roles uncountable differs]}]
  (println (str "register: " ticket))
  (println "roots (base64 -d of each key line's key, then shasum -a 256, prints the same):")
  (doseq [r roots] (println (str "  " r)))
  (println (str "authorities: " (str/join ", " (for [{:keys [actor touch-key]} (:authorities authorities)]
                                                 (str actor (when touch-key " with a touch"))))
                "; changing them takes " (:threshold authorities) " of them"))
  (doseq [[h fprs] (sort-by key humans)]
    (println (str "human: " h " with " (count fprs) " key(s)")))
  (doseq [[role members] roles]
    (println (str "role " (name role) ": " (str/join ", " members))))
  (doseq [u uncountable] (println (str "refused: " (uncountable-text u))))
  (doseq [d differs] (println (str "refused: the register exists, and " d))))

(defn- write-register!
  "Write what the store's ticket lacks of `plan`: the create event and the
  genesis, each signed by every signer, then the humans and each role no
  edit that counts decides yet, signed by the first. A run that stopped
  part way is completed by the next one with the same keys."
  [s {:keys [ticket actor authorities humans roles]} signers opts]
  (let [opts (assoc opts :key (:key (first signers)))
        held (store/events s ticket)
        create (or (first (filter #(and (register/register-create? %) (= actor (:event/actor %))) held))
                   (event/create-ticket {:ticket ticket :actor actor :at (now) :title "role register"
                                         :process (:process/id register/definition)
                                         :version (:process/version register/definition)
                                         :process-hash register/definition-hash}))
        _ (write-signed! s create signers opts)
        genesis (or (first (filter #(and (= register/path-authorities (get-in % [:event/body :fact/path]))
                                         (same-authorities? authorities (get-in % [:event/body :fact/value]))
                                         (= actor (:event/actor %)))
                                   held))
                    (assertion s ticket actor register/path-authorities authorities))
        _ (write-signed! s genesis signers opts)
        before (membership/fold-ticket s ticket nil)
        edits (concat (when (not= humans (:humans before)) [[register/path-humans humans]])
                      (for [[role members] roles
                            :when (not= members (get-in before [:roles role :members]))]
                        [(register/role-path role) members]))]
    (when-not (:genesis before)
      (die (str "the register " ticket " was written, and its genesis does not count: "
                (pr-str (:problems before)))))
    (doseq [[path value] edits]
      (write-signed! s (assertion s ticket actor path value) [(first signers)] opts))
    (let [after (membership/fold-ticket s ticket (now))]
      (when-not (and (= humans (:humans after))
                     (every? (fn [[r ms]] (= ms (get-in after [:roles r :members]))) roles))
        (die (str "the register " ticket " was written, and does not count every edit: "
                  (pr-str (:uncredited after)))))
      after)))

(defn- take-into-use!
  "Make the local store use the register of `plan`: the pointer first, so
  a stop in between leaves the register in force, then this reader's pin,
  then the unsigned file goes."
  [{:keys [ticket roots]}]
  (spit (membership/pointer-file (root)) (str ticket "\n"))
  (println (str "the store uses it: " (membership/pointer-file (root)) " names it"))
  (if-let [n (registry/pin-register! (root) roots)]
    (println (str "pinned for this host as :register-root of store " n " in " (registry/path)))
    (println (str "not pinned: " (registry/path) " names no store at " (root)
                  "; add it there and run tik register pin")))
  (let [f (io/file (root) membership/file-name)]
    (when (.isFile f)
      (io/delete-file f)
      (println "roles.edn was imported and removed"))))

(defn- print-handover
  "What the operator of the server behind this replica does to take the
  register of `plan` into use; until then roles.edn governs there."
  [{:keys [ticket roots]}]
  (println "the register is written here and goes to the server with tik sync.")
  (println "roles.edn governs until the server's operator, in one step:")
  (println (str "  writes " ticket " into the file " membership/pointer-name " of the store root"))
  (println (str "  sets :register-root " (pr-str (vec roots)) " in the store's entry of stores.edn"))
  (println (str "  removes " membership/file-name))
  (println "then every reader runs tik remote trust --accept and tik register pin"))

(defn cmd-init
  "register init: mint the role register rooted in the given keys, import
  roles.edn into it and take it into use. Refuses, writing nothing, when a
  member of roles.edn would never count under the register, when the
  register exists and decides otherwise, and when this host pins another."
  [{:keys [opts] :as parsed}]
  (let [signers (init-signers parsed)
        {:keys [ticket] :as plan} (init-plan parsed signers)
        used (try (membership/pointed-id (root)) (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        pinned (some-> (seq (core/register-pin)) register/register-id)
        held (membership/fold-ticket (the-store) ticket nil)
        plan (assoc plan :differs (vec (differing held plan)))
        refused? (or (seq (:uncountable plan)) (seq (:differs plan)))]
    (when (and used (not= used ticket))
      (die (str "this store already uses the role register " used " - nothing was written")))
    (when (and pinned (not= pinned ticket))
      (die (str "this host pins the role register " pinned " for this store, and these keys make " ticket
                " - nothing was written; if the pin is wrong, remove :register-root from the store's entry in "
                (registry/path))))
    (when-let [why (not-in-force (:events held))]
      (die (str why " - nothing was written")))
    (when (:dry-run opts)
      (when-not (emit-data opts (update plan :ticket str))
        (print-plan plan)
        (println "dry run - nothing was written"))
      (exit! (if refused? 1 0)))
    (when (seq (:uncountable plan))
      (die (str "the register would drop members of roles.edn - nothing was written\n  "
                (str/join "\n  " (map uncountable-text (:uncountable plan))))))
    (when (seq (:differs plan))
      (die (str "the role register " ticket " exists, and init changes nothing in it - nothing was written\n  "
                (str/join "\n  " (:differs plan)))))
    (when-let [lines (seq (unregistered plan))]
      (die (str "actors registers these keys not for " (:actor plan) ", and the store admits no event"
                " they sign - nothing was written; add each with tik actor add --namespaces tik-event:\n  "
                (str/join "\n  " lines))))
    (when (core/replica?)
      (when-let [others (seq (dissoc (replica/pending (root)) ticket))]
        (die (str "the outbox holds writes of " (count others) " other ticket(s), and the register's first"
                  " events must reach the server in one submit - run tik sync first; nothing was written"))))
    (write-register! (the-store) plan signers opts)
    (print-plan plan)
    (if (core/replica?) (print-handover plan) (take-into-use! plan))
    (core/cache-flush!)))

;; ------------------------------------------------------------ pin

(defn- given-roots
  "The fingerprints --root names, sorted, or nil without the flag."
  [{:keys [root]}]
  (when root
    (let [fprs (vec (sort (distinct (remove str/blank? (str/split (str root) #",")))))]
      (when-not (and (seq fprs) (every? register/fingerprint? fprs))
        (die "--root takes root fingerprints of 64 lower-case hex characters, separated by commas"))
      fprs)))

(defn cmd-pin
  "register pin [--root FPR,…]: record the roots of the store's role
  register in this host's stores.edn, so a store that shows another
  register, or none, is refused from then on."
  [{:keys [opts]}]
  (let [given (given-roots opts)
        id (try (membership/pointed-id (root)) (catch clojure.lang.ExceptionInfo e (die (ex-message e))))
        found (when id (:roots (membership/fold-ticket (the-store) id nil)))
        roots (or given (not-empty found)
                  (die (str "this store names no role register with a signed genesis;"
                            " name its roots with --root - nothing was pinned")))]
    (when (and given id (not= given found))
      (die (str "the store's role register " id " has the roots " (str/join ", " found)
                ", not the ones you named - nothing was pinned")))
    (if-let [n (try (registry/pin-register! (root) roots)
                    (catch clojure.lang.ExceptionInfo e (die (ex-message e))))]
      (do (println (str "pinned for store " n " in " (registry/path) ":"))
          (doseq [r roots] (println (str "  " r)))
          (when-not given
            (println "compare them with the keys of the register's authorities: the store named them")))
      (die (str (registry/path) " names no store at " (root) " - nothing was pinned")))))

(defn cmd-register
  "register init | register pin."
  [{:keys [pos] :as parsed}]
  (case (first pos)
    "init" (cmd-init parsed)
    "pin" (cmd-pin parsed)
    (die (str init-usage "\n       tik register pin [--root FINGERPRINT,…]"))))

;; ------------------------------------------------------------ roles

(defn- require-signer
  "The signer of an edit by `who` under the register `source`: an
  authority's key and, where its entry names one, its security key. Dies
  otherwise."
  [{:keys [register]} who opts]
  (let [key (or (signing-key opts)
                (die "a role edit is signed by an authority of the role register: pass --key or set TIK_KEY"))
        id (register/key-id (key-line key))
        entry (or (first (filter #(and (= who (:actor %)) (= id (register/key-id (:key %))))
                                 (:authorities register)))
                  (die (str "refused: " key " is no authority's key for " who " in the role register;"
                            " its authorities are " (str/join ", " (distinct (map :actor (:authorities register))))
                            " - nothing was written")))]
    (if-let [wanted (:touch-key entry)]
      (let [touch (or (review/touch-key opts)
                      (die (str "refused: the role register asks " who " for a touch with this key:"
                                " pass --touch-key or set TIK_TOUCH_KEY - nothing was written")))]
        (when-not (= wanted (touch-line touch))
          (die (str "refused: " touch " is not the security key the role register names beside "
                    key " - nothing was written")))
        {:key key :touch-key touch})
      {:key key})))

(defn cmd-role
  "roles add <role> <actor> | roles remove <role> <actor>: a signed edit
  of the role register, which decides who is in a role for every ticket at
  once. An edit that would change nothing, or that no reader would count,
  is refused."
  [{:keys [pos opts]}]
  (let [[sub role-name member & more] pos
        _ (when-not (and (#{"add" "remove"} sub) role-name member (empty? more))
            (die "usage: tik roles [add|remove] <role> <actor> --key K [--touch-key T]"))
        role (keyword role-name)
        who (actor opts)
        {:keys [ticket kinds] :as source} (role-source)
        _ (when-not (= :register (:source source))
            (die (str "roles come from " (membership/describe source)
                      ", and a signed edit would change nothing: tik register init creates the role register")))
        fold (:register source)
        _ (when-not (identity/principal? member) (die (str "not an actor name: " member)))
        _ (when-let [why (not-in-force (:events source))] (die (str "refused: " why " - nothing was written")))
        signer (require-signer source who opts)
        known? (contains? (:roles fold) role)
        members (get-in fold [:roles role :members] [])]
    (if (= "add" sub)
      (when (and (contains? #{nil :humans} (get kinds role)) (not (register/human? fold member)))
        (die (str "refused: the role register does not declare " member " human, and "
                  (if (get kinds role)
                    (str "a definition reserves " role-name " for humans")
                    (str "no definition declares whom " role-name " admits, which reserves it for humans"))
                  " - nothing was written")))
      (when-not known?
        (die (str "the role register does not name " role-name
                  "; the members its definitions declare count until an add names it - nothing was written"))))
    (if (= (= "add" sub) (boolean (some #{member} members)))
      (println (str member (if (= "add" sub) " is already in " " is not in ") role-name))
      (let [s (the-store)
            value (vec (sort (if (= "add" sub) (conj members member) (remove #{member} members))))
            _ (when-not known?
                (println (str "note: " role-name " was not in the role register; from now on the register"
                              " decides who is in it, and the members a definition declares stop counting")))
            e (write-signed! s (assertion s ticket who (register/role-path role) value)
                             [signer] (assoc opts :key (:key signer)))
            {:keys [credits register events]} (role-source)
            reason (get-in @credits [:reasons (:event/id e)])]
        (core/cache-flush!)
        (cond
          reason (die (str "the edit " (:event/id e) " is stored and counts for nothing: " (name reason)))
          (contains? (:credited register) (:event/id e)) (println "ok")
          :else (die (str "the edit " (:event/id e) " is stored and not in force: "
                          (or (not-in-force events) "this store does not show it"))))))))
