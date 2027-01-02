;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-audit
  "What `tik verify` reports about the role register (ADR 0039 point 7),
  as rows of {:level :fail|:note :msg text}. A failure is evidence that
  the register was forged or broken: a genesis some root did not sign, an
  edit under an authority's name its keys did not sign, an agent signed
  into a role reserved for humans, a second register, roots the reader's
  pin does not accept. A note is something to know that endangers
  nothing: an unsigned roles.edn, an unpinned register, an edit by
  somebody who is no authority."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.lint :as lint]
            [tik.reduce :as red]
            [tik.register :as register]
            [tik.role-source :as membership]
            [tik.store.protocol :as store]))

(defn- fail [& msg] {:level :fail :msg (str/join msg)})
(defn- note [& msg] {:level :note :msg (str/join msg)})

(defn register-tickets
  "The ids of the tickets in store `s` that pin the built-in role-register
  process. A ticket whose events do not read is left to its own audit."
  [s]
  (filterv (fn [id]
             (some register/register-create?
                   (try (store/events s id) (catch Exception _ nil))))
           (store/ticket-ids s)))

(def ^:private forged
  "Reasons an edit does not count that mean somebody wrote under an
  authority's name without what makes the edit the authority's."
  #{:register/bad-signature :register/untouched})

(defn edit-rows
  "The rows for the edits of a register that do not count."
  [{:keys [uncredited]}]
  (for [{:keys [event actor path reason]} uncredited]
    (if (forged reason)
      (fail "role register edit " event " claims the authority " actor " for " (pr-str path)
            " without " (if (= :register/untouched reason)
                          "a touch of the authority's security key"
                          "a signature by the authority's key"))
      (note "role register edit " event " by " actor " for " (pr-str path)
            " counts for nothing (" (name reason) ")"))))

(defn not-yet-rows
  "The rows for the edits among a register's `events` that are not in force
  at `at`, because they or an edit they build on are dated later."
  [events at]
  (for [{:keys [event actor path from]} (register/not-yet events at)
        :when (register/register-path? path)]
    (note "role register edit " event " by " actor " for " (pr-str path)
          " is not in force before " from ", ahead of this clock: it or an edit it builds on is dated then")))

(defn problem-row
  "The row for one problem of the register ticket `id`'s fold."
  [id {:keys [reason events]}]
  (fail "role register " id ": "
        (case reason
          :register/genesis-unsigned
          (str "its genesis (" (str/join ", " events) ") is not signed by every root it names")
          :register/several-genesis
          (str "several genesis events name different authorities (" (str/join ", " events) ")")
          (name reason))))

(defn- pin-row
  "The row that compares the roots of a register in use with the reader's
  `pin`, or nil when they agree."
  [{:keys [ticket roots]} pin]
  (cond
    (empty? pin)
    (note "role register " ticket " is unpinned; its roots are " (str/join ", " roots)
          " - compare them with the authorities' keys, then run `tik register pin`")
    (not= (vec (sort pin)) (vec (sort roots)))
    (fail "role register " ticket " has the roots " (str/join ", " roots)
          ", not the pinned " (str/join ", " (sort pin)))))

(defn- register-rows
  "The rows for the register ticket `id`."
  [s id {:keys [kinds pin at]}]
  (let [{:keys [genesis problems events] :as fold} (membership/fold-ticket s id at)]
    (concat
     (map #(problem-row id %) problems)
     (when (and (nil? genesis) (empty? problems))
       [(fail "role register " id " has no genesis whose roots name it, so no edit counts")])
     (when genesis (some-> (pin-row fold pin) list))
     (edit-rows fold)
     (when at (not-yet-rows events at))
     (for [{:keys [event role actors]} (register/kind-violations fold events kinds)]
       (fail "role register edit " event " puts " (str/join ", " actors)
             ", whom the register does not declare human, into " (name role) ", which "
             (if (get kinds role) "a definition reserves for humans"
                 "no definition opens to agents"))))))

(defn unpinned-facts
  "The facts a human's name stands on without the human's key (ADR 0039
  point 7): [{:role :path :actor :event}]. For each `[:signed-by role path]`
  in the definition `proc` whose role counts only authenticated events in
  `roles` (tik.role-source/roles-for), the last of the ticket's `events` on
  the path, when it is an assertion by a member of the role that no key
  pinned for them stands behind. It counts for nothing, and whoever wrote
  it holds another key that passes for the member's."
  [proc roles events]
  (let [latest (into {} (keep (fn [e] (when-let [path (get-in e [:event/body :fact/path])] [path e])))
                     (red/ordered events))]
    (vec (for [[op role path] (distinct (mapcat lint/guard-nodes (mapcat :guards (:process/stages proc))))
               :when (= :signed-by op)
               :let [{:keys [members authenticated]} (get roles role)
                     {:event/keys [id actor type]} (get latest path)]
               :when (and authenticated
                          (= :fact/assert type)
                          (some #{actor} members)
                          (not (contains? authenticated id)))]
           {:role role :path path :actor actor :event id}))))

(defn unpinned-text
  "The message for one of `unpinned-facts`."
  [{:keys [role path actor event]}]
  (str event " asserts " (pr-str path) " as " actor " in the role " (name role)
       ", which counts humans only, and no key the role register pins for " actor " stands behind it"))

(defn rows
  "The register rows for the store at `root` with EventStore `s`. `opts`:

    :tickets  the ids of its role-register tickets (`register-tickets`)
    :kinds    role -> kind (tik.process/role-kinds)
    :pin      the root fingerprints the reader expects, or nil
    :at       the instant to fold at"
  [root s {:keys [tickets pin] :as opts}]
  (let [file? (.exists (io/file (str root) membership/file-name))
        pointed (try {:id (membership/pointed-id root)}
                     (catch clojure.lang.ExceptionInfo e {:malformed (ex-message e)}))
        used (or (:id pointed) (when (seq pin) (register/register-id pin)))]
    (cond
      (:malformed pointed)
      [(fail (:malformed pointed))]

      (and (empty? tickets) (nil? used))
      (if file?
        [(note "the role register is unsigned: roles.edn decides membership, and anybody who can"
               " write the store can change it - `tik register init` makes it a signed log")]
        [])

      :else
      (concat
       (when (< 1 (count tickets))
         [(fail "the store holds " (count tickets) " role-register tickets ("
                (str/join ", " (sort (map str tickets)))
                "); a store has one register - `tik quarantine` moves another out")])
       (when (and used (not-any? #{used} tickets))
         [(fail (if (:id pointed) "the role-register file names " "the pinned roots name ")
                used ", which this store does not hold")])
       (when (and (nil? used) (seq tickets))
         [(fail "the store holds a role register (" (str/join ", " (sort (map str tickets)))
                ") the role-register file does not name, so derivations do not read it")])
       (when (and file? used)
         [(note "roles.edn is ignored: the store uses a role register")])
       (mapcat #(register-rows s % opts) tickets)))))
