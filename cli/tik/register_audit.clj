;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-audit
  "What `tik verify` reports about the role register (ADR 0039 point 7),
  as rows of {:ok? bool :note? bool :msg text}. A FAIL is evidence that
  the register was forged or broken: a genesis some root did not sign, an
  edit under an authority's name its key did not sign, an agent signed
  into a role reserved for humans, a second register, a root the reader's
  pin does not accept. A note is something to know that endangers
  nothing: an unsigned roles.edn, an unpinned root, an edit that counts
  for nothing."
  (:require [clojure.string :as str]
            [tik.register :as reg]
            [tik.register-store :as register-store]))

(defn- fail [msg] {:ok? false :msg msg})
(defn- note [msg] {:ok? true :note? true :msg msg})

(def ^:private forged
  "Reasons an edit does not count that mean its author claimed an
  authority's name without that authority's signature."
  #{:register/bad-signature :register/untouched :register/post-quantum-missing})

(defn- edit-rows
  "The rows for the edits of a register that do not count."
  [{:keys [uncredited]}]
  (for [{:keys [event actor path reason]} uncredited]
    (if (forged reason)
      (fail (str "role register edit " event " claims the authority " actor
                 " for " (pr-str path) " without its signature (" (name reason) ")"))
      (note (str "role register edit " event " by " actor " for " (pr-str path)
                 " counts for nothing (" (name reason) ")")))))

(defn rows
  "The register rows for the store at `root` with EventStore `s`.

  `opts`:
    :tickets     every role-register ticket, as [id events]
                 (tik.register-store/register-tickets)
    :roles-file? whether the store keeps a roles.edn
    :policy      the parsed signatures.edn
    :kinds       role -> kind (tik.process/role-kinds)
    :pin         root fingerprints the reader expects, or nil
    :at          the instant to fold at"
  [root s {:keys [tickets roles-file? policy kinds pin at]}]
  (let [named (try (register-store/marker-id root)
                   (catch clojure.lang.ExceptionInfo e e))]
    (cond
      (instance? Exception named)
      [(fail (ex-message named))]

      (and (empty? tickets) (nil? named))
      (if roles-file?
        [(note (str "the role register is unsigned: roles.edn decides membership and anybody"
                    " who can write the store can change it — `tik register init --key <key>`"
                    " makes it a signed log"))]
        [])

      :else
      (let [ids (set (map first tickets))]
        (concat
         (when (< 1 (count tickets))
           [(fail (str "the store holds " (count tickets) " role-register tickets ("
                       (str/join ", " (sort (map str ids))) "); a store has one register"))])
         (when (and named (not (contains? ids named)))
           [(fail (str "the role-register file names " named ", which this store does not hold"))])
         (when (and (nil? named) (seq tickets))
           [(fail (str "the store holds a role register (" (str/join ", " (sort (map str ids)))
                       ") the role-register file does not name, so derivations do not read it"))])
         (when roles-file?
           [(note "roles.edn is ignored: the store has a role register")])
         (mapcat
          (fn [[id events]]
            (let [r (register-store/fold-ticket s id events policy at)]
              (concat
               (for [{:keys [reason events]} (:problems r)]
                 (fail (str "role register " id ": "
                            (case reason
                              :register/genesis-unsigned
                              (str "its genesis (" (str/join ", " events)
                                   ") is not signed by every root it names")
                              :register/several-genesis
                              (str "it has several genesis events naming different authorities ("
                                   (str/join ", " events) ")")
                              (name reason)))))
               (when (and (nil? (:genesis r)) (empty? (:problems r)))
                 [(fail (str "role register " id " has no genesis whose roots name it, so no edit counts"))])
               (when (:genesis r)
                 (cond
                   (nil? pin)
                   [(note (str "role register " id " is unpinned; its roots are "
                               (str/join ", " (:roots r))
                               " — compare them with ssh-keygen -lf, then `tik register pin --yes`"))]
                   (not= (vec (sort pin)) (:roots r))
                   [(fail (str "role register " id " has the roots " (str/join ", " (:roots r))
                               ", not the pinned " (str/join ", " (sort pin))))]))
               (edit-rows r)
               (for [{:keys [event role actors]} (reg/kind-violations r events kinds)]
                 (fail (str "role register edit " event " puts " (str/join ", " actors)
                            ", whom the register does not declare human, into " (name role)
                            ", which " (if (get kinds role) "a definition reserves for humans"
                                           "no definition opens to agents")))))))
          tickets))))))
