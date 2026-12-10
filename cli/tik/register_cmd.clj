;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.register-cmd
  "The role register's commands (ADR 0039): `tik register init`, `pin`,
  `show`, `authorities`, `humans`, and the signed `tik roles add/remove`.

  Every write here is an event on the register ticket, signed with the
  writer's key, and refused before anything is stored when the register's
  rules would not count it: a key that is no authority, an authority
  without the touch its entry demands, an agent put into a role reserved
  for humans. An event the register would not count is a write its author
  did not intend, and a log never deletes."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [actor slurp-existing]]
            [tik.cli-core :as core :refer [append!* archive-process! die now put-signature!
                                           signature-policy the-store]]
            [tik.dag :as dag]
            [tik.event :as event]
            [tik.identity :as identity]
            [tik.pqsig :as pqsig]
            [tik.register :as reg]
            [tik.register-store :as register-store]
            [tik.render :refer [emit-data]]
            [tik.sign :as sign]
            [tik.store.protocol :as store])
  (:import (java.util Base64)))

;; ------------------------------------------------------------- reading

(defn- current
  "The store's register now, or nil."
  []
  (core/store-register (now)))

(defn- require-register
  "The store's register now; dies naming `tik register init` when the
  store has none."
  []
  (or (current)
      (die (str "this store has no role register — `tik register init --key <your key>`"
                " creates one, signed by your key, and imports roles.edn"))))

(defn- signing-key!
  "The key file this write signs with; dies without one."
  [opts]
  (or (core/signing-key opts)
      (die "a register edit is signed: pass --key or set TIK_KEY")))

(defn- key-entry
  "The authority entry of `register` under `me` whose key is `key-file`'s
  public half, or nil."
  [register me key-file]
  (let [fpr (sign/fingerprint (sign/pubkey key-file))]
    (some #(when (and (= me (:actor %)) (= fpr (reg/sidecar-fingerprint (:key %)))) %)
          (:authorities register))))

(defn- require-authority!
  "Dies unless `key-file` signs as an authority of `register` under `me`,
  with the touch and post-quantum key its entry and the policy demand."
  [register me key-file opts]
  (let [entry (or (key-entry register me key-file)
                  (die (str "refused: " key-file " is no authority of the role register under "
                            me " — an edit signed with it would count for nothing."
                            " Authorities: " (str/join ", " (map :actor (:authorities register))))))]
    (when (and (:touch entry) (not (str/starts-with? (:key entry) "sk-")))
      (die "refused: the authority entry demands a touch, which only a security key gives"))
    (when (and ((register-store/pq-required (signature-policy)) (now))
               (or (nil? (:pq-key entry)) (nil? (core/pq-signing-key opts))))
      (die (str "refused: signatures.edn requires a post-quantum signature, and the edit counts"
                " only with the authority's :pq-key — set TIK_PQ_KEY to it")))
    entry))

;; ------------------------------------------------------------ writing

(defn- write-edit!
  "Append one signed assertion of `path` = `value` on the register ticket
  and report whether the register counts it."
  [register path value opts]
  (let [s (the-store)
        id (:ticket register)
        e (event/assert-fact {:ticket id :actor (actor opts) :at (now)
                              :parents (dag/heads (store/events s id))
                              :path path :value value})]
    (append!* s e opts)
    (core/cache-flush!)
    (let [after (current)]
      (if (contains? (:credited after) (:event/id e))
        (println "ok")
        (die (str "the edit " (:event/id e) " was written but the register does not count it: "
                  (some #(when (= (:event/id e) (:event %)) (name (:reason %))) (:uncredited after))))))))

(defn- pubkey-line
  "The single OpenSSH public key line in `file`."
  [file]
  (let [line (str/trim (slurp-existing "public key" file))]
    (when-not (identity/public-key-line? line)
      (die (str file " is not one OpenSSH public key")))
    line))

(defn- fingerprints-of
  "The fingerprints `[:register :humans]` pins for the keys in `files`."
  [files]
  (mapv #(reg/root-fingerprint (pubkey-line %)) files))

;; ------------------------------------------------------------- init

(defn- init-keys
  "The private key files `--key` names (comma-separated), else TIK_KEY."
  [opts]
  (let [ks (some-> (core/signing-key opts) (str/split #","))]
    (or (seq (remove str/blank? ks))
        (die "usage: tik register init --key <authority key>[,<second key>…] [--dry-run]"))))

(defn- pq-public-key
  "The base64 DER public half of TIK_PQ_KEY, found among the keys
  pq-signers lists for `me`; nil without TIK_PQ_KEY. pq-signers only
  locates the public half here: the genesis names it, and the genesis
  is what is signed."
  [opts me]
  (when-let [k (core/pq-signing-key opts)]
    (let [f (io/file (core/root) "pq-signers")
          registry (when (.exists f) (pqsig/parse-registry (slurp f)))
          entry (pqsig/entry-of-private-key registry (pqsig/read-private-key (slurp k)))]
      (when-not (and entry (= me (:actor entry)))
        (die (str "TIK_PQ_KEY's public half is not in pq-signers under " me
                  " - add it there, or unset TIK_PQ_KEY")))
      (.encodeToString (Base64/getEncoder) ^bytes (:public-key entry)))))

(defn- import-roles
  "roles.edn as [role sorted-members] pairs, with members a role reserved
  for humans could never count dropped (with a note)."
  [me kinds]
  (vec (for [[role {:keys [members]}] (sort-by key (or (core/read-roles-file) {}))
             :let [humans-only? (contains? #{:humans nil} (get kinds role))
                   keep (vec (sort (distinct (if humans-only? (filter #{me} members) members))))
                   dropped (remove (set keep) members)]]
         (do (when (seq dropped)
               (binding [*out* *err*]
                 (println (str "note: not importing " (str/join ", " dropped) " into " (name role)
                               ": the role is reserved for humans and the register declares only "
                               me " human"))))
             [role keep]))))

(defn cmd-init
  "register init --key <key>[,<key>…] [--dry-run]: mint the role register,
  assert its genesis signed by every key, declare the writer human, import
  roles.edn, and point the store at the register."
  [{:keys [opts]}]
  (let [keys (init-keys opts)
        me (actor opts)
        _ (when-not (identity/principal? me) (die (str "not an actor name: " me)))
        pq (pq-public-key opts me)
        policy (signature-policy)
        _ (when (and ((register-store/pq-required policy) (now)) (< 1 (count keys)))
            (die (str "signatures.edn requires post-quantum signatures, and every root of a"
                      " genesis then needs its own :pq-key; init with one key, then add the"
                      " second with `tik register authorities add`")))
        _ (when (and ((register-store/pq-required policy) (now)) (nil? pq))
            (die "signatures.edn requires post-quantum signatures: set TIK_PQ_KEY"))
        lines (mapv sign/pubkey keys)
        authorities (vec (map-indexed (fn [i line]
                                        (cond-> {:actor me :key line}
                                          (str/starts-with? line "sk-") (assoc :touch true)
                                          (and pq (zero? i)) (assoc :pq-key pq)))
                                      lines))
        _ (when-not (reg/authorities-value? authorities)
            (die "the keys do not make a valid authority set (two of them are the same key?)"))
        roots (reg/roots authorities)
        id (reg/register-id roots)
        humans {me (vec (sort (concat roots (when pq [(reg/pq-fingerprint pq)]))))}
        imported (import-roles me (core/role-kinds))
        plan {:ticket (str id) :roots roots :authorities authorities :humans humans
              :roles (into (sorted-map) imported)}]
    (when-let [existing (register-store/marker-id (core/root))]
      (die (str "this store already has a role register: " existing)))
    (when (seq (store/events (the-store) id))
      (die (str "the register " id " already exists in this store; point the store at it by"
                " writing its id into " (register-store/marker-file (core/root)))))
    (if (:dry-run opts)
      (when-not (emit-data opts plan)
        (println (str "register: " id))
        (println "roots (compare with `ssh-keygen -lf <key>.pub`):")
        (doseq [r roots] (println (str "  " r)))
        (doseq [a authorities]
          (println (str "authority: " (:actor a) (when (:touch a) " (touch)") (when (:pq-key a) " (post-quantum)"))))
        (println (str "human: " me))
        (doseq [[role members] imported]
          (println (str "role " (name role) ": " (str/join ", " members))))
        (println "dry run — nothing recorded. Re-run without --dry-run to sign and write."))
      (let [s (the-store)
            first-key (first keys)
            sign-opts (assoc opts :key first-key)
            create (event/create-ticket {:ticket id :actor me :at (now) :title "role register"
                                         :process (keyword reg/process-name)
                                         :version (:process/version reg/definition)
                                         :process-hash (archive-process! reg/definition)})
            _ (append!* s create sign-opts)
            genesis (event/assert-fact {:ticket id :actor me :at (now) :parents #{(:event/id create)}
                                        :path reg/path-authorities :value authorities})]
        (append!* s genesis sign-opts)
        ;; the genesis counts only when every key it names signed it
        (doseq [k (rest keys)]
          (put-signature! s k id (:event/id genesis) "sig" sign/namespace-event
                          (store/event-bytes s id (:event/id genesis))))
        (let [put! (fn [path value]
                     (append!* s (event/assert-fact {:ticket id :actor me :at (now)
                                                     :parents (dag/heads (store/events s id))
                                                     :path path :value value})
                               sign-opts))]
          (put! reg/path-humans humans)
          (doseq [[role members] imported]
            (put! (reg/role-path role) members)))
        (spit (register-store/marker-file (core/root)) (str id "\n"))
        (core/cache-flush!)
        (let [r (current)]
          (when-not (= (:event/id genesis) (:genesis r))
            (die (str "the register " id " was written but its genesis does not count: "
                      (pr-str (:problems r)))))
          (println (str "register: " id))
          (println "roots (compare with `ssh-keygen -lf <key>.pub`, then `tik register pin --yes`):")
          (doseq [root roots] (println (str "  " root)))
          (when (core/read-roles-file)
            (println "roles.edn was imported and is no longer read; remove it when convenient")))))))

;; -------------------------------------------------------------- pin

(defn cmd-pin
  "register pin [--yes]: show the register's roots and, with --yes, pin
  them for this store in the reader's configuration."
  [{:keys [opts]}]
  (let [id (or (register-store/marker-id (core/root))
               (die "this store names no role register to pin"))
        r (register-store/fold-ticket (the-store) id (store/events (the-store) id)
                                      (signature-policy) (now))]
    (when-not (:genesis r)
      (die (str "the register " id " has no genesis signed by every root; nothing to pin")))
    (println (str "register " id " roots:"))
    (doseq [root (:roots r)] (println (str "  " root)))
    (if (:yes opts)
      (println (str "pinned in " (register-store/write-pin! (core/root) (:roots r))))
      (println "compare them with `ssh-keygen -lf <key>.pub` of every root, then re-run with --yes"))))

;; ------------------------------------------------------------- show

(defn cmd-show
  "register show: the register now, with the edits that do not count."
  [{:keys [opts]}]
  (let [r (require-register)
        data (-> (select-keys r [:ticket :roots :authorities :humans :roles :uncredited :problems :pinned])
                 (update :ticket str))]
    (when-not (emit-data opts data)
      (println (str "register: " (:ticket r)
                    (case (:pinned r) true " (pinned)" false " (DIFFERS FROM PIN)" " (unpinned)")))
      (doseq [root (:roots r)] (println (str "  root " root)))
      (doseq [a (:authorities r)]
        (println (str "authority " (:actor a) " " (reg/root-fingerprint (:key a))
                      (when (:touch a) " (touch)") (when (:pq-key a) " (post-quantum)"))))
      (doseq [[h fprs] (sort-by key (:humans r))]
        (println (str "human " h " " (str/join " " fprs))))
      (doseq [[role {:keys [members]}] (:roles r)]
        (println (str "role " (name role) ": " (if (seq members) (str/join ", " members) "(nobody)"))))
      (doseq [{:keys [event actor path reason]} (:uncredited r)]
        (println (str "not counted: " event " by " actor " " (pr-str path) " (" (name reason) ")"))))))

;; ------------------------------------------------------- authorities

(defn cmd-authorities
  "register authorities add <actor> <pubkey-file> | remove <actor>
  <pubkey-file>: change who may edit the register."
  [{:keys [pos opts]}]
  (let [[_ sub who file] pos
        _ (when-not (and (#{"add" "remove"} sub) who file)
            (die "usage: tik register authorities add|remove <actor> <pubkey-file>"))
        r (require-register)
        k (signing-key! opts)
        _ (require-authority! r (actor opts) k opts)
        line (pubkey-line file)
        fpr (reg/sidecar-fingerprint line)
        others (filterv #(not= fpr (reg/sidecar-fingerprint (:key %))) (:authorities r))
        value (case sub
                "add" (conj others (cond-> {:actor who :key line}
                                     (str/starts-with? line "sk-") (assoc :touch true)))
                "remove" others)]
    (when (empty? value) (die "refused: removing the last authority would end the register"))
    (when-not (reg/authorities-value? value) (die (str "not a valid authority set: " (pr-str value))))
    (write-edit! r reg/path-authorities value opts)))

;; ------------------------------------------------------------ humans

(defn cmd-humans
  "register humans add <actor> <pubkey-file>… | remove <actor>: declare an
  actor human with the keys it signs with, or no longer."
  [{:keys [pos opts]}]
  (let [[_ sub who & files] pos
        _ (when-not (and (#{"add" "remove"} sub) (identity/principal? who)
                         (if (= "add" sub) (seq files) (empty? files)))
            (die "usage: tik register humans add <actor> <pubkey-file>… | remove <actor>"))
        r (require-register)
        k (signing-key! opts)
        _ (require-authority! r (actor opts) k opts)
        value (case sub
                "add" (assoc (:humans r) who (vec (sort (distinct (fingerprints-of files)))))
                "remove" (dissoc (:humans r) who))]
    (write-edit! r reg/path-humans value opts)))

;; ------------------------------------------------------------- roles

(defn cmd-role
  "roles add <role> <actor> | roles remove <role> <actor>: a signed edit of
  the role register, which decides membership for every ticket at once.
  A store without a register is pointed at `tik register init`: the
  unsigned roles.edn is no longer written."
  [{:keys [pos opts]}]
  (let [[sub role-name who] pos
        _ (when-not (and (#{"add" "remove"} sub) role-name who)
            (die "usage: tik roles [add|remove] <role> <actor>"))
        _ (when-not (identity/principal? who) (die (str "not an actor name: " who)))
        r (require-register)
        role (keyword role-name)
        k (signing-key! opts)
        _ (require-authority! r (actor opts) k opts)
        kind (get (core/role-kinds) role)
        members (get-in r [:roles role :members] [])]
    (when (and (= "add" sub) (contains? #{:humans nil} kind) (not (reg/human? r who)))
      (die (str "refused: " who " is not declared human in the role register, and " role-name
                (if kind " is reserved for humans by a definition"
                    " is declared by no definition, so the register admits only humans to it")
                (when-not kind
                  (str " — a definition that declares {:" role-name " {:members [] :admits :anyone}}"
                       " opens it to agents")))))
    (case sub
      "add" (if (some #{who} members)
              (println (str who " is already in " role-name))
              (do (when-not (contains? (:roles r) role)
                    (println (str "note: " role-name " was not in the register; from now on the"
                                  " register decides its membership, not any process definition")))
                  (write-edit! r (reg/role-path role) (vec (sort (conj members who))) opts)))
      "remove" (do (when-not (contains? (:roles r) role)
                     (die (str "role " role-name " is not in the register — `tik roles add "
                               role-name " <actor>` first")))
                   (write-edit! r (reg/role-path role) (vec (remove #{who} members)) opts)))))

;; ------------------------------------------------------------ dispatch

(defn cmd-register
  "register init|pin|show|authorities|humans."
  [{:keys [pos] :as parsed}]
  (case (first pos)
    "init" (cmd-init parsed)
    "pin" (cmd-pin parsed)
    "show" (cmd-show parsed)
    "authorities" (cmd-authorities parsed)
    "humans" (cmd-humans parsed)
    (die (str "usage: tik register init --key <key>[,<key>…] [--dry-run] | pin [--yes] | show"
              " | authorities add|remove <actor> <pubkey-file>"
              " | humans add <actor> <pubkey-file>… | humans remove <actor>"))))
