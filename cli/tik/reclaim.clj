;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.reclaim
  "The rule by which a probe run for a role takes back a fact of that role.

  A definition may trust a fact only from a role, through a guard
  [:signed-by role path]. When an actor outside the role signed the value
  the probe reads as well, the fact counts for nothing, and asserting only
  changed values would leave it that way for good. `tik probe --reclaim
  ROLE` and the :pulls :reclaim setting of `bridge github` sign such an
  equal value again, for the one role they name.

  Everything here is a function of its arguments: no store, no clock, no
  output."
  (:require [tik.guard :as guard]
            [tik.reduce :as red]))

(defn role-named
  "The role keyword that `x`, the text `bridge` or `:bridge`, names, or nil
  for a blank or malformed name."
  [x]
  (when (string? x)
    (some-> (re-matches #":?([A-Za-z][\w.*+!?-]*(?:/[A-Za-z][\w.*+!?-]*)?)" x)
            second
            keyword)))

(defn- members
  "The actors that hold `role` in the role bindings `roles`, as a set."
  [roles role]
  (set (get-in roles [role :members])))

(defn rule
  "What `reclaims?` needs to judge the facts of one ticket, from its pinned
  definition `process` and its resolved `roles`; nil when `actor` is no
  member of `role` there.

    :actor    who would sign
    :trusted  {path #{actor ...}} of every path a guard reads through a
              positive [:signed-by role path]: the members of all roles
              that read the path that way
    :apart    {path #{path ...}}, the other paths of each
              [:different-person a b] a path is in, in either polarity"
  [process roles role actor]
  (when (contains? (members roles role) actor)
    (let [guards (mapcat :guards (:process/stages process))
          signed (mapcat guard/positive-signatures guards)
          own (into #{} (keep (fn [[r path]] (when (= role r) path))) signed)]
      {:actor actor
       :trusted (reduce (fn [acc [r path]]
                          (update acc path (fnil into #{}) (members roles r)))
                        {}
                        (filter (comp own second) signed))
       :apart (reduce (fn [acc [a b]]
                        (-> acc
                            (update a (fnil conj #{}) b)
                            (update b (fnil conj #{}) a)))
                      {}
                      (mapcat guard/different-person-pairs guards))})))

(defn reclaims?
  "Is `value`, read by a probe for `path`, to be signed again under `rule`,
  given the ticket `state`? It is when the fact is present with that very
  value, its signer holds none of the roles that read the path through a
  positive signature, and the acting actor signed no fact the definition
  wants from a different person. A nil `rule` reclaims nothing."
  [{:keys [actor trusted apart]} state path value]
  (let [signers (get trusted path)
        current (when signers (red/fact-status state path))]
    (boolean
     (and signers
          (= :present (:status current))
          (= value (:value current))
          (not (contains? signers (:by current)))
          (not-any? (fn [other]
                      (let [{:keys [status by]} (red/fact-status state other)]
                        (and (= :present status) (= actor by))))
                    (get apart path))))))

(defn refusal
  "Why `actor` may not reclaim for `role`, as text, or nil when it may.
  `register` is what the store's role source decides for every ticket
  (tik.role-source/bindings) or nil, `ctxs` the contexts of
  the tickets that would be probed. A register that names the role decides
  alone, and `ctxs` is then not read. Otherwise the actor must hold the
  role on at least one of the tickets. Without any ticket no definition
  says anything about the role, so nothing is refused."
  [role actor register ctxs]
  (let [no-member (str actor " is no member of the role " role)]
    (cond
      (contains? register role)
      (when-not (contains? (members register role) actor) no-member)

      (or (empty? ctxs)
          (some #(contains? (members (:roles %) role) actor) ctxs))
      nil

      (some #(contains? (:roles %) role) ctxs) no-member

      :else (str "neither the store's role source nor the definition of a selected ticket names the role "
                 role))))
