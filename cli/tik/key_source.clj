;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.key-source
  "Where the composite keys that credit events come from. Credit, the
  verify ladder, admission and delegations all judge with what
  `composite-keys` answers, so which key belongs to which actor is decided
  in one place."
  (:require [clojure.java.io :as io]
            [tik.event-signature :as event-signature]))

(defn composite-keys
  "The composite keys of the store at `root` by fingerprint, each with its
  actor and namespaces (tik.event-signature/registry), as the `actors` file
  grants them; nil without that file. `_register`, a thunk of the store's
  role source or nil, decides nothing: the keys a role register names are
  authorities over the register alone and credit no other event."
  [root _register]
  (let [f (io/file (str root) "actors")]
    (when (.isFile f) (event-signature/registry (slurp f)))))
