;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.definition
  "The standing of a process definition in a store: its content address,
  whether the store archives it, who published it, and whether an actor
  may pin a new ticket to it. The record is the same whether the store
  lies on this disk or behind a server; only who judges the pin differs,
  so the caller brings that verdict."
  (:require [clojure.string :as str]
            [tik.cli-core :as core]
            [tik.process :as process]
            [tik.render :refer [tint]]))

(def no-ticket-record
  "Why a machine format and a ticket id exclude each other."
  "tik show prints no ticket in this format - tik status <id> --format json does")

(defn address
  "The content address of `proc` as {:hash h}, or {:why text} when it
  carries a value with no byte-stable written form and so has none."
  [proc]
  (try {:hash (process/process-hash proc)}
       (catch clojure.lang.ExceptionInfo e {:why (ex-message e)})))

(defn address-text
  "An `address` for people: the hash, or why there is none."
  [{:keys [hash why]}]
  (or hash (str "<no content address: " why ">")))

(defn publication
  "What the store at the bound root holds of the definition `hash`:
  {:archived whether it holds bytes under this hash that hash to it,
  :publishers the registered actors whose signature over it verifies}. A
  nil hash is held and published by nobody."
  [hash]
  {:archived (boolean (when hash
                        ;; a damaged copy may hold a value that has no
                        ;; address at all, which is no archived definition
                        (try (core/archived-definition hash)
                             (catch clojure.lang.ExceptionInfo _ nil))))
   :publishers (if hash (vec (sort (core/definition-publishers hash))) [])})

(defn record
  "The standing of `proc`, found at `source` ({:name n} or {:file f}), for
  `actor`. `address` and `publication` are what the functions of those
  names answer; `pin` is the refusal {:reason :message} of the pin, or
  nil when the actor may pin the definition. A definition without an
  address is refused whatever `pin` says."
  [{:keys [proc source actor address publication pin]}]
  (let [{:keys [hash why]} address
        {:keys [reason message]} (if hash pin {:reason :definition/no-address :message why})]
    {:process (:process/id proc)
     :version (:process/version proc)
     :hash hash
     :source source
     :archived (:archived publication)
     :publishers (:publishers publication)
     :actor actor
     :pin {:allowed (nil? reason) :reason reason :message message}}))

(defn print-standing!
  "Print the lines of a `record` that stand under a definition's title."
  [{:keys [hash archived publishers actor pin]}]
  (let [{:keys [allowed message]} pin
        line #(println (tint "2" (str "  " %)))]
    (line (address-text {:hash hash :why message}))
    (line (str "published by: " (if (seq publishers) (str/join ", " publishers) "nobody")))
    (when-not archived (line "archived: no"))
    (line (if allowed
            (str "pin: " actor " may pin this definition")
            (str "pin: refused for " actor ": " message)))))
