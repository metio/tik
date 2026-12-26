;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.step
  "One hypothetical step over a list of events in memory: what a scripted
  process case, `tik sim`, `tik whatif` and a review's dry run apply
  before they derive. Nothing is stored and nothing is signed."
  (:require [tik.canonical :as canonical]
            [tik.cli-core :refer [die parse-when]]
            [tik.dag :as dag]
            [tik.event :as event])
  (:import (java.time Instant)))

(defn apply-step
  "One scripted step against sim/test state {:events :now :actor}. Steps:
  [:actor \"x\"] [:now \"+PT48H\"|\"<inst>\"] [:set path value]
  [:retract path] [:dispute path reason] [:attach path]
  [:attest {:claim :x, ...}]. Appended events get strictly increasing claimed
  times so supersedes never lose ties.

  :attest exists because a process using :attested-within is otherwise
  untestable — the guard reads attestation events, and a scripted case that
  cannot mint one can only assert that the stage stays unreached."
  [{:keys [events now actor] :as st} step]
  (when-not (sequential? step)
    (die (str "each step must be a list like [:set [:path] value], got "
              (pr-str step))))
  (let [[op & args] step
        tick (.plusMillis ^Instant now 1)
        arg {:ticket (:event/ticket (first events)) :actor actor :at tick
             ;; every head, as a real write takes: on a forked ticket
             ;; (whatif) the last-ordered event is only one branch, and a
             ;; write on it would read as concurrent with the others
             :parents (dag/heads events)}
        append (fn [e] (-> st (update :events conj e) (assoc :now tick)))]
    (case op
      :actor (assoc st :actor (first args))
      :now (assoc st :now (parse-when now (first args)))
      :set (append (event/assert-fact (assoc arg :path (first args)
                                             :value (second args))))
      :retract (append (event/retract-fact (assoc arg :path (first args))))
      :dispute (append (event/dispute-fact (assoc arg :path (first args)
                                                  :reason (second args))))
      :attach (append (event/attach-artifact
                       (assoc arg :path (first args)
                              :hash (canonical/address-of-text (first args)))))
      ;; the body is the claim map verbatim, exactly as `tik attest` writes
      ;; it, so a case exercises the same shape a pipeline produces
      :attest (append (event/add-attestation (assoc arg :claim (first args))))
      (die (str "unknown step op " (pr-str op)
                " — use :actor :now :set :retract :dispute :attach"
                " :attest")))))
