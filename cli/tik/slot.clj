;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.slot
  "Time slots counted from the epoch. Every replica that acts within one
  slot finds the same start, so a pipeline can claim it for the events it
  writes (ADR 0021). A leaf, because the server's backend and the CLI's
  bridge both need it and the CLI links no part of the scheduler.")

(defn slot-start
  "The start of the slot of `every-ms` that holds `now-ms`, both in
  milliseconds."
  ^long [now-ms every-ms]
  (let [every (long every-ms)]
    (* every (quot (long now-ms) every))))
