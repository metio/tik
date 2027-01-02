;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.review-fixtures
  "A feature process reduced to the stages a maintainer reviews, and logs
  of its tickets, for the tests of what `tik review` offers and shows."
  (:require [tik.event :as event]
            [tik.reduce :as red]
            [tik.waiting :as waiting])
  (:import (java.time Instant)))

(def feature
  "A plan the maintainer approves by signing its text, an objection and a
  need the maintainer answers, and an end the maintainer confirms."
  {:process/id :feature :process/version 4 :process/guard-vocab 2
   :lint {:runbooks :off}
   :process/purpose "one feature, from the request to the merge"
   :process/roles {:maintainer {:members ["seb"]}
                   :architect {:members ["ana"]}
                   :worker {:members ["bob"]}}
   :process/facts {[:intent] [:string {:min 1}]
                   [:note] :string
                   [:idea :review] :string
                   [:plan :text] [:string {:min 1}]
                   [:plan :base] :string
                   [:objection :maintainer :why] :string
                   [:needs :from] [:enum :maintainer :architect]
                   [:needs :what] :string
                   [:abandoned :reason] :string}
   :process/stages
   [{:stage/id :requested :guards [[:fact [:intent]]]}
    {:stage/id :reviewed :after [:requested] :guards [[:fact [:idea :review]]]}
    {:stage/id :planned :after [:reviewed] :waits-on :maintainer
     :purpose "a plan stands"
     :guards [[:or [:signed-by :maintainer [:plan :text]] [:signed-by :architect [:plan :text]]]
              [:signed-by :architect [:plan :base]]]}
    {:stage/id :approved :after [:planned] :waits-on :worker
     :purpose "the maintainer signed the plan"
     :guards [[:signed-by :maintainer [:plan :text]]]}
    {:stage/id :escalated :waits-on :maintainer :purpose "an objection is open"
     :guards [[:fact [:objection :maintainer :why]]
              [:not [:signed-by :maintainer [:objection :maintainer :why]]]]}
    {:stage/id :answered :guards [[:signed-by :maintainer [:objection :maintainer :why]]]}
    {:stage/id :need-open :waits-on :maintainer :purpose "a need is open"
     :guards [[:fact= [:needs :from] :maintainer] [:fact [:needs :what]]
              [:not [:signed-by :maintainer [:needs :what]]]]}
    {:stage/id :need-answered
     :guards [[:fact= [:needs :from] :maintainer] [:signed-by :maintainer [:needs :what]]]}
    {:stage/id :abandon-proposed :waits-on :maintainer :purpose "an end is proposed"
     :guards [[:fact [:abandoned :reason]]]}
    {:stage/id :abandoned :after [:abandon-proposed] :stage/sticky? true
     :guards [[:signed-by :maintainer [:abandoned :reason]]]}]})

(def at (Instant/parse "2026-12-30T12:00:00Z"))

(def ticket (parse-uuid "018f2f6e-7c1a-7000-8000-000000000001"))

(defn log
  "The events of a ticket titled `title`: the create, then each [actor
  path value]."
  [title & steps]
  (reduce (fn [evs [i [who path value]]]
            (conj evs (event/assert-fact {:ticket ticket :actor who :parents #{(:event/id (peek evs))}
                                          :at (Instant/parse (format "2026-12-30T10:%02d:00Z" (inc (long i))))
                                          :path path :value value})))
          [(event/create-ticket {:ticket ticket :actor "claude" :title title :process :feature
                                 :at (Instant/parse "2026-12-30T10:00:00Z")})]
          (map-indexed vector steps)))

(def planned
  "The steps of a ticket whose plan stands."
  [["claude" [:intent] "make it so"]
   ["vera" [:idea :review] "sound"]
   ["ana" [:plan :text] "do this\nthen that"]
   ["ana" [:plan :base] "c0ffee"]])

(defn ctx
  "The `tik.cli-core/ticket-ctx` of `events` under `process`."
  [process events]
  {:events events :state (red/ticket-state events) :process process :roles (:process/roles process)})

(defn row
  "What waits on seb in `ctx`, with the passed [key text] pairs `given`."
  [ctx & given]
  (waiting/entry ctx at ticket "seb" given (constantly true)))
