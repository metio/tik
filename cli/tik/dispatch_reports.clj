;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.dispatch-reports
  "The last readings each dispatcher sent a server, kept in its memory for
  a reader who has none of their own. A disposable copy: a restart loses
  it, another replica never saw it, and no answer to a dispatcher reads
  it."
  (:import (java.time Duration Instant)))

(def ^Duration kept-for (Duration/ofHours 24))

(defonce ^{:private true :doc "{[store role actor] {:at :readings}}"} reports (atom {}))

(defn- current? [^Instant now [_ {:keys [^Instant at]}]] (.isAfter (.plus at kept-for) now))

(defn remember!
  "Keep `readings`, checked ones, as the last report of `actor` for `role`
  of `store`, and drop every report past its time."
  [store role actor readings now]
  (swap! reports #(into {} (filter (partial current? now)) (assoc % [store role actor] {:at now :readings readings})))
  nil)

(defn latest
  "The freshest report for `role` of `store` at `now` as {:actor :at
  :readings :others [{:actor :at}]}, or nil."
  [store role now]
  (let [[freshest & others] (->> @reports
                                 (filter (fn [[[s r _] _ :as entry]] (and (= [store role] [s r]) (current? now entry))))
                                 (map (fn [[[_ _ actor] report]] (assoc report :actor actor)))
                                 (sort-by (juxt (comp - inst-ms :at) :actor)))]
    (when freshest
      (assoc freshest :others (mapv #(select-keys % [:actor :at]) others)))))
