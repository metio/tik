;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.loopback-http
  "A scripted HTTP server on the loopback interface for the tests of our
  outbound requests, on briko.http.fake-server. Nothing here reaches
  beyond 127.0.0.1."
  (:require [briko.http.fake-server :as fake-server]))

(defn- response
  "The briko.http.fake-server response of a script's answer
  {:status :headers :body :chunked?}: a body sent chunked is one chunk."
  [{:keys [body chunked?] :as r}]
  (if chunked?
    (-> r (dissoc :body) (assoc :chunks [(or body "")] :chunked? true))
    r))

(defn with-server
  "Calls (f base-url requests) with a loopback server answering each
  request with (respond request), a map of :status, :headers, :body
  (string or bytes) and :chunked?; `requests` is an atom of every request
  seen as {:method :path :query :headers :body}. Returns what f returns."
  [respond f]
  (let [seen (atom [])]
    (fake-server/with-server
      (fn [req]
        (let [r (select-keys req [:method :path :query :headers :body])]
          (swap! seen conj r)
          (response (respond r))))
      (fn [{:keys [url]}] (f url seen)))))
