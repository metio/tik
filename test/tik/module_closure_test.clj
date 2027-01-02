;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.module-closure-test
  "The module boundaries of ADR 0048, checked on the code: what each
  binary's entry point reaches. The tik CLI (tik.main.cli) links no
  listener, and tik-server (tik.main.server) links neither the CLI's
  verb table nor a mail parser, bridge, forge client, review signer or
  the bundle importer.

  A namespace reaches what its `ns` form requires, followed through tik's
  own sources and the libraries' sources on the class path; a library
  namespace without a source there (one compiled ahead of time, or Java)
  is a leaf. That is what an ahead-of-time compile of the entry point
  loads, and so what its native image can hold. A `requiring-resolve`
  names a namespace that loads only when its verb runs; the server is
  checked along those edges too, since one that named the CLI would fail
  at run time in a binary that does not hold it."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]])
  (:import (java.io PushbackReader)))

(defn- source
  "The source text of namespace `ns-sym` on the class path, or nil."
  [ns-sym]
  (let [base (-> (str ns-sym) (str/replace "-" "_") (str/replace "." "/"))]
    (some #(when-let [u (io/resource (str base %))] (slurp u)) [".clj" ".cljc"])))

(defn- ns-form
  "The first form of `text`, read for :clj without evaluating anything."
  [text]
  (binding [*read-eval* false]
    (read {:read-cond :allow :features #{:clj} :eof nil}
          (PushbackReader. (java.io.StringReader. text)))))

(defn- require-names
  "The namespace symbols a :require clause names: plain symbols,
  libspecs `[lib & opts]` and prefix lists `(prefix lib [lib :as x])`."
  [clause]
  (mapcat (fn [spec]
            (cond (symbol? spec) [spec]
                  (not (sequential? spec)) []
                  (or (= 1 (count spec)) (keyword? (second spec))) [(first spec)]
                  :else (for [s (rest spec)]
                          (symbol (str (first spec) "." (if (sequential? s) (first s) s))))))
          (rest clause)))

(defn- edges
  "{:static #{ns} :dynamic #{ns}} of namespace `ns-sym`, or nil when its
  source is not on the class path."
  [ns-sym]
  (when-let [text (source ns-sym)]
    (let [form (ns-form text)
          clauses (when (and (seq? form) (= 'ns (first form))) (drop 2 form))]
      {:static (set (mapcat require-names (filter #(and (seq? %) (= :require (first %))) clauses)))
       :dynamic (set (for [[_ n] (re-seq #"\(requiring-resolve\s+'([a-zA-Z0-9.*+!?_-]+)/" text)]
                       (symbol n)))})))

(def ^:private graph
  (memoize edges))

(defn closure
  "Every namespace reachable from `root` along the `kinds` of edges
  (:static, :dynamic)."
  [root kinds]
  (loop [seen #{} todo [root]]
    (if-let [n (peek todo)]
      (if (seen n)
        (recur seen (pop todo))
        (recur (conj seen n) (into (pop todo) (mapcat #(get (graph n) %) kinds))))
      seen)))

(def listener-namespaces
  "What the CLI must not link: the HTTP server, MCP's transports and every
  namespace that listens or serves."
  '#{tik.http-front tik.http-jetty briko.http.server briko.loopback
     briko.mcp.http briko.mcp.stdio briko.mcp.session briko.mcp.inflight
     tik.serve tik.board-http tik.webauthn tik.mcp tik.backend tik.backend-stores
     tik.pipeline-run tik.schedule tik.notifier tik.webhook-github tik.rederive-service
     tik.sync-server tik.server tik.main.server})

(def cli-only-namespaces
  "What tik-server must not link: the CLI's verb table and what only its
  verbs run, the outbound clients and parsers a request must never reach."
  '#{tik.cli tik.main.cli tik.write tik.agent tik.storeops tik.reclaim tik.audit tik.review
     tik.review-view tik.pick tik.tty tik.author tik.authoring tik.admin tik.design tik.desktop-notifier tik.dispatcher tik.dispatch tik.dispatch-marks
     tik.bridge tik.bridge-sync tik.bridge-actions tik.bridge-pulls tik.bridge-pimdir
     tik.github tik.github-actions tik.github-pulls tik.gitlab tik.odoo tik.odoo-describe
     tik.redmine tik.forge tik.mail tik.mime tik.imap tik.pop3 tik.oidc tik.oid4vci})

(deftest the-checker-sees-what-an-entry-point-reaches
  (testing "the positive controls: it follows tik's and the libraries' sources"
    (is (contains? (closure 'tik.main.server #{:static}) 'tik.http-jetty))
    (is (contains? (closure 'tik.main.server #{:static}) 'briko.mcp.stdio))
    (is (contains? (closure 'tik.main.cli #{:static}) 'tik.bridge-sync))
    (is (contains? (closure 'tik.main #{:static}) 'tik.cli))
    (is (contains? (closure 'tik.main #{:static}) 'tik.serve))))

(deftest the-cli-links-no-listener
  (let [reached (closure 'tik.main.cli #{:static})]
    (is (empty? (filter listener-namespaces reached))
        (str "tik.main.cli reaches " (sort (filter listener-namespaces reached))))))

(deftest the-server-links-no-cli-verb
  (let [reached (closure 'tik.main.server #{:static :dynamic})]
    (is (empty? (filter cli-only-namespaces reached))
        (str "tik.main.server reaches " (sort (filter cli-only-namespaces reached))))))
