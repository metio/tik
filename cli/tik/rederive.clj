;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.rederive
  "`tik rederive`: check an evidence bundle and recompute what its facts
  imply, at a terminal. `tik-server rederive` (tik.rederive-service)
  answers the same over HTTP."
  (:require [briko.http :as http]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.badge :as badge]
            [tik.bundle :as bundle]
            [tik.cli-core :refer [die exit! now]]
            [tik.identity-trust :as identity-trust])
  (:import (java.io File)
           (java.net URI)))

;; ------------------------------------------------------ fetching a bundle

(def ^:private max-fetch-bytes (* 32 1024 1024))
(def ^:private max-redirects 4)

(defn- refuse! [msg]
  ;; never `die`: this runs inside request handling, and a hostile URL
  ;; must answer with a status rather than exit the process everyone else
  ;; is being served by
  (throw (ex-info msg {:reason :fetch/refused})))

(defn- check-url!
  "The URL a fetch is allowed to make, or a refusal naming why."
  ^URI [url]
  (let [^URI uri (try (URI. (str url)) (catch Exception _ nil))]
    (cond
      (nil? uri) (refuse! (str "not a URL: " url))
      (not= "https" (.getScheme uri))
      (refuse! "only https URLs are fetched — a bundle travels over the network")
      (str/blank? (str (.getHost uri))) (refuse! (str "no host in " url))
      :else uri)))

(defn- redacted
  "scheme://host[:port]/path of url: a query may carry a token, so it
  never reaches a message."
  [url]
  (let [u (URI. (str url))]
    (str (.getScheme u) "://" (.getHost u) (when (pos? (.getPort u)) (str ":" (.getPort u)))
         (.getRawPath u))))

(defn- host-of
  "The host of url, or the whole of it when it has none."
  [url]
  (or (when-let [^URI u (try (URI. (str url)) (catch Exception _ nil))] (.getHost u)) (str url)))

(defn fetch!
  "Download a bundle to a temp file. The fetch goes through briko.http
  with :public-only?: before the first request to an origin, the
  first one and every one a redirect leads to, its host is resolved
  once and refused unless every address is public, and the connection
  goes to the address that was checked, so a name that resolves
  elsewhere a moment later (DNS rebinding) cannot move it into a private
  network. Every hop must be https. The body is bounded while it is
  read, and the whole fetch, redirects and body included, by a deadline.
  `opts` may give the briko.http :transport and the briko.net :resolver,
  for tests."
  (^File [url] (fetch! url nil))
  (^File [url {:keys [transport resolver]}]
   ;; the URL is judged before any request is made: a refusal must not
   ;; depend on anything the fetch would need
   (let [start (check-url! url)
         resp (try (http/request :get (str start)
                                 (cond-> {:public-only? true
                                          :max-redirects max-redirects
                                          :max-bytes max-fetch-bytes
                                          :connect-timeout-ms 10000
                                          :timeout-ms 60000}
                                   transport (assoc :transport transport)
                                   resolver (assoc :resolver resolver)))
                   (catch clojure.lang.ExceptionInfo e
                     (if-not (http/refusal? e)
                       (throw e)
                       (let [{:keys [type limit] u :url} (ex-data e)]
                         (refuse! (case type
                                    ::http/too-large (str "the bundle at " u " is larger than "
                                                          limit " bytes")
                                    ::http/too-many-redirects (str "too many redirects fetching " (redacted url))
                                    ::http/address-refused (str "refusing to fetch " (host-of u)
                                                                " — it resolves inside a private network")
                                    (str "cannot fetch " u ": " (ex-message e))))))))
         status (:status resp)]
     (if (not= 200 status)
       (refuse! (str "fetching " (redacted (:url resp)) " answered " status))
       (let [f (File/createTempFile "tik-fetched" ".tgz")]
         (.deleteOnExit f)
         (io/copy ^bytes (:body resp) f)
         f)))))

(defn- read-policy
  "The reader's binding policy from `path`, and their issuer keys from
  the `jwks/` directory beside it: the layout a store root already has,
  so a reader who runs tik points at their own `oidc.edn`."
  [path]
  (let [f (io/file (str path))]
    (when-not (.isFile f)
      (die (str "--expect-bindings: no such file: " path)))
    {:policy (identity-trust/parse-binding-policy (slurp f))
     :root (or (.getParentFile (.getAbsoluteFile f)) (io/file "."))}))

(defn- with-issuer-keys
  "The reader's pinned key set for each issuer a signer was bound by."
  [{:keys [policy root]} result]
  {:policy policy
   :issuer-keys (into {}
                      (for [{:keys [earned-by]} (:signers result)
                            :let [iss (:issuer earned-by)]
                            :when iss
                            :let [jwks (try (identity-trust/pinned-jwks root iss)
                                            (catch Exception _ nil))]
                            :when jwks]
                        [iss jwks]))})

(defn cmd-rederive
  "rederive <bundle.tgz|dir|https url> [--edn]: check an evidence bundle
  and recompute what its facts imply. With --serve, the same over HTTP,
  as `tik-server rederive`.

  This is the half of a bundle that `verify.sh` cannot do. The script
  proves the bytes are genuine with coreutils alone; deciding what they
  ADD UP TO means running the pinned definition, which is what tik is.
  Exit 1 when the bundle does not verify — a derivation over bytes that
  are not what they claim to be is worth nothing.

  `--expect-stage` and `--expect-definition` turn it into a gate a
  consumer's own CI can stand on: fail unless this bundle reaches these
  stages under the definition I pinned. The two belong together — a
  supplier chooses the rules that judge their own ticket, so a stage
  assertion is a claim about a process only once the reader names WHICH
  process.

  `--expect-bindings <oidc.edn>` adds the reader's own binding policy:
  every key the bundle earned through an identity binding must have
  been bound by an issuer and subject that file permits, with a token a
  key in the `jwks/` beside it signed.

  `--expect-anchor <sha256>` pins the migration anchor (ADR 0055 point
  9): the bundle fails unless it carries a verifying anchor with that
  digest, and no other anchor credits an event.

  `--expect-register-root <fpr,…>` pins the signed role register (ADR
  0039) by its roots: the bundle fails unless its register has exactly
  them."
  [{:keys [pos opts]}]
  (if (:serve opts)
    ;; the listener is tik-server's; the tik binary hands this form to it
    ;; before dispatch, and a runtime that links both runs it here
    ((requiring-resolve 'tik.rederive-service/cmd-rederive-service) {:opts (dissoc opts :serve)})
    (let [src (or (first pos)
                  (die "usage: tik rederive <bundle.tgz|dir|https url>"))
          expected {:definition (:expect-definition opts)
                    :stages (when-let [s (:expect-stage opts)]
                              (remove str/blank? (str/split (str s) #",")))}
          policy (some-> (:expect-bindings opts) read-policy)
          anchor (when-let [a (:expect-anchor opts)]
                   (try (bundle/parse-expected-anchor a)
                        (catch clojure.lang.ExceptionInfo e (die (ex-message e)))))
          roots (when-let [r (:expect-register-root opts)]
                  (try (bundle/parse-expected-register-root r)
                       (catch clojure.lang.ExceptionInfo e (die (ex-message e)))))
          fetched (when (str/starts-with? src "https://")
                    (try (fetch! src)
                         (catch clojure.lang.ExceptionInfo e
                           (die (ex-message e)))))
          result (try (bundle/read-bundle (or fetched src) (now) bundle/default-limits
                                          {:anchor anchor :register-root roots})
                      (catch clojure.lang.ExceptionInfo e
                        (die (str "not a readable evidence bundle: "
                                  (ex-message e))))
                      (finally (some-> ^File fetched .delete)))
          expected (cond-> expected
                     policy (assoc :bindings (with-issuer-keys policy result)))
          asserted (try (bundle/expectations result expected)
                        (catch clojure.lang.ExceptionInfo e
                          (die (ex-message e))))]
      (if (:edn opts)
        (prn (cond-> result (seq asserted) (assoc :expectations asserted)))
        (do (print (badge/text result))
            (when (seq asserted)
              (println)
              (println "what you asked for")
              (doseq [{:keys [ok? msg]} asserted]
                (println (str "  " (if ok? "ok   " "FAIL ") msg))))))
      (flush)
      (when-not (and (:verified? result) (every? :ok? asserted))
        (exit! 1)))))
