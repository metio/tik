;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.webhook-github
  "`tik-server webhook github`: GitHub webhook deliveries, received and
  authenticated by tik-server and synced by the tik CLI.

  The server answers a delivery at once (GitHub gives one ten seconds),
  after checking its X-Hub-Signature-256 HMAC over the raw body and
  before parsing a byte of it. A delivery of a kind the bridge syncs is
  written to a private temporary file and handed to
  `tik bridge github --delivery <file>`, one child after another, so the
  GitHub client, the forge logic and the signing all run in the CLI and
  this process carries none of them (ADR 0048). Both the delivery and
  the poll are idempotent, so a webhook and a polling timer may run side
  by side, or on several replicas."
  (:require [briko.digest :as digest]
            [briko.process :as process]
            [briko.secret :as secret]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [read-edn-file]]
            [tik.cli-core :refer [die root]]
            [tik.context :as context]
            [tik.self :as self])
  (:import (java.io File InputStream)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.security MessageDigest)
           (java.util.concurrent ExecutorService Executors)
           (javax.crypto Mac)
           (javax.crypto.spec SecretKeySpec)))

(defn valid-signature?
  "Does `header` (X-Hub-Signature-256: sha256=<hex>) authenticate `body`
  under the webhook `secret`? Constant-time comparison."
  [secret ^bytes body header]
  (boolean
   (when (and (seq secret) (string? header) (str/starts-with? header "sha256="))
     (let [mac (doto (Mac/getInstance "HmacSHA256")
                 (.init (SecretKeySpec. (.getBytes ^String secret "UTF-8") "HmacSHA256")))
           want (.getBytes (str "sha256=" (digest/hex (.doFinal mac body)))
                           "UTF-8")]
       (MessageDigest/isEqual want (.getBytes ^String header "UTF-8"))))))

(def delivery-kinds
  "The X-GitHub-Event kinds `tik bridge github --delivery` syncs."
  #{"workflow_run"})

(def max-delivery-bytes
  "The longest delivery read: http-kit's own body limit. A workflow_run
  delivery measured about 15 KB (2026-11-28)."
  (* 8 1024 1024))

(defn- read-body
  "The bytes of the request body `body`, at most max-delivery-bytes, or
  nil when it is longer."
  ^bytes [body]
  (if-not body
    (byte-array 0)
    (let [bs (.readNBytes ^InputStream body (inc max-delivery-bytes))]
      (when (<= (alength bs) max-delivery-bytes) bs))))

(defn handler
  "The ring handler of GitHub deliveries under the webhook `secret`. An
  authenticated delivery of one of delivery-kinds is passed, as bytes,
  to `submit!` and answered 202; a ping answers 200, any other kind 204,
  and nothing is parsed before the signature holds."
  [secret submit!]
  (fn [{:keys [request-method headers body]}]
    (try
      (let [bs (read-body body)
            kind (get headers "x-github-event")]
        (cond
          (not= :post request-method) {:status 405 :body "POST only\n"}
          (nil? bs) {:status 413 :body "delivery too large\n"}
          (not (valid-signature? secret bs (get headers "x-hub-signature-256")))
          {:status 401 :body "bad signature\n"}
          (= "ping" kind) {:status 200 :body "pong\n"}
          (not (contains? delivery-kinds kind)) {:status 204}
          :else (do (submit! bs) {:status 202 :body "accepted\n"})))
      (catch Exception e
        {:status 400 :body (str "tik: " (ex-message e) "\n")}))))

(defn delivery-argv
  "The CLI argv that syncs the delivery in `file` under the bridge config
  at `config-path`, as `actor` when one is given and else as the
  config's actor."
  [config-path file actor]
  (cond-> ["bridge" "github" "--delivery" (str file) "--config" (str config-path)]
    actor (conj "--actor" (str actor))))

(defn- private-temp-file
  "A new temporary file only this user can read."
  ^File []
  (.toFile (Files/createTempFile "tik-delivery" ".json"
                                 (into-array FileAttribute
                                             [(PosixFilePermissions/asFileAttribute
                                               (PosixFilePermissions/fromString "rw-------"))]))))

(defn- print-line
  "Print `line` to `w`, flushed."
  [^java.io.Writer w line]
  (locking w (.write w (str line "\n")) (.flush w)))

(defn syncer
  "A submit! that syncs each delivery with `run` (argv -> exit code),
  one after another on a thread of its own, the delivery in a private
  temporary file removed once its run ends. Each delivery is synced as
  `actor`, or as the config's actor when it is nil."
  [config-path actor run]
  (let [^ExecutorService pool (Executors/newSingleThreadExecutor)]
    (fn [^bytes bs]
      (.submit pool
               ^Runnable (fn []
                           (let [f (private-temp-file)]
                             (try
                               (io/copy bs f)
                               (run (delivery-argv config-path f actor))
                               (catch Exception e
                                 (print-line *err* (str "github delivery: " (ex-message e))))
                               (finally (.delete f)))))))))

(defn run-cli
  "Run `argv` with the tik CLI as a child, its output passed through to
  this process's stdout and stderr line by line. Returns the exit code."
  [argv]
  (let [out *out* err *err*]
    (if-let [cmd (self/cli-command!)]
      (let [r (process/run (self/argv cmd (self/runtime-properties) argv)
                           (merge (context/child-env-options)
                                  {:timeout-ms :none :max-out-bytes 0 :max-err-bytes 0
                                   :on-out-line #(print-line out %)
                                   :on-err-line #(print-line err %)}))]
        (when-not (:launched? r)
          (print-line err (str "github delivery: cannot start tik: " (:err r))))
        (:exit r))
      (do (print-line err "github delivery: cannot name the tik executable; put tik beside tik-server or on PATH")
          127))))

(defn cmd-webhook
  "webhook github [--config github.edn] [--port N] [--host H] [--actor A]
  Serve GitHub webhook deliveries for the bridge config, by default
  github.edn in the store root, on --port (else the config's
  :webhook :port, else 8787) of --host (all addresses unless given).
  The secret is the config's :webhook :secret, else
  GITHUB_WEBHOOK_SECRET. Every delivery is synced as --actor, else as the
  config's :actor. Blocks until killed."
  [{:keys [pos opts runner]}]
  (when-not (= "github" (first pos))
    (die "usage: tik-server webhook github [--config github.edn] [--port N] [--host H] [--actor A]"))
  (let [f (io/file (or (:config opts) (str (io/file (root) "github.edn"))))
        _ (when-not (.isFile f) (die (str "no config at " f)))
        cfg (read-edn-file f)
        secret (secret/resolve1 "webhook secret"
                                (or (get-in cfg [:webhook :secret]) {:env "GITHUB_WEBHOOK_SECRET"})
                                {:runner runner})
        _ (when (str/blank? secret)
            (die "webhook github needs a secret (:webhook {:secret …} or GITHUB_WEBHOOK_SECRET)"))
        _ (when-not (self/cli-command!)
            (die "webhook github cannot name the tik executable that syncs a delivery; put tik beside tik-server or on PATH"))
        port (or (some-> (:port opts) str parse-long) (get-in cfg [:webhook :port]) 8787)
        host (or (:host opts) "0.0.0.0")
        run-server (requiring-resolve 'org.httpkit.server/run-server)]
    (run-server (handler secret (syncer (.getAbsolutePath f) (:actor opts) run-cli))
                {:ip host :port port :max-body max-delivery-bytes})
    (println (str "github webhook listening on " host ":" port " (ctrl-c stops)"))
    (flush)
    @(promise)))
