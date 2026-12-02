;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.serve-guard-test
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [tik.cli :as cli]
            [tik.cli-core :as cli-core]
            [tik.harness :as h]
            [tik.query :as query]
            [tik.serve :as serve])
  (:import (java.nio.file Files)
           (java.nio.file.attribute PosixFilePermissions)))

(defn- request
  "A request carrying `host` as its Host header, none when nil, and the
  headers in `more`."
  ([host] (request host {}))
  ([host more] {:headers (merge (if host {"host" host} {}) more)}))

(defn- refusal
  "The status the guard of a server bound to `bind` on port 7777 answers
  `req` with, nil when it lets it through."
  [bind req]
  (:status ((serve/loopback-guard bind 7777) req)))

(deftest a-loopback-server-answers-only-to-its-loopback-names
  (is (nil? (refusal "127.0.0.1" (request "127.0.0.1:7777"))))
  (is (nil? (refusal "127.0.0.1" (request "localhost:7777"))))
  (is (nil? (refusal "127.0.0.1" (request "LOCALHOST:7777"))) "a name is compared without case")
  (is (= 421 (refusal "127.0.0.1" (request "rebound.example:7777")))
      "a rebinding page sends its own host name")
  (is (= 421 (refusal "127.0.0.1" (request nil))))
  (is (= 421 (refusal "127.0.0.1" (request "127.0.0.1:8888"))))
  (is (= 421 (refusal "127.0.0.1" (request "[::1]:7777")))
      "a 127.0.0.1 socket cannot be reached as ::1"))

(deftest every-loopback-spelling-is-guarded
  (is (= 421 (refusal "127.0.0.2" (request "rebound.example:7777"))))
  (is (nil? (refusal "127.0.0.2" (request "127.0.0.2:7777"))))
  (is (= 421 (refusal "::1" (request "rebound.example:7777"))))
  (is (nil? (refusal "::1" (request "[::1]:7777"))))
  (is (= 421 (refusal "localhost" (request "rebound.example:7777"))))
  (is (nil? (refusal "localhost" (request "127.0.0.1:7777")))))

(deftest a-foreign-origin-is-refused-on-every-path
  (is (= 403 (refusal "127.0.0.1" (request "127.0.0.1:7777" {"origin" "https://evil.example"}))))
  (is (= 403 (refusal "127.0.0.1" (request "127.0.0.1:7777" {"origin" "null"}))))
  (is (nil? (refusal "127.0.0.1" (request "127.0.0.1:7777" {"origin" "http://127.0.0.1:7777"}))))
  (let [handler (serve/request-handler {:host "127.0.0.1" :port 7777 :board? true})]
    (is (= 403 (:status (handler {:uri "/tickets.edn"
                                  :headers {"host" "127.0.0.1:7777" "origin" "https://evil.example"}})))
        "the board's data, not only /mcp")))

(deftest a-server-for-other-hosts-is-not-judged
  (is (nil? (refusal "0.0.0.0" (request "tik.example.org"))))
  (is (nil? (refusal "10.0.0.5" (request "10.0.0.5:7777")))))

(deftest no-request-reaches-the-process-exit
  ;; a route whose command calls die answers 500; the exit the server
  ;; process was started with is never called
  (let [exited (atom nil)
        handler (serve/request-handler {:host "0.0.0.0" :port 7777 :board? true})]
    (binding [cli-core/*exit-fn* (fn [code] (reset! exited code) (throw (ex-info "exited" {})))]
      (with-redefs [query/cmd-board (fn [_] (cli-core/die "no process named 'gone'"))]
        (let [r (handler {:request-method :get :uri "/board" :headers {"host" "tik.example.org"}})]
          (is (= 500 (:status r)))
          (is (re-find #"tik exit 1" (:body r))))))
    (is (nil? @exited))))

(defn- token-file!
  "A file holding `text` with POSIX permissions `perms`."
  [text perms]
  (let [f (h/temp-file! "tik-serve-token" ".txt")]
    (spit f text)
    (Files/setPosixFilePermissions (.toPath (io/file f)) (PosixFilePermissions/fromString perms))
    (str f)))

(defn- serve-with
  "The result of `tik serve` with the MCP token file `f`, which refuses
  before it listens."
  [f]
  (cli/run-argv ["serve" "--host" "127.0.0.1" "--port" "1" "--mcp-token-file" f]))

(deftest a-token-file-others-can-read-is-refused-before-serving
  (let [token (str/join (repeat 4 (str (random-uuid))))
        r (serve-with (token-file! (str token "\n") "rw-r--r--"))]
    (is (= 1 (:exit r)))
    (is (re-find #"serve --mcp-token-file: token file .* must be accessible to its owner only" (:err r)))
    (is (not (str/includes? (:err r) token)) "the refusal never carries the token")))

(deftest a-token-too-short-for-a-bearer-header-is-refused
  (let [r (serve-with (token-file! "short\n" "rw-------"))]
    (is (= 1 (:exit r)))
    (is (re-find #"at least 32 characters" (:err r)))))
