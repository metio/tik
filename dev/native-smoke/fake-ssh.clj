;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns fake-ssh
  "Stands in for `ssh -N -L 127.0.0.1:<port>:<host>:<hport> <dest>` in
  dev/native-smoke.sh, so the GitLab bridge's :tunnel runs end to end
  without an SSH server: it listens on the local end and copies bytes to
  the target, which is one of the loopback fakes. It accepts only targets
  on loopback and appends one line to $FAKE_SSH_LOG per invocation.

  Like ssh, it keeps listening when one forwarded connection fails. The
  readiness probe of briko.ssh-tunnel connects and closes at once, so a
  connection routinely ends before its copying has started; a failure
  there must not end the forward."
  (:require [clojure.string :as str])
  (:import (java.io Closeable InputStream OutputStream)
           (java.net InetAddress ServerSocket Socket)))

(defn- close-quietly [^Closeable c]
  (try (.close c) (catch Exception _ nil)))

(defn- pipe!
  "Copies `in` to `out` on a thread of its own until `in` ends, then
  half-closes `to`, the socket `out` writes to. Closing `out` itself would
  close the whole socket, and with it the other direction."
  [^InputStream in ^OutputStream out ^Socket to]
  (future
    (try
      (let [buf (byte-array 8192)]
        (loop []
          (let [n (.read in buf)]
            (when (pos? n)
              (.write out buf 0 n)
              (.flush out)
              (recur)))))
      (catch Exception _ nil)
      (finally (try (.shutdownOutput to) (catch Exception _ nil))))))

(defn- forward!
  "Copies bytes both ways between `client` and `upstream`, and closes both
  sockets once both directions ended. Every stream is taken before either
  copy starts, so a peer that already left cannot close a socket under a
  stream still to be taken."
  [^Socket client ^Socket upstream]
  (let [client-in (.getInputStream client)
        client-out (.getOutputStream client)
        upstream-in (.getInputStream upstream)
        upstream-out (.getOutputStream upstream)
        up (pipe! client-in upstream-out upstream)
        down (pipe! upstream-in client-out client)]
    (future
      @up
      @down
      (close-quietly client)
      (close-quietly upstream))))

(defn -main [& args]
  (let [spec (second (drop-while #(not= "-L" %) args))
        [bind lport host hport] (str/split (str spec) #":")]
    (when-let [log (System/getenv "FAKE_SSH_LOG")]
      (spit log (str "ssh -L " spec " " (last args) "\n") :append true))
    (when-not (and (= "127.0.0.1" bind) (= "127.0.0.1" host) lport hport)
      (binding [*out* *err*] (println "fake ssh: want -L 127.0.0.1:<port>:127.0.0.1:<port>, got" spec))
      (System/exit 255))
    (let [ss (ServerSocket. (parse-long lport) 50 (InetAddress/getLoopbackAddress))]
      (loop []
        (let [^Socket client (.accept ss)]
          (try
            (forward! client (Socket. "127.0.0.1" (int (parse-long hport))))
            (catch Exception e
              (binding [*out* *err*] (println "fake ssh: forwarding a connection failed:" (ex-message e)))
              (close-quietly client))))
        (recur)))))

(apply -main *command-line-args*)
