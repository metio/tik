;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.http-front
  "The HTTP front end every tik-server listener runs on (ADR 0056): Jetty
  12 on the JVM and in the native image (tik.http-jetty), the http-kit
  babashka ships under babashka, which has no Jetty. Handlers are Ring
  functions on both.

  On Jetty a request's body is a stream counted against a limit that
  starts at `unauthenticated-body-bytes`. A handler raises it with
  `allow-body!` once the request's credentials hold, before it reads the
  body, so no request is buffered to find out who sent it; a body that
  passes its limit is answered 413. Under babashka http-kit has read the
  whole body before the handler runs, `allow-body!` does nothing, and
  the limit is http-kit's :max-body. dev/http-front-end-probe.sh states
  which hostile clients each runtime turns away.

  Jetty is resolved lazily, so this namespace loads on babashka.")

(def unauthenticated-body-bytes
  "The largest body read before a handler has checked the request's
  credentials."
  (* 64 1024))

(def max-body-bytes
  "The largest body any handler may allow: the sync API's
  (tik.sync-server/max-request-bytes). A declared length past it is
  answered 413 before a handler runs."
  (* 64 1024 1024))

(defn allow-body!
  "Let the handler of `request` read up to `n` bytes of its body. Called
  once the request's credentials hold, before the body is read; `n` is
  capped at max-body-bytes. Does nothing where the front end buffers
  bodies itself (http-kit)."
  [request n]
  (when-let [allow (:tik.http-front/allow-body! request)]
    (allow (min (long n) (long max-body-bytes))))
  nil)

(defn jetty?
  "Whether Jetty is on the classpath: the JVM and the native image carry
  it, babashka does not."
  []
  (try (some? (Class/forName "org.eclipse.jetty.server.Server"))
       (catch ClassNotFoundException _ false)))

(defn run-server
  "Serve the Ring `handler` on `host`:`port` until the returned function
  of no arguments is called, which stops the server. `body-limit` is the
  limit every body starts at (unauthenticated-body-bytes unless given),
  for a listener whose requests carry no credentials of their own; on
  http-kit it is the :max-body, at least http-kit's own default of 8 MiB
  so a handler that allows more still sees it. `opts` may also name
  Jetty's :idle-ms and :rate-grace (tests)."
  [handler {:keys [host port body-limit] :as opts}]
  (if (jetty?)
    ((requiring-resolve 'tik.http-jetty/run-server) handler opts)
    ((requiring-resolve 'org.httpkit.server/run-server)
     handler {:ip host :port port
              :max-body (max (long (or body-limit 0)) (* 8 1024 1024))})))
