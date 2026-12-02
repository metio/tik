;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns build
  "Uberjar for the native binary: clojure -T:build uber

  `:main` names another entry point and `:target` another output
  directory, so dev/measure-split.sh builds the CLI-only and server-only
  images beside the combined one: clojure -T:build uber :main tik.main.cli :target '\"target/cli\"'"
  (:require [clojure.tools.build.api :as b]))

(defn uber
  "Compile `main` (default tik.main) and pack the uberjar under `target`."
  [{:keys [main target] :or {main 'tik.main target "target"}}]
  (let [class-dir (str target "/classes")
        uber-file (str target "/tik.jar")
        basis (b/create-basis {:project "deps.edn" :aliases [:native]})]
    (b/delete {:path target})
    (b/copy-dir {:src-dirs ["src" "cli"] :target-dir class-dir})
    (b/compile-clj {:basis basis
                    :ns-compile [main]
                    :class-dir class-dir})
    ;; The skills join the class dir only after compilation: tik.skills
    ;; lists a skill's files from its directory at compile time, and
    ;; skills/tik copied in first would share target/classes/tik/ with
    ;; every tik namespace, so the listing would serve the sources too.
    ;; Compiled first, the listing sees skills/ alone (a basis path).
    (b/copy-dir {:src-dirs ["skills"] :target-dir class-dir})
    (b/uber {:class-dir class-dir
             :uber-file uber-file
             :basis basis
             :main main})))
