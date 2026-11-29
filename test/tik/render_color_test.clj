;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.render-color-test
  "Whether tik paints its output is briko.terminal's decision over the
  terminal it is handed, so a scripted terminal shows every rule without
  a pseudo-terminal."
  (:require [briko.terminal.fake :as terminal]
            [clojure.test :refer [deftest is testing]]
            [tik.render :as render]))

(defn- colour?
  "use-color? over a scripted terminal with environment `env` whose
  stdout is a terminal when `tty?`."
  [env tty?]
  (render/use-color? (terminal/terminal {:env env :tty {:stdout tty?}})))

(deftest stdout-on-a-terminal-is-painted
  (is (true? (colour? {} true)))
  (is (false? (colour? {} false)) "a pipe or a file gets no escape codes"))

(deftest no-color-counts-only-when-set-and-not-empty
  (is (false? (colour? {"NO_COLOR" "1"} true)))
  (is (true? (colour? {"NO_COLOR" ""} true)) "an empty NO_COLOR is unset (no-color.org)"))

(deftest force-color-and-dumb-terminals
  (testing "FORCE_COLOR paints even into a pipe, and wins over NO_COLOR"
    (is (true? (colour? {"FORCE_COLOR" "1"} false)))
    (is (true? (colour? {"FORCE_COLOR" "1" "NO_COLOR" "1"} false))))
  (is (false? (colour? {"TERM" "dumb"} true)) "TERM=dumb shows escapes as text"))

(deftest only-stdout-is-asked
  (let [t (terminal/terminal {:tty {:stdout true}})]
    (render/use-color? t)
    (is (= [[:tty? :stdout]] (filterv #(= :tty? (first %)) (terminal/calls t))))))
