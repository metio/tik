;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.tty
  "The controlling terminal as a screen and a source of keys.

  Keys are read from /dev/tty and frames are written to it, so neither a
  pipe into the command nor one out of it takes part. `call-with-screen`
  leaves the terminal as it found it however the command ends: a return,
  a throw, an exit, or a signal the JVM handles."
  (:require [briko.exit :as exit]
            [briko.process :as proc]
            [briko.terminal :as terminal]
            [clojure.string :as str])
  (:import (java.io FileInputStream FileOutputStream InputStream OutputStream)))

(set! *warn-on-reflection* true)

(def ^:private device "/dev/tty")

(defn fits?
  "Whether a terminal of the size [rows columns] shows enough to decide on."
  [[rows columns]]
  (and (<= 12 (long rows)) (<= 40 (long columns))))

(defn- stty
  "The trimmed output of `stty` with `args` on the controlling terminal, or
  nil when there is none or it refuses."
  [& args]
  (let [{:keys [exit out]} (proc/run (into ["stty"] args) {:in :tty :timeout-ms 2000})]
    (when (zero? (long exit)) (str/trim (str out)))))

(defn size
  "The [rows columns] of the controlling terminal, or nil."
  []
  (terminal/window-size terminal/system))

(defn usable?
  "Whether a screen can be opened: a terminal is there, its
  type can move a cursor, and it is large enough."
  []
  (let [term (System/getenv "TERM")
        size (when-not (or (str/blank? term) (= "dumb" term)) (size))]
    (boolean (and size (fits? size) (stty "-g")))))

;; ------------------------------------------------------------------ keys

(def ^:private final-keys
  "The key a control sequence names, by its parameters and final byte."
  {"A" :up "B" :down "5~" :page-up "6~" :page-down})

(defn- utf8-key
  "The character whose UTF-8 form starts with the byte `b`, the rest read
  from `next-byte`."
  [b next-byte]
  (let [b (long b)
        more (cond (<= 0xC2 b 0xDF) 1 (<= 0xE0 b 0xEF) 2 (<= 0xF0 b 0xF4) 3 :else 0)
        bytes (into [b] (repeatedly more next-byte))]
    (String. (byte-array (map unchecked-byte bytes)) "UTF-8")))

(defn read-key
  "The next key of a terminal, parsed from the bytes `next-byte` answers
  one by one, -1 at the end: a string for a character, :up, :down,
  :page-up, :page-down, :enter, :end at the end of the input, or :other.
  An ESC that starts no sequence does nothing, and the key after it counts
  as itself, so no timing decides what was pressed."
  [next-byte]
  (loop [b (long (next-byte))]
    (cond
      (neg? b) :end
      (or (= 10 b) (= 13 b)) :enter
      (= 27 b) (let [c (long (next-byte))]
                 (if-not (or (= 91 c) (= 79 c))
                   (recur c)
                   (let [sequence (loop [s ""]
                                    (let [d (long (next-byte))]
                                      (cond (neg? d) s
                                            (<= 0x40 d 0x7E) (str s (char d))
                                            :else (recur (str s (char d))))))]
                     (get final-keys sequence :other))))
      (or (< b 32) (= 127 b)) :other
      (< b 127) (str (char b))
      :else (utf8-key b next-byte))))

;; ---------------------------------------------------------------- screen

(defn- write!
  "Write `s` to the terminal behind `out`."
  [^OutputStream out s]
  (.write out (.getBytes (str s) "UTF-8"))
  (.flush out))

(defn draw!
  "Show `lines`, [{:text :invert?}] from the top row down, on `screen`."
  [{:keys [out]} lines]
  (write! out
          (str/join (map-indexed (fn [i {:keys [text invert?]}]
                                   (str "\u001b[" (inc (long i)) ";1H"
                                        (when invert? "\u001b[7m") text "\u001b[0m\u001b[K"))
                                 lines))))

(defn pending?
  "Whether a key was typed on `screen` that nobody has read."
  [{:keys [^InputStream in]}]
  (pos? (.available in)))

(defn discard-typed!
  "Drop every key typed on `screen` so far, until none arrives for a
  moment: pasted text comes in several pieces."
  [{:keys [^InputStream in] :as screen}]
  (while (pending? screen)
    (.skip in (.available in))
    (Thread/sleep 50)))

(defn next-key!
  "Wait for the next key on `screen` (`read-key`)."
  [{:keys [^InputStream in]}]
  (read-key #(.read in)))

(defn call-with-screen
  "(f screen) with the terminal in its alternate screen, unbuffered and
  without echo. Ctrl-C still ends the command; Ctrl-Z, Ctrl-Y and Ctrl-\\
  do nothing, since a stopped or dumping process would leave the screen
  open."
  [f]
  (let [saved (or (stty "-g") (throw (ex-info "there is no terminal to open" {:reason :tty/none})))]
    (with-open [in (FileInputStream. ^String device)
                out (FileOutputStream. ^String device)]
      (exit/call-with-cleanup
       (fn []
         (write! out "\u001b[?25h\u001b[?1049l")
         (stty saved))
       (fn []
         (stty "-icanon" "-echo" "min" "1" "time" "0" "susp" "undef" "quit" "undef")
         ;; only BSD terminals suspend on Ctrl-Y, and GNU stty refuses the name
         (stty "dsusp" "undef")
         (write! out "\u001b[?1049h\u001b[?25l\u001b[2J")
         (f {:in in :out out}))))))
