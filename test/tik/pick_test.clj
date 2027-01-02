;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.pick-test
  "The mode of `tik review --pick` without a terminal: its state moves key
  by key, a yes counts only once everything signed was on screen, and the
  numbered form takes item numbers."
  (:require [briko.text :as text]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.pick :as pick]
            [tik.tty :as tty]))

(defn- row [n]
  {:id (parse-uuid (format "00000000-0000-0000-0000-%012d" n)) :pin (str "pin" n)
   :process "feature" :stage :approved :title (str "item " n)})

(defn- view-of
  "A view whose signed value has `n` lines."
  [n]
  {:head ["head"] :signs [{:label "plan" :value (str/join "\n" (map #(str "line " %) (range n))) :note "by ana"}]
   :also [] :basis [] :others []})

(defn- opened
  "The state over `n` items, each checked with a view of `lines` lines, on a
  screen of `size`."
  [n lines size]
  (-> (pick/start (map row (range 1 (inc n))) "seb" nil)
      (pick/resized size)
      (pick/checked (into {} (for [i (range n)] [i {:view (view-of lines)}])))
      pick/drawn))

(defn- press
  "`state` after each of `keys`, drawn after every one."
  [state & keys]
  (reduce #(pick/drawn (pick/step %1 %2)) state keys))

(deftest the_cursor_moves_and_marks
  (let [s (opened 3 2 [30 80])]
    (is (zero? (:cursor (press s :up))))
    (is (= 2 (:cursor (press s :down "j" :down))))
    (is (= 1 (:cursor (press s "j" "j" "k"))))
    (is (= #{1} (:marked (press s "j" " "))))
    (is (= #{} (:marked (press s " " " "))))
    (is (= #{0 1 2} (:marked (press s " " "a"))))
    (is (= #{} (:marked (press s "a" "a"))))
    (is (= [:view :list] (map :phase [(press s :enter) (press s :enter :enter)])))
    (is (= :list (:phase (press s "s"))) "nothing is marked")
    (is (= s (assoc (press s :other "y" "n") :message nil)))))

(deftest every_screen_quits
  (let [s (opened 2 90 [20 80])]
    (doseq [keys [[] [:enter] [" " "s"] [" " "s" "f"]], end ["q" :end]]
      (is (= :quit (:phase (apply press s (concat keys [end])))) (pr-str keys end)))))

(deftest a_yes_counts_only_after_the_end_of_the_confirmation
  (let [s (opened 1 90 [20 80])
        confirm (press s " " "s")]
    (is (= :confirm (:phase confirm)))
    (is (= :confirm (:phase (press confirm "y"))))
    (let [read (nth (iterate #(press % "f") confirm) 10)]
      (is (= :ready (:phase read)))
      (is (= :sign (:phase (press read "y"))))
      (is (= :list (:phase (press read "n"))))
      (testing "another size is read from the top again"
        (let [s (pick/drawn (pick/resized read [20 60]))]
          (is (= [:confirm 0] [(:phase s) (:scroll s)]))
          (is (= :confirm (:phase (press s "y")))))))))

(deftest a_value_is_shortened_only_once_its_view_was_read
  (let [s (opened 1 90 [20 80])
        whole? #(boolean (some #{"      line 89"} (:lines %)))
        read (nth (iterate #(press % "f") s) 20)]
    (is (= [#{} #{0}] (map :read [(press s "f") read])))
    (is (whole? (press s "f" " " "s")))
    (is (not (whole? (press read " " "s"))))
    (is (= :ready (:phase (press read " " "s"))))))

(deftest nothing_counts_as_read_on_a_terminal_too_small
  (doseq [size [[11 80] [30 39] [2 80] [1 1]]
          :let [s (press (opened 1 1 size) " " "s")]]
    (is (= :confirm (:phase (press s "f" "f" "f" "y"))) (pr-str size))
    (is (= #{} (:read s)) (pr-str size))))

(deftest a_hostile_title_never_reaches_the_screen_raw
  (let [title "a\u001b[2Jb\u009bc\u202ed\u200be"
        frame (pick/frame (-> (pick/start [(assoc (row 1) :title title)] "seb" nil)
                              (pick/resized [20 120])))]
    (is (not-any? #(re-find text/hidden-pattern (:text %)) frame))
    (is (some #(str/includes? (:text %) "a\\u001B[2Jb\\u009Bc\\u202Ed\\u200Be") frame))))

(deftest a_changed_item_cannot_be_marked_and_stops_a_confirmation
  (let [s (-> (pick/start (map row [1 2]) "seb" nil) (pick/resized [30 80]))]
    (is (= [0] (pick/unchecked s)))
    (testing "found while it is looked at"
      (let [s (pick/checked (press s " ") {0 {:changed "heads: a, b"}})]
        (is (= #{} (:marked s)))
        (is (= #{} (:marked (press s " "))))
        (is (= #{1} (:marked (press s "a"))))
        (is (str/starts-with? (:text (second (pick/frame s))) "[!]"))))
    (testing "found when the marked items are checked"
      (let [s (press s "a" "s")]
        (is (= [:checking [0 1]] [(:phase s) (pick/unchecked s)]))
        (let [s (pick/checked s {0 {:view (view-of 1)} 1 {:changed "moved"}})]
          (is (= [:list #{0}] [(:phase s) (:marked s)]))
          (is (str/includes? (:message s) "1 marked item(s) changed"))
          (is (= :confirm (:phase (pick/step s "s")))))))))

(def ^:private gen-keys
  (gen/vector (gen/elements ["j" "k" " " "a" "s" "n" "f" "b" :enter :up :down :page-up :page-down :other]) 0 25))

(defspec a_frame_has_the_size_of_its_screen 80
  (prop/for-all [rows (gen/choose 1 40) columns (gen/choose 1 120) n (gen/choose 1 30)
                 lines (gen/choose 1 60) keys gen-keys]
    (let [f (pick/frame (apply press (opened n lines [rows columns]) keys))]
      (and (= rows (count f))
           (every? #(= columns (text/columns (:text %))) f)))))

(defspec a_ready_confirmation_showed_every_signed_line 80
  (prop/for-all [keys gen-keys lines (gen/choose 1 60)]
    (let [;; every line a frame showed on the way, with the state it left
          [s seen] (reduce (fn [[s seen] k]
                             (let [s (pick/step s k)
                                   seen (into seen (map (comp str/trim :text)) (pick/frame s))]
                               [(pick/drawn s) seen]))
                           [(opened 1 lines [16 60]) #{}]
                           (concat [:other] keys))]
      (or (not= :ready (:phase s))
          (if (= 1 lines)
            (contains? seen "plan = \"line 0\"  (by ana)")
            (every? #(contains? seen (str "line " %)) (range lines)))))))

;; ------------------------------------------------------------- terminal

(deftest keys_are_read_from_their_bytes
  (let [keys-of (fn [^String s]
                  (let [left (atom (map #(bit-and 0xFF %) (.getBytes s "UTF-8")))
                        next-byte #(let [[b] @left] (swap! left rest) (or b -1))]
                    (vec (take-while #(not= :end %) (repeatedly (fn [] (tty/read-key next-byte)))))))]
    (is (= ["a" " " :enter :enter :other] (keys-of "a \r\n\u0001")))
    (is (= [:up :down :page-up :page-down :up] (keys-of "\u001b[A\u001b[B\u001b[5~\u001b[6~\u001bOA")))
    (is (= ["q"] (keys-of "\u001bq")) "a lone ESC does nothing")
    (is (= ["é" "東" "😀" "y"] (keys-of "é東😀y")))
    (is (= [:other "y"] (keys-of "\u001b[200~y")))
    (is (= [:other] (keys-of "\u001b[")))))

;; -------------------------------------------------------- numbered form

(defn- numbered
  "What the numbered form prints and answers for `input` over three items,
  of which the third has changed."
  [input]
  (let [answer (volatile! nil)
        asked (volatile! [])
        rows (mapv row [1 2 3])
        out (with-redefs [tty/usable? (constantly false) tty/size (constantly nil)]
              (with-out-str
                (with-in-str input
                  (vreset! answer
                           (pick/run! {:definitions [] :tickets rows} "seb" "1 of 4 gone"
                                      (fn [rows]
                                        (vswap! asked conj (mapv :pin rows))
                                        (into {} (for [{:keys [pin]} rows]
                                                   [pin (if (= "pin3" pin) {:changed "moved"} {:view (view-of 2)})]))))))))]
    {:out out :asked @asked :signed (mapv :pin (:tickets @answer)) :answer @answer}))

(deftest the_numbered_form_views_and_signs_by_number
  (let [{:keys [out signed asked]} (numbered "2\nsign 1-2\ny\n")]
    (is (= ["pin1" "pin2"] signed))
    (is (= [["pin2"] ["pin1"]] asked) "an item is checked once")
    (is (str/includes? out "3 waiting, 0 marked · 1 of 4 gone"))
    (is (str/includes? out "line 1"))
    (is (str/includes? out "Sign 2 item(s) as seb? [y/N]")))
  (doseq [input ["" "q\n" "sign 1\n" "sign 1\nn\n" "sign 1\n\nq\n" "sign\n" "sign 4\n" "sign 0\n" "sign 2-1\n"
                 "sign 1 x\n" "9\n" "1 2\n" "what\n" "sign 1 3\ny\n" "y\n"]]
    (is (nil? (:answer (numbered input))) (pr-str input)))
  (is (str/includes? (:out (numbered "sign 1 3\n")) "nothing is signed: item(s) 3 changed"))
  (is (str/includes? (:out (numbered "3\n")) "cannot be marked")))
