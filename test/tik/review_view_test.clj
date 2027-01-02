;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.review-view-test
  "What a reviewer is offered and shown: a plan is offered and an open
  question never is, every signed character is laid out, nothing is
  hidden by a declaration, and no foreign text reaches the output raw."
  (:require [briko.text :as text]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [tik.lint :as lint]
            [tik.review-fixtures :as fx]
            [tik.review-view :as view]))

(def ^:private objection ["bob" [:objection :maintainer :why] "which one?"])
(def ^:private needs [["bob" [:needs :from] :maintainer] ["bob" [:needs :what] "a token"]])
(def ^:private reason ["ana" [:abandoned :reason] "superseded"])
(def ^:private approval ["seb" [:plan :text] "do this\nthen that"])

(defn- ctx-of [& steps]
  (fx/ctx fx/feature (apply fx/log "a feature" (concat fx/planned steps))))

(defn- shown
  "The rendered view of `ctx` at `width`, for seb."
  ([ctx] (shown ctx 80))
  ([ctx width] (view/render (view/ticket-view ctx fx/at (fx/row ctx) "seb") width)))

(defn- under
  "The lines of `lines` under `heading`."
  [lines heading]
  (take-while #(not= "" %) (rest (drop-while #(not= heading %) lines))))

(deftest a_plan_is_offered_and_an_open_question_never_is
  (doseq [[what steps stage] [["a plan" [] :approved]
                              ["beside an open objection" [objection] :approved]
                              ["beside an open need" needs :approved]
                              ["beside a proposed end" [reason] :approved]
                              ["approved, a proposed end" [approval reason] :abandoned]
                              ["approved" [approval] nil]
                              ["approved, an open objection" [approval objection] nil]
                              ["approved, an open need" (cons approval needs) nil]]
          :let [{:keys [steps] :as row} (fx/row (apply ctx-of steps))]]
    (is (= stage (:stage row)) what)
    (is (not-any? #{[:objection :maintainer :why] [:needs :what]} (map first steps)) what)))

;; ----------------------------------------------------------- declaration

(defn- declaring
  "The fixture process with `review` declared on :approved."
  [review]
  (update fx/feature :process/stages
          (partial mapv #(cond-> % (= :approved (:stage/id %)) (assoc :review review)))))

(deftest a_malformed_declaration_is_a_lint_error_and_never_breaks_a_view
  (is (empty? (filter #(= :error (:level %)) (lint/lint fx/feature))))
  (let [good {:facts [[:plan :text] [:intent]] :text [[:plan :text]]}]
    (is (empty? (filter #(= :error (:level %)) (lint/lint (declaring good)))))
    (is (= {:facts [[:plan :text] [:intent]] :text #{[:plan :text]}} (view/review-of (declaring good) :approved)))
    (is (nil? (view/review-of (declaring good) :planned))))
  (doseq [[review word facts] [[[] "but must be" nil]
                               [nil "but must be" nil]
                               [{} "but must be" nil]
                               [{:facts "x"} "but must be" nil]
                               [{:facts [[:intent]] :order 1} "but must be" [[:intent]]]
                               [{:facts [[:intent] "x" []]} "but must be" [[:intent]]]
                               [{:facts [[:intent]] :text [1]} "but must be" [[:intent]]]
                               [{:facts [[:intent] [:gone]]} "does not declare" [[:intent]]]
                               [{:facts [[:intent]] :text [[:note]]} "not under :facts" [[:intent]]]]
          :let [process (declaring review)
                errors (map :msg (filter #(= :error (:level %)) (lint/lint process)))]]
    (is (some #(str/includes? % word) errors) (pr-str review errors))
    (is (= facts (:facts (view/review-of process :approved))) (pr-str review))
    (is (empty? (:text (view/review-of process :approved))) (pr-str review))))

;; ------------------------------------------------------------------ view

(deftest the_generic_view_shows_what_the_guards_read_from_the_first_stage_on
  (let [lines (shown (ctx-of ["claude" [:note] "by the way"]))]
    (is (= ["Your signature sets" "What the decision rests on" "Other facts"]
           (filter #(re-find #"^(Your|What|Also|Other)" %) lines)))
    (is (str/includes? (first lines) "018f2f6e  a feature"))
    (is (some #(= "the maintainer signed the plan" %) lines))
    (is (= ["  plan.text:  (on record, by ana)" "    do this" "    then that"]
           (under lines "Your signature sets")))
    (is (= ["  intent = \"make it so\"  (by claude)" "  idea.review = \"sound\"  (by vera)"
            "  plan.base = \"c0ffee\"  (by ana)"]
           (under lines "What the decision rests on")))
    (is (= ["  note = \"by the way\"  (by claude)"] (under lines "Other facts")))))

(deftest the_generic_view_follows_every_guard_that_reads_a_fact
  (let [note "  note = \"by the way\"  (by claude)"
        basis (fn [guard & stages]
                (let [process (-> fx/feature
                                  (update-in [:process/stages 3 :guards] conj guard)
                                  (update :process/stages into stages))
                      ctx (assoc (ctx-of ["claude" [:note] "by the way"]) :process process)]
                  (set (under (shown ctx) "What the decision rests on"))))
        named [:map [[:note] :string]]]
    (is (not (contains? (basis [:fact [:intent]]) note)))
    (doseq [guard [[:different-person [:note] [:plan :base]]
                   [:different-person [:plan :base] [:note]]
                   [:and [:fact [:intent]] [:fact [:note]]]
                   [:or [:fact [:needs :what]] [:fact [:note]]]
                   [:not [:fact= [:note] "stop"]]
                   [:malli named]
                   [:malli [:map {:closed false} [[:intent] :string] [[:note] {:optional true} :string]]]
                   [:malli [:and [:map [[:intent] :string]] [:or named [:not named]]]]
                   [:not [:malli [:map [[:note] [:= "stop"]]]]]]]
      (is (contains? (basis guard) note) (pr-str guard)))
    (testing "a stage a guard names is followed, one no guard names is not"
      (let [noted {:stage/id :noted :guards [[:fact [:note]]]}]
        (is (contains? (basis [:stage-reached :noted] noted) note))
        (is (not (contains? (basis [:stage-reached :reviewed] noted) note)))))))

(deftest a_declaration_orders_and_hides_nothing
  (let [process (declaring {:facts [[:plan :base] [:intent]] :text [[:intent]]})
        ctx (assoc (ctx-of) :process process)
        lines (shown ctx)]
    (is (= ["  plan.base = \"c0ffee\"  (by ana)" "  intent = \"make it so\"  (by claude)"]
           (under lines "What the decision rests on")))
    (is (= ["  idea.review = \"sound\"  (by vera)"] (under lines "Other facts")))))

(deftest what_else_waits_on_the_reviewer_is_named
  (let [lines (shown (apply ctx-of objection reason needs))
        also (under lines "Also waiting on you")]
    (doseq [part ["escalated: an objection is open" "\"which one?\"  (by bob)"
                  "need-open: a need is open" "\"a token\""
                  "abandon-proposed: an end is proposed" "\"superseded\"  (by ana)"]]
      (is (some #(str/includes? % part) also) part))
    (is (some #(str/includes? % "escalated, need-open, abandon-proposed")
              (view/confirmation [{:name "1. x" :read? true
                                   :view (view/ticket-view (apply ctx-of objection reason needs) fx/at
                                                           (fx/row (apply ctx-of objection reason needs)) "seb")}]
                                 100)))))

(deftest a_long_signed_value_is_announced_once_and_shown_once
  (let [text (str/join "\n" (map #(str "step " % " of the plan") (range 300)))
        events (fx/log "a feature" ["claude" [:intent] "i"] ["vera" [:idea :review] "r"]
                       ["ana" [:plan :text] text] ["ana" [:plan :base] "b"])
        ctx (fx/ctx fx/feature events)
        v (view/ticket-view ctx fx/at (fx/row ctx) "seb")
        lines (view/render v 60)
        times (fn [lines s] (count (filter #(= s (str/trim %)) lines)))]
    (is (some #(str/includes? % "300 line(s)") (under lines "Your signature sets")))
    (is (not-any? #(str/includes? % "step 299") (under lines "Your signature sets")))
    (is (some #{"  you sign this:"} (under lines "What the decision rests on")))
    (is (= 1 (times lines "step 150 of the plan") (times lines "step 299 of the plan")))
    (testing "the confirmation repeats it unless it was read"
      (is (= 1 (times (view/confirmation [{:name "x" :view v}] 60) "step 299 of the plan")))
      (is (zero? (times (view/confirmation [{:name "x" :view v :read? true}] 60) "step 299 of the plan"))))))

(deftest a_passed_value_says_what_it_replaces
  (let [process (assoc-in fx/feature [:process/stages 2 :guards 1] [:fact= [:plan :base] "new"])
        ctx (assoc (ctx-of approval) :process process)
        v (view/ticket-view ctx fx/at (fx/row ctx ["plan.base" "new"]) "seb")]
    (is (= [["plan.base" "new" "passed on the command line, in place of \"c0ffee\" by ana"]]
           (map (juxt :label :value :note) (:signs v))))))

(deftest a_short_fact_line_says_how_much_it_leaves_out
  (let [lines (shown (ctx-of ["claude" [:note] (str/join (repeat 500 "x"))]) 60)
        [line] (under lines "Other facts")]
    (is (re-find #"x… \(\+\d+ characters\)  \(by claude\)$" line))
    (is (>= 60 (long (text/columns line))))))

;; ---------------------------------------------------------- foreign text

(def ^:private hostile
  "ESC, a C1 control, a bidirectional override, zero-width characters and
  a carriage return around readable text."
  "a\u001b[2Jb\u009bc\u202ed\u200be\ufefff\rg")

(deftest foreign_text_never_reaches_the_output_raw
  (let [raw? (fn [lines] (some #(re-find text/hidden-pattern %) lines))
        events (fx/log hostile [hostile [:intent] hostile] ["vera" [:idea :review] (str hostile "\n" hostile)]
                       ["ana" [:plan :text] (str hostile "\n" hostile)] ["ana" [:plan :base] hostile])
        ctx (fx/ctx (assoc-in fx/feature [:process/stages 3 :purpose] hostile) events)
        v (view/ticket-view ctx fx/at (fx/row ctx) "seb")
        definition (assoc fx/feature :process/purpose hostile)
        d (view/definition-view {:name "feature" :hash "sha256-1" :process definition}
            {:process fx/feature :hash "sha256-0" :publishers [hostile] :count 1} "seb")]
    (doseq [lines [(view/render v 70) (view/render d 70)
                   (view/confirmation [{:name hostile :view v} {:name "d" :view d}] 70)]]
      (is (not (raw? lines)))
      (is (some #(str/includes? % "\\u001B[2J") lines))
      (is (some #(str/includes? % "\\u202E") lines)))))

(def ^:private gen-text
  (gen/fmap str/join (gen/vector (gen/one-of [gen/char-ascii (gen/elements ["\n" " " "  " "東京" "é" "e\u0301" "👩‍👧" "\u001b[1m" "\u200b" "\t"])]) 0 120)))

(defspec wrapped_lines_fit_and_lose_nothing 200
  (prop/for-all [s gen-text width (gen/choose 12 50)]
    (let [lines (view/wrap s width)]
      (and (every? #(<= (long (text/columns %)) (long width)) lines)
           (= (str/join (map view/visible (str/split s #"\n" -1))) (str/join lines))))))

(defspec a_view_fits_its_width_and_holds_every_signed_character 60
  (prop/for-all [plan (gen/such-that not-empty gen-text) title gen-text width (gen/choose 40 120)]
    (let [ctx (fx/ctx fx/feature (fx/log title ["claude" [:intent] (str "i" title)] ["vera" [:idea :review] plan]
                                         ["ana" [:plan :text] plan] ["ana" [:plan :base] "b"]))
          v (view/ticket-view ctx fx/at (fx/row ctx) "seb")
          squeezed #(str/replace % " " "")
          value (if (str/includes? plan "\n") (str/split plan #"\n" -1) [(pr-str plan)])
          wanted (squeezed (str/join (map view/visible value)))]
      (every? (fn [lines]
                (and (every? #(<= (long (text/columns %)) (long width)) lines)
                     (str/includes? (squeezed (str/join lines)) wanted)))
              [(view/render v width) (view/confirmation [{:name "x" :view v}] width)]))))

;; ----------------------------------------------------------- definitions

(deftest a_definition_is_compared_key_by_key
  (let [changed (-> fx/feature
                    (assoc :process/version 5)
                    (assoc-in [:process/roles :worker :members] ["bob" "eve"])
                    (update :process/facts dissoc [:note])
                    (assoc-in [:process/facts [:extra]] :int)
                    (update :process/stages #(conj (vec (butlast %)) {:stage/id :added}))
                    (assoc-in [:process/stages 0 :purpose] "p"))
        diff (into {} (map (juxt :at (juxt :old :new))) (view/definition-diff fx/feature changed))]
    (is (= [4 5] (diff [:process/version])))
    (is (= [{:members ["bob"]} {:members ["bob" "eve"]}] (diff [:process/roles :worker])))
    (is (= [:string nil] (diff [:process/facts [:note]])))
    (is (= [nil :int] (diff [:process/facts [:extra]])))
    (is (= [nil "p"] (diff [:process/stages :requested :purpose])))
    (is (= [nil {:stage/id :added}] (diff [:process/stages :added])))
    (is (= [:abandoned nil] (update (diff [:process/stages :abandoned]) 0 :stage/id)))
    (is (= 7 (count diff)))
    (is (= [] (view/definition-diff fx/feature fx/feature)))
    (is (= [[:process/stages :order]]
           (map :at (view/definition-diff fx/feature (update fx/feature :process/stages (comp vec reverse))))))))

(deftest a_definition_view_names_what_it_replaces
  (let [of (fn [published] (view/render (view/definition-view {:name "feature" :hash "sha256-new" :process fx/feature}
                                          published "seb")
                                        90))
        old {:process (assoc fx/feature :process/version 3) :hash "sha256-0123456789" :publishers ["seb"] :count 2}]
    (is (some #{"no published definition has this id yet"} (of nil)))
    (is (not-any? #{"What changed"} (of nil)))
    (is (some #(re-find #"^replaces v3 .*published by seb" %) (of old)))
    (is (some #(str/includes? % "2 published definitions") (of old)))
    (is (= ["  :process/version" "    - 3" "    + 4"] (under (of old) "What changed")))
    (is (some #(str/includes? % ":stage/id :abandon-proposed") (of old)) "the whole definition is shown")))
