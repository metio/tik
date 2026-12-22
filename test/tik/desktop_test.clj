;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.desktop-test
  "The desktop notifier raises one notification per changed waiting set,
  and a click acts only on the pins captured for the notification id the
  listener raised itself."
  (:require [briko.process.fake :as pfake]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.cli-core :as core]
            [tik.desktop :as d]
            [tik.desktop-notifier :as dn]
            [tik.review :as review]))

(def ^:private waiting
  {:definitions [{:process "change" :hash "sha256-aaaa"}]
   :tickets [{:id "018f2f6e-7c1a-7000-8000-000000000001" :title "first <b>change</b>"
              :process "change" :stage :reviewed :heads #{"sha256-2" "sha256-1"}}]})

(def ^:private items (d/items waiting review/pin))

;; ------------------------------------------------------------ items and pins

(deftest every_item_is_pinned_to_what_it_is_now
  (is (= ["018f2f6e-7c1a-7000-8000-000000000001@sha256-1+sha256-2" "change@sha256-aaaa"]
         (mapv :pin items)))
  (is (every? d/valid-pin? (map :pin items))))

(deftest a_pin_matches_only_the_unchanged_item
  (let [wanted? (review/wanted-fn ["change@sha256-aaaa"
                                   "018f2f6e-7c1a-7000-8000-000000000001@sha256-1+sha256-2"])]
    (testing "the pinned definition and ticket"
      (is (wanted? {:process "change" :hash "sha256-aaaa"}))
      (is (wanted? {:process "change" :id "018f2f6e-7c1a-7000-8000-000000000001"
                    :heads #{"sha256-1" "sha256-2"}})))
    (testing "a definition pin does not widen to the process's tickets"
      (is (not (wanted? {:process "change" :id "018f2f6e-7c1a-7000-8000-000000000009"
                         :heads #{"sha256-1"}}))))
    (testing "a changed definition or a ticket with a new head is not named"
      (is (not (wanted? {:process "change" :hash "sha256-bbbb"})))
      (is (not (wanted? {:process "change" :id "018f2f6e-7c1a-7000-8000-000000000001"
                         :heads #{"sha256-1" "sha256-2" "sha256-3"}}))))
    (testing "a ticket pin needs the full id"
      (is (not (wanted? {:process "change" :id "018f2f6e" :heads #{"sha256-1" "sha256-2"}}))))))

(deftest a_pin_that_could_read_as_an_option_is_refused
  (is (not (d/valid-pin? "--yes@x")))
  (is (not (d/valid-pin? "change")))
  (is (not (d/valid-pin? "a@b c")))
  (is (nil? (d/click-argv ["tik-review" "--yes" "{items}"] ["--all@x"]))))

;; ------------------------------------------------------------ payloads

(deftest the_notification_escapes_markup_and_names_the_action
  (let [n (d/waiting-notification items "seb" :sign true)]
    (is (= "2 items wait for seb's review" (:summary n)))
    (is (str/includes? (:body n) "first &lt;b&gt;change&lt;/b&gt;"))
    (is (not (str/includes? (:body n) "<b>")))
    (is (= ["default" "Sign 2 items"] (:actions n))))
  (is (= ["default" "Review"] (:actions (d/waiting-notification items "seb" :confirm true))))
  (is (= [] (:actions (d/waiting-notification items "seb" :confirm false)))))

(deftest a_long_set_is_cut_with_a_count
  (let [many (vec (for [i (range 12)] {:pin (str "p" i "@h") :line (str "item " i)}))
        body (:body (d/waiting-notification many "seb" :confirm true))]
    (is (= 9 (count (str/split-lines body))))
    (is (str/ends-with? body "… and 4 more"))))

(deftest the_notify_call_replaces_never_expires_and_ends_its_options
  (let [n (d/waiting-notification items "seb" :confirm true)
        argv (d/notify-argv "tik" 7 n)]
    (is (= "notify-send" (first argv)))
    (is (some #{"--replace-id=7"} argv))
    (is (some #{"--expire-time=0"} argv))
    (is (some #{"--hint=string:x-dunst-stack-tag:tik-review"} argv))
    (is (some #{"--action=default=Review"} argv))
    (is (= ["--" (:summary n) (:body n)] (subvec argv (- (count argv) 3)))))
  (testing "a first raise replaces nothing, and an outcome offers no action"
    (let [argv (d/notify-argv "tik" 0 (d/outcome-notification 0 "ok" ["a@1"]))]
      (is (not-any? #(str/starts-with? % "--replace-id") argv))
      (is (not-any? #(str/starts-with? % "--action") argv)))))

(deftest notify_send_output_parses
  (is (= 42 (d/parse-id "42\n")))
  (is (nil? (d/parse-id "error")))
  (is (= {:signal :action-invoked :id 42 :action "default"} (d/parse-action 42 "default")))
  (is (nil? (d/parse-action 42 "two words"))))

;; ------------------------------------------------------------ state

(deftest an_unchanged_set_raises_nothing
  (let [{:keys [state effect]} (d/on-waiting {} items)]
    (is (= {:raise items :replaces 0} effect))
    (let [st (d/raised state 5 items)]
      (is (nil? (:effect (d/on-waiting st items))))
      (testing "also after the notification was clicked"
        (let [st' (:state (d/on-signal st {:signal :action-invoked :id 5 :action "default"}))]
          (is (nil? (:effect (d/on-waiting st' items)))))))))

(deftest a_changed_set_replaces_and_an_empty_one_closes
  (let [st (d/raised {} 5 items)]
    (is (= {:raise (pop items) :replaces 5} (:effect (d/on-waiting st (pop items)))))
    (is (= {:close 5} (:effect (d/on-waiting st []))))
    (is (nil? (:effect (d/on-waiting {} []))))))

(deftest a_failed_raise_is_tried_again
  (let [{:keys [state]} (d/on-waiting {} items)]
    (is (:raise (:effect (d/on-waiting state items))))))

(deftest a_click_acts_on_the_captured_pins_of_our_notification
  (let [st (d/raised {} 5 items)]
    (is (= {:click (mapv :pin items)}
           (:effect (d/on-signal st {:signal :action-invoked :id 5 :action "default"}))))
    (testing "a click on another notification does nothing"
      (is (nil? (:effect (d/on-signal st {:signal :action-invoked :id 6 :action "default"})))))
    (testing "an unknown action does nothing"
      (is (nil? (:effect (d/on-signal st {:signal :action-invoked :id 5 :action "other"})))))
    (testing "a second click on the same id does nothing"
      (let [st' (:state (d/on-signal st {:signal :action-invoked :id 5 :action "default"}))]
        (is (nil? (:effect (d/on-signal st' {:signal :action-invoked :id 5 :action "default"}))))))
    (testing "items that arrived after the raise are not in the click"
      (let [newer (conj items {:pin "late@sha256-9" :line "late"})
            st' (:state (d/on-waiting st newer))]
        (is (= {:click (mapv :pin items)}
               (:effect (d/on-signal st' {:signal :action-invoked :id 5 :action "default"}))))))))

(deftest the_click_argv_spreads_the_pins
  (is (= ["tik-review" "--yes" "a@1" "b@2"] (d/click-argv ["tik-review" "--yes" "{items}"] ["a@1" "b@2"])))
  (is (nil? (d/click-argv ["tik-review" "{items}"] [])))
  (is (nil? (d/click-argv nil ["a@1"]))))

;; ------------------------------------------------------------ config

(defn- refusal
  "What `f` printed to stderr when it died, or nil when it returned."
  [f]
  (let [err (java.io.StringWriter.)]
    (binding [core/*exit-fn* (fn [code] (throw (ex-info "exit" {:code code})))
              *err* err]
      (try (f) nil
           (catch clojure.lang.ExceptionInfo _ (str err))))))

(deftest a_click_program_without_items_is_refused
  (is (str/includes? (str (refusal #(dn/config-from {:on-click :sign :sign ["tik-review" "--yes"]} {})))
                     "{items}")))

(deftest sign_mode_needs_a_program_and_confirm_is_the_default
  (is (str/includes? (str (refusal #(dn/config-from {:on-click :sign} {}))) ":sign"))
  (is (= :confirm (:on-click (dn/config-from {:store "/tmp/x"} {:actor "seb"})))))

;; ------------------------------------------------------------ end to end

(defn- ctx-with
  "A notifier context over the fake `runner` for `c`, a desktop.edn map."
  [runner c]
  {:cfg (dn/config-from (merge {:store "/tmp/x"} c) {:actor "seb"})
   :runner runner :st (atom {}) :lock (Object.) :shower (atom nil)})

(deftest raising_records_the_id_notify_send_printed
  (let [runner (pfake/runner [[#(= "notify-send" (first %)) {:out "9\n"}]])
        ctx (ctx-with runner {:on-click :sign :sign ["tik-review" "--yes" "{items}"]})]
    (dn/apply-waiting! ctx items)
    (is (= {:shown 9 :seen (mapv :pin items) :pins (mapv :pin items)} @(:st ctx)))
    (testing "an unchanged set starts nothing"
      (dn/apply-waiting! ctx items)
      (is (= 1 (count (pfake/calls runner)))))))

(deftest a_signing_click_runs_the_program_on_the_pins_and_reports
  (let [runner (pfake/runner [[#(= "tik-review" (first %)) {:out "approved change 018f2f6e → reviewed\n"}]
                              [#(= "notify-send" (first %)) {:out "10\n"}]])
        ctx (assoc (ctx-with runner {:on-click :sign :sign ["tik-review" "--yes" "{items}"]})
                   :st (atom (d/raised {} 5 items)))]
    (testing "a line from another notification's notify-send runs nothing"
      (is (nil? (dn/handle-line! ctx 4 "default")))
      (is (empty? (pfake/calls runner))))
    @(dn/handle-line! ctx 5 "default")
    (let [[sign report] (mapv :argv (pfake/calls runner))]
      (is (= (into ["tik-review" "--yes"] (map :pin items)) sign))
      (is (some #(str/includes? % "Signed by click") report))
      (is (some #(str/includes? % "approved change 018f2f6e") report)))
    (testing "the same click again does nothing"
      (is (nil? (dn/handle-line! ctx 5 "default"))))))

(deftest a_confirming_click_starts_the_review_program
  (let [runner (pfake/runner [[#(= "foot" (first %)) {:out ""}]])
        ctx (assoc (ctx-with runner {:confirm ["foot" "--hold" "--" "tik-review" "{items}"]})
                   :st (atom (d/raised {} 5 items)))]
    @(dn/handle-line! ctx 5 "default")
    (is (= [(into ["foot" "--hold" "--" "tik-review"] (map :pin items))]
           (mapv :argv (pfake/calls runner))))))

;; ------------------------------------------------------------ choices

(def ^:private with-choice
  (assoc waiting :choices [{:id "018f2f6e-7c1a-7000-8000-000000000002" :title "abandon or approve"
                            :process "feature" :heads #{"sha256-3"}}]))

(deftest a_ticket_that_needs_a_choice_is_announced_but_never_clicked
  (let [its (d/items with-choice review/pin)
        choice (first (filter :choice? its))]
    (is (= "018f2f6e-7c1a-7000-8000-000000000002@sha256-3" (:pin choice)))
    (is (str/includes? (:line choice) "needs a choice"))
    (testing "the captured pins leave the choice out"
      (let [st (d/raised {} 7 its)]
        (is (not-any? #{(:pin choice)} (:pins st)))
        (is (= {:click (:pins st)} (:effect (d/on-signal st {:signal :action-invoked :id 7 :action "default"}))))
        (is (nil? (:effect (d/on-waiting st its))) "an unchanged set with a choice raises nothing")))
    (testing "the sign label counts only signable items"
      (is (= ["default" "Sign 2 items"] (:actions (d/waiting-notification its "seb" :sign true))))
      (is (= [] (:actions (d/waiting-notification [choice] "seb" :sign true)))))))

(deftest a_choice_pin_is_never_a_one_click_pin
  (is (not (d/valid-pin? "018f2f6e-7c1a-7000-8000-000000000002@sha256-3@abandoned"))))
