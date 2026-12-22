;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.board-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.board :as board]
            [tik.next :as next-lens]))

(def ^:private t1 #uuid "018f2f6e-7c1a-7000-8000-000000000201")
(def ^:private t2 #uuid "018f2f6e-7c1a-7000-8000-000000000202")

(def ^:private register
  {:maintainer {:members ["seb"]} :handlers {:members ["claude" "seb"]}})

(def ^:private per-ticket
  [{:ticket t1 :title "<script>alert(1)</script> & co" :roles register :current #{:scoped} :stale-ms (* 3 86400000)
    :actions [{:ticket t1 :stage :approved :action [:set [:approval]] :who #{"seb"} :role :maintainer
               :hint "kb/runbooks/approve.md"}
              {:ticket t1 :stage :described :action [:set [:intent]] :who :anyone}]}
   {:ticket t2 :title "waits" :roles register :current #{:open} :blocked-by [t1 "github:metio/tik#1"]
    :actions [{:ticket t2 :stage :handled :action [:set [:handling]] :who #{"claude" "seb"} :role :handlers}]}])

(defn- view
  "The view of `params` for `actor`."
  [params actor & {:keys [mine?]}]
  (let [index (next-lens/role-index per-ticket)]
    (board/view {:per-ticket per-ticket :actor actor :mine? mine? :settled 3 :at "2026-12-02T00:00:00Z"}
                (board/selection params index actor))))

(deftest a-selection-names-only-roles-the-store-has
  (let [index (next-lens/role-index per-ticket)]
    (is (= {:kind :role :role :maintainer} (board/selection {"role" "maintainer"} index nil)))
    (is (= {:kind :unknown-role :name "root"} (board/selection {"role" "root"} index nil)))
    (is (= {:kind :sign-in} (board/selection {"who" "me"} index nil)) "me needs a session")
    (is (= {:kind :me} (board/selection {} index "seb")) "a session lands on its own work")
    (is (= {:kind :all} (board/selection {} index nil)))
    (is (= {:kind :all} (board/selection {"who" "all"} index "seb")))
    (is (= {:kind :anyone} (board/selection {"who" "anyone"} index nil)))))

(deftest the-status-says-what-the-view-could-not-show
  (is (= 200 (board/status (view {} nil))))
  (is (= 404 (board/status (view {"role" "nope"} nil))))
  (is (= 401 (board/status (view {"who" "me"} nil))))
  (is (= 200 (board/status (view {"who" "me"} "seb")))))

(deftest the-view-counts-and-lists-the-same-work
  (let [v (view {} "seb")]
    (is (= {:all 1 :anyone 1 :me 1} (:counts v)) "t2 is blocked, so it is no open work")
    (is (= [t1] (map :ticket (:tickets v))))
    (is (= [t2] (map :ticket (:blocked v))))
    (is (= [:scoped] (:current (first (:tickets v)))))
    (is (= [{:role :handlers :members ["claude" "seb"] :tickets 0 :blocked 1}
            {:role :maintainer :members ["seb"] :tickets 1 :blocked 0}]
           (:roles v))))
  (testing "a role's view holds only that role's actions"
    (is (= [[:set [:approval]]] (map :action (:actions (first (:tickets (view {"role" "maintainer"} nil)))))))))

(deftest the-roles-column-can-list-only-the-actors-roles
  (is (= [:handlers :maintainer] (map :role (:roles (view {} "claude")))))
  (is (= [:handlers] (map :role (:roles (view {} "claude" :mine? true)))))
  (is (= [:handlers :maintainer] (map :role (:roles (view {} nil :mine? true)))) "without a session nothing is yours"))

(defn- page
  "The inbox page of `params` for `actor`."
  [params actor]
  (board/inbox-html (view params actor) {:store "metio" :csrf "tok" :login? true}))

(deftest the-page-escapes-every-title-and-runs-no-inline-code
  (let [html (page {} nil)]
    (is (str/includes? html "&lt;script&gt;alert(1)&lt;/script&gt; &amp; co"))
    (is (not (str/includes? html "<script>alert")))
    (is (not (re-find #"<script(?![^>]*\bsrc=)" html)) "no inline script")
    (is (not (re-find #"<style|\sstyle=|\son[a-z]+=" html)) "no inline style or handler")
    (is (not (re-find #"(?:href|src)=\"(?:https?:)?//" html)) "nothing from elsewhere")))

(deftest the-page-links-each-ticket-to-its-explanation-and-its-data
  (let [html (page {"role" "maintainer"} nil)]
    (is (str/includes? html (str "href=\"explain/" t1 "\"")))
    (is (str/includes? html "href=\"inbox.edn?role=maintainer\""))
    (is (str/includes? html "href=\"inbox.json?role=maintainer\""))
    (is (str/includes? html "aria-current=\"page\""))
    (is (str/includes? html "for approved"))
    (is (str/includes? html "kb/runbooks/approve.md")))
  (let [html (page {} nil)]
    (is (str/includes? html "Blocked on another ticket"))
    (is (str/includes? html (str "href=\"explain/" t1 "\"")) "an upstream ticket links to its explanation")
    (is (str/includes? html "<code>github:metio/tik#1</code>") "a foreign upstream is named, not linked")
    (is (str/includes? html "quiet for 3 days"))
    (is (str/includes? html "3 settled tickets are not shown"))))

(deftest a-signed-in-page-offers-sign-out-with-the-token
  (let [html (page {} "seb")]
    (is (str/includes? html "Signed in as <strong>seb</strong>"))
    (is (str/includes? html "<input type=\"hidden\" name=\"csrf\" value=\"tok\">"))
    (is (str/includes? html "Your work"))))

(deftest query-params-keep-the-first-value-and-skip-what-does-not-decode
  (is (= {"role" "a b" "who" "me"} (board/query-params "role=a+b&who=me&role=c")))
  (is (= {"x" ""} (board/query-params "x")))
  (is (= {} (board/query-params "%zz=1")))
  (is (= {} (board/query-params nil))))

(deftest a-blocked-tickets-exit-shows-as-held-work
  (let [exit (update per-ticket 1 assoc :stale-ms 0 :actions
                     [{:ticket t2 :stage :abandoned :action [:set [:abandoned :reason]]
                       :who :anyone :settles? true}])
        index (next-lens/role-index exit)
        v (board/view {:per-ticket exit :actor "seb" :settled 0 :at "2026-12-02T00:00:00Z"}
                      (board/selection {} index "seb"))
        html (board/inbox-html v {:store "metio" :csrf "tok" :login? true})]
    (is (= [t1 t2] (map :ticket (:tickets v))))
    (is (empty? (:blocked v)))
    (is (str/includes? html "class=\"ticket held\""))))
