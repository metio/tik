;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.imap-test
  "The IMAP client's line-plus-literal protocol, driven against in-memory
  streams — no socket, no server. A scripted server response exercises
  LOGIN/SELECT/SEARCH/FETCH and the {n} literal splicing that carries a
  raw message's exact bytes; the commands the client emits are asserted
  too."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.imap :as imap])
  (:import (java.io ByteArrayInputStream ByteArrayOutputStream)
           (java.nio.charset StandardCharsets)))

(defn- fetch-response
  "A `* n FETCH (UID u BODY[] {len}<msg>)` response with the byte-exact
  literal count, followed by its tagged OK."
  [tag seqn uid ^String msg]
  (let [len (alength (.getBytes msg StandardCharsets/ISO_8859_1))]
    (str "* " seqn " FETCH (UID " uid " BODY[] {" len "}\r\n"
         msg ")\r\n"
         tag " OK FETCH completed\r\n")))

(defn- run
  "Run f against a scripted server: returns [result commands-sent]."
  [server-script f]
  (let [in (ByteArrayInputStream. (.getBytes ^String server-script StandardCharsets/ISO_8859_1))
        out (ByteArrayOutputStream.)
        s (imap/session in out)
        result (f s)]
    [result (String. (.toByteArray out) StandardCharsets/ISO_8859_1)]))

(deftest fetch_since_reads_literals_byte_exact
  (let [msg1 "From: a@b\r\nSubject: one\r\n\r\nbody one"
        msg2 "From: c@d\r\nSubject: two\r\n\r\nbody two with a } brace and {5} decoy"
        script (str "* OK ready\r\n"
                    "a1 OK LOGIN ok\r\n"
                    "a2 OK [READ-WRITE] SELECT ok\r\n"
                    "* SEARCH 1 3\r\n"
                    "a3 OK SEARCH ok\r\n"
                    (fetch-response "a4" 1 1 msg1)
                    (fetch-response "a5" 3 3 msg2))
        [msgs cmds] (run script
                         (fn [s]
                           (imap/login! s "user" "pass")
                           (imap/select! s "INBOX")
                           (imap/fetch-since s "UNSEEN")))]
    (testing "both messages fetched, raw bodies byte-exact"
      (is (= [1 3] (map :uid msgs)))
      (is (= msg1 (:raw (first msgs))))
      (is (= msg2 (:raw (second msgs))) "a } or {5} inside the body is not mistaken for a literal"))
    (testing "the client issued the expected tagged commands"
      (is (str/includes? cmds "a1 LOGIN \"user\" \"pass\"\r\n"))
      (is (str/includes? cmds "a2 SELECT \"INBOX\"\r\n"))
      (is (str/includes? cmds "a3 UID SEARCH UNSEEN\r\n"))
      (is (str/includes? cmds "a4 UID FETCH 1 (BODY.PEEK[])\r\n"))
      (is (str/includes? cmds "a5 UID FETCH 3 (BODY.PEEK[])\r\n")))))

(deftest empty_search_fetches_nothing
  (let [script (str "* OK ready\r\n"
                    "a1 OK LOGIN ok\r\n"
                    "a2 OK SELECT ok\r\n"
                    "* SEARCH\r\n"
                    "a3 OK SEARCH ok\r\n")
        [msgs _] (run script
                      (fn [s]
                        (imap/login! s "u" "p")
                        (imap/select! s "INBOX")
                        (imap/fetch-since s "UNSEEN")))]
    (is (= [] msgs))))

(deftest login_failure_is_a_clean_ex_info
  (let [script (str "* OK ready\r\n"
                    "a1 NO [AUTHENTICATIONFAILED] bad creds\r\n")]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"LOGIN failed"
                          (run script (fn [s] (imap/login! s "u" "wrong")))))))

(deftest select_failure_is_a_clean_ex_info
  (let [script (str "* OK ready\r\n"
                    "a1 OK LOGIN ok\r\n"
                    "a2 NO mailbox not found\r\n")]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"cannot SELECT"
                          (run script (fn [s]
                                        (imap/login! s "u" "p")
                                        (imap/select! s "NoSuch")))))))

(deftest connect_refused_is_a_clean_ex_info
  ;; a mail server that is down is OPERATIONAL, not a bug: the connect must
  ;; fail well (ex-info the dispatch turns into `tik: …`), never a raw
  ;; ConnectException reaching the "bug in tik" handler.
  (let [ss (java.net.ServerSocket. 0)
        port (.getLocalPort ss)]
    (.close ss)                                            ; the port is now closed
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"imap: cannot connect to"
                          (imap/fetch-messages {:host "127.0.0.1" :port port :tls false
                                                :user "u" :password "p"})))))

(deftest idle_returns_the_pushed_exists_count
  (let [script (str "* OK ready\r\n"
                    "+ idling\r\n* 3 EXISTS\r\na1 OK IDLE terminated\r\n")
        [n cmds] (run script imap/idle!)]
    (is (= 3 n) "the new message count the server pushed")
    (is (str/includes? cmds "a1 IDLE\r\n"))
    (is (str/includes? cmds "DONE\r\n") "IDLE is always ended with DONE")))

(deftest idle_returns_nil_when_the_connection_drops
  (let [script "* OK ready\r\n+ idling\r\n"                ; no EXISTS, then EOF
        [n _] (run script imap/idle!)]
    (is (nil? n) "a drop/idle-with-no-activity yields nil (a refresh signal)")))

(deftest watch_sweeps_backlog_then_reads_from_the_uid_cursor_on_each_wake
  ;; one full watch iteration (capped by *watch-cycles*): connect, login,
  ;; SELECT with its UIDNEXT, an empty backlog sweep, IDLE wakes on a push,
  ;; and the next read fetches the UIDs from the cursor on.
  (let [msg "From: alice@x\r\nSubject: new\r\n\r\nhello"
        script (str "* OK ready\r\n"                                   ; greeting
                    "a1 OK LOGIN\r\n"                                   ; login
                    "* 0 EXISTS\r\n* OK [UIDVALIDITY 7] v\r\n* OK [UIDNEXT 9] n\r\na2 OK\r\n"
                    "* SEARCH\r\na3 OK\r\n"                             ; backlog UNSEEN -> empty
                    "+ idling\r\n* 1 EXISTS\r\na4 OK\r\n"               ; idle! wakes
                    "* 1 EXISTS\r\n* OK [UIDVALIDITY 7] v\r\n* OK [UIDNEXT 10] n\r\na5 OK\r\n"
                    "* SEARCH 9\r\na6 OK\r\n"                           ; UID 9:*
                    (fetch-response "a7" 1 9 msg))
        in (ByteArrayInputStream. (.getBytes ^String script StandardCharsets/ISO_8859_1))
        out (ByteArrayOutputStream.)
        got (atom [])]
    (with-redefs [imap/connect (fn [_] {:socket (proxy [java.net.Socket] []
                                                  (setSoTimeout [_] nil)
                                                  (close [] nil))
                                        :session (imap/session in out)})]
      (binding [imap/*watch-cycles* 1]
        (imap/watch {:host "mx" :user "u" :password "p"}
                    (fn [uid raw] (swap! got conj [uid raw])))))
    (is (= [[9 msg]] @got) "the pushed message is fetched from the UID cursor and delivered")
    (let [cmds (String. (.toByteArray out) StandardCharsets/ISO_8859_1)]
      (is (str/includes? cmds "a6 UID SEARCH UID 9:*\r\n"))
      (is (not (str/includes? cmds "LIST")) "a mailbox without patterns never lists folders"))))

;; ------------------------------------------------------------ folder names

(deftest mailbox_names_round_trip_through_modified_utf7
  (doseq [[name wire] [["INBOX" "INBOX"]
                       ["a&b" "a&-b"]
                       ["~peter/mail/台北/日本語" "~peter/mail/&U,BTFw-/&ZeVnLIqe-"]
                       ["Größe" "Gr&APYA3w-e"]
                       ["tab\there" "tab&AAk-here"]]]
    (is (= wire (imap/encode-name name)))
    (is (= name (imap/decode-name wire)))))

(deftest a_name_that_is_not_modified_utf7_does_not_decode
  (doseq [raw ["Gr\u00f6\u00dfe" "a&b" "a&U,BTFw" "a&U-" "a&!!!-" "line\r\nbreak"]]
    (is (nil? (imap/decode-name raw)) raw)))

(deftest quote_name_escapes_and_refuses_what_cannot_be_quoted
  (is (= "\"a \\\"b\\\" \\\\ c\"" (imap/quote-name "a \"b\" \\ c")))
  (is (= "\"tab&AAk-x\"" (imap/quote-name "tab\tx")) "a control character is encoded, never sent raw"))

(deftest list_and_namespace_responses_are_parsed
  (let [script (str "* OK ready\r\n"
                    "* NAMESPACE ((\"\" \"/\")) ((\"Other Users/\" \"/\")) ((\"Shared/\" \"/\" \"X-EXT\" (\"v\")))\r\n"
                    "a1 OK NAMESPACE\r\n"
                    "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n"
                    "* LIST (\\Noselect \\HasChildren) \"/\" suppliers\r\n"
                    "* LIST (\\HasNoChildren) \"/\" {9}\r\nsup/\"a\" b\r\n"
                    "* LIST () NIL \"x\\\\y\"\r\n"
                    "a2 OK LIST\r\n")
        [[ns listing] cmds] (run script (fn [s] [(imap/namespaces s) (imap/list-folders s)]))]
    (is (= {:personal [""] :other ["Other Users/"] :shared ["Shared/"]} ns))
    (is (= [{:raw "INBOX" :flags #{"\\hasnochildren"}}
            {:raw "suppliers" :flags #{"\\noselect" "\\haschildren"}}
            {:raw "sup/\"a\" b" :flags #{"\\hasnochildren"}}
            {:raw "x\\y" :flags #{}}]
           listing))
    (is (str/includes? cmds "a2 LIST \"\" \"*\"\r\n"))))

(deftest a_server_without_namespace_has_only_the_personal_namespace
  (let [[ns _] (run "* OK ready\r\na1 BAD unknown command\r\n" imap/namespaces)]
    (is (= {:personal [""] :other [] :shared []} ns))))

(deftest resolve_folders_keeps_to_the_prefix_and_the_accounts_namespace
  (let [ns {:personal ["INBOX."] :other ["user."] :shared ["shared."]}
        row (fn [raw & flags] {:raw raw :flags (set flags)})
        listing [(row "INBOX") (row "INBOX.suppliers.apple") (row "INBOX.suppliers.b&AOQ-r")
                 (row "INBOX.suppliersX") (row "INBOX.suppliers" "\\noselect")
                 (row "INBOX.suppliers.gone" "\\nonexistent")
                 (row "user.bob.suppliers.x") (row "shared.suppliers.y") (row "orphan.suppliers.z")
                 (row "INBOX.suppliers.bad&-x&Zz")]
        r (imap/resolve-folders ["INBOX" "INBOX.suppliers.*" "user.*" "shared.*"] listing ns)]
    (is (= [{:name "INBOX" :raw "INBOX"}
            {:name "INBOX.suppliers.apple" :raw "INBOX.suppliers.apple"}
            {:name "INBOX.suppliers.bär" :raw "INBOX.suppliers.b&AOQ-r"}]
           (:folders r))
        "explicit first; matches sorted; no Noselect, NonExistent, other user, shared or un-namespaced folder")
    (is (= ["shared.*" "user.*"] (:unmatched r)))
    (is (= ["INBOX.suppliers.bad&-x&Zz"] (:undecodable r)))
    (testing "an explicit name a pattern also matches is read once"
      (is (= ["INBOX.suppliers.apple" "INBOX.suppliers.bär"]
             (map :name (:folders (imap/resolve-folders ["INBOX.suppliers.apple" "INBOX.suppliers.*"] listing ns)))))))
  (testing "an empty personal prefix still loses to a longer shared one"
    (is (imap/personal? {:personal [""] :shared ["Shared/"]} "suppliers/x"))
    (is (not (imap/personal? {:personal [""] :shared ["Shared/"]} "Shared/x")))
    (is (not (imap/personal? {:personal ["INBOX."] :other ["user."]} "elsewhere")) "no namespace claims it")
    (is (imap/personal? {:personal ["INBOX."]} "inbox") "INBOX in any case is the account's own")))

(deftest the_idle_wait_is_shorter_when_several_folders_are_read
  (is (= imap/single-folder-poll-ms (imap/poll-ms {})))
  (is (= imap/single-folder-poll-ms (imap/poll-ms {:folders ["INBOX"]})))
  (is (= imap/several-folders-poll-ms (imap/poll-ms {:folders ["INBOX" "Archive"]})))
  (is (= imap/several-folders-poll-ms (imap/poll-ms {:folders ["suppliers/*"]})))
  (is (= 1000 (imap/poll-ms {:folders ["suppliers/*"] :poll-ms 1000}))))
