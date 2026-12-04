;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.fake-imap
  "A loopback IMAP server for tests: folders per user, the commands the
  bridge sends (LOGIN, NAMESPACE, LIST, SELECT, UID SEARCH, UID FETCH,
  FETCH, IDLE, DONE, LOGOUT) and nothing else. Folder names are kept as
  they go over the wire, in modified UTF-7; LIST sends a name holding a
  `\"` as a literal, so the client's literal path is exercised. IDLE
  pushes `* n EXISTS` the moment a test delivers a message to the
  selected folder, so a watch is tested on the real push path. Plaintext
  by default; give `:ssl-context` to speak implicit TLS."
  (:require [clojure.string :as str])
  (:import (java.io BufferedReader InputStreamReader OutputStream)
           (java.net InetAddress ServerSocket Socket)
           (java.nio.charset StandardCharsets)
           (javax.net.ssl SSLContext)))

(defn- send! [^OutputStream out & lines]
  (locking out
    (doseq [l lines] (.write out (.getBytes (str l "\r\n") StandardCharsets/ISO_8859_1)))
    (.flush out)))

(defn- literal [n uid ^String raw]
  [(str "* " n " FETCH (UID " uid " BODY[] {" (count (.getBytes raw StandardCharsets/ISO_8859_1)) "}")
   (str raw ")")])

(defn- astring
  "The first argument of a command: a quoted string, unescaped, or an atom."
  [s]
  (let [^String s (str/triml (str s))]
    (if (str/starts-with? s "\"")
      (loop [i 1 acc (StringBuilder.)]
        (when (< i (count s))
          (let [c (.charAt s i)]
            (cond
              (= c \") (str acc)
              (= c \\) (recur (+ i 2) (.append acc (.charAt s (inc i))))
              :else (recur (inc i) (.append acc c))))))
      (first (str/split s #" ")))))

(defn- quote-wire [s]
  (str "\"" (-> s (str/replace "\\" "\\\\") (str/replace "\"" "\\\"")) "\""))

(defn- search-uids
  "The UIDs a UID SEARCH answers: every one, or for `UID n:*` those from
  n on, and the last message when none is (RFC 3501: `*` names it)."
  [uids args]
  (if (= "UID" (some-> (first args) str/upper-case))
    (let [from (parse-long (first (str/split (second args) #":")))
          hits (filter #(>= (long %) from) uids)]
      (if (seq hits) hits (take-last 1 uids)))
    uids))

(defn- session [{:keys [users boxes extra namespace log]} ^Socket sock]
  (with-open [sock sock]
    (let [in (BufferedReader. (InputStreamReader. (.getInputStream sock) StandardCharsets/ISO_8859_1))
          out (.getOutputStream sock)
          user (atom nil)
          selected (atom nil)]
      (send! out "* OK fake IMAP ready")
      (loop []
        (when-let [line (.readLine in)]
          (let [[tag verb rest-line] (str/split line #" " 3)
                more (if rest-line (str/split rest-line #" ") [])
                verb (str/upper-case (str verb))
                box #(get-in @boxes [@user @selected] [])]
            (swap! log conj (if (= "LOGIN" verb) "LOGIN <credentials>" (str/join " " (cons verb more))))
            (case verb
              "LOGIN" (let [[u p] (map #(str/replace % "\"" "") more)]
                        (if (= p (get users u))
                          (do (reset! user u) (send! out (str tag " OK LOGIN completed")))
                          (send! out (str tag " NO LOGIN failed"))))
              "NAMESPACE" (send! out (str "* NAMESPACE " (or namespace "((\"\" \"/\")) NIL NIL"))
                                 (str tag " OK NAMESPACE completed"))
              "LIST" (let [rows (concat (for [f (sort (keys (get @boxes @user {})))] ["(\\HasNoChildren)" f])
                                        (get extra @user))]
                       (doseq [[flags f] rows]
                         (if (str/includes? f "\"")
                           (send! out (str "* LIST " flags " \"/\" {" (count f) "}") f)
                           (send! out (str "* LIST " flags " \"/\" " (quote-wire f)))))
                       (send! out (str tag " OK LIST completed")))
              "SELECT" (let [f (astring rest-line)]
                         (if (and @user (contains? (get @boxes @user {}) f))
                           (do (reset! selected f)
                               (send! out (str "* " (count (box)) " EXISTS")
                                      "* OK [UIDVALIDITY 1] UIDs valid"
                                      (str "* OK [UIDNEXT " (inc (long (or (some-> (box) last :uid) 0))) "] next")
                                      (str tag " OK [READ-WRITE] SELECT completed")))
                           (send! out (str tag " NO no such mailbox"))))
              "UID" (let [[sub & args] more]
                      (case (str/upper-case sub)
                        "SEARCH" (send! out (str "* SEARCH " (str/join " " (search-uids (map :uid (box)) args)))
                                        (str tag " OK SEARCH completed"))
                        "FETCH" (let [uid (parse-long (first args))
                                      [n m] (first (keep-indexed #(when (= uid (:uid %2)) [(inc %1) %2]) (box)))]
                                  (apply send! out (concat (when m (literal n uid (:raw m)))
                                                           [(str tag " OK FETCH completed")])))))
              "FETCH" (let [[lo hi] (map parse-long (str/split (first more) #":"))
                            ms (subvec (box) (dec lo) (min hi (count (box))))]
                        (apply send! out (concat (mapcat (fn [i m] (literal (+ lo i) (:uid m) (:raw m)))
                                                         (range) ms)
                                                 [(str tag " OK FETCH completed")])))
              "IDLE" (let [seen (count (box))
                           watcher (str (gensym "idle"))
                           folder @selected]
                       (add-watch boxes watcher
                                  (fn [_ _ old new]
                                    (let [n (count (get-in new [@user folder] []))]
                                      (when (> n (count (get-in old [@user folder] [])))
                                        (try (send! out (str "* " n " EXISTS")) (catch Exception _ nil))))))
                       (send! out "+ idling")
                       (swap! log conj (str "IDLE " @user " " folder))
                       (let [n (count (box))]
                         (when (> n seen) (send! out (str "* " n " EXISTS"))))
                       (let [done (.readLine in)]
                         (remove-watch boxes watcher)
                         (swap! log conj (str done))
                         (send! out (str tag " OK IDLE terminated"))))
              "LOGOUT" (send! out "* BYE" (str tag " OK LOGOUT completed"))
              (send! out (str tag " BAD unknown command")))
            (when-not (= "LOGOUT" verb) (recur))))))))

(defn start!
  "Start the server: {:users {user password}}, optional :ssl-context,
  :namespace (the NAMESPACE response after `* NAMESPACE `) and :extra
  {user [[flags wire-name] …]}, LIST rows beyond the user's own folders,
  such as other users' or shared folders, that hold no mail here.
  Returns {:port :deliver! (fn [user raw]) :deliver-to! (fn [user folder
  raw]) :create-folder! (fn [user folder]) :log atom :stop! (fn [])}, a
  folder named as it goes over the wire."
  [{:keys [users ^SSLContext ssl-context namespace extra]}]
  (let [loopback (InetAddress/getLoopbackAddress)
        ^ServerSocket ss (if ssl-context
                           (.createServerSocket (.getServerSocketFactory ssl-context) 0 50 loopback)
                           (ServerSocket. 0 50 loopback))
        boxes (atom (into {} (for [u (keys users)] [u {"INBOX" []}])))
        state {:users users :boxes boxes :log (atom []) :namespace namespace :extra extra}
        uid (atom 0)
        deliver-to! (fn [user folder raw]
                      (swap! boxes update-in [user folder] (fnil conj []) {:uid (swap! uid inc) :raw raw}))]
    (future
      (try
        (loop []
          (let [s (.accept ss)]
            (future (try (session state s) (catch Exception _ nil))))
          (recur))
        (catch Exception _ nil)))
    {:port (.getLocalPort ss)
     :log (:log state)
     :deliver! (fn [user raw] (deliver-to! user "INBOX" raw))
     :deliver-to! deliver-to!
     :create-folder! (fn [user folder] (swap! boxes update-in [user folder] #(or % [])))
     :stop! (fn [] (.close ss))}))
