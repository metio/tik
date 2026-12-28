;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.board-http-test
  (:require [briko.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [tik.authenticator :as a]
            [tik.composite-key]
            [tik.harness :as h]
            [tik.passkey :as passkey]
            [tik.serve :as serve]
            [tik.store.file :as fstore]
            [tik.cose :as cose]))

(def ^:private port 7777)
(def ^:private origin "http://localhost:7777")

(defn- store!
  "A store whose actors file registers alice and bob with composite keys, and
  which holds one identity-registry ticket. Returns {:root :registry :as},
  :as running tik as an actor with that actor's key."
  []
  (let [root (h/temp-dir! "tik-board-http")
        keys* {"alice" (h/composite-key! "alice") "bob" (h/composite-key! "bob")}]
    (.mkdirs (io/file root "tickets"))
    (io/make-parents (io/file root "processes" "x"))
    (io/copy (io/file (System/getProperty "user.dir") "processes" "identity-registry.edn")
             (io/file root "processes" "identity-registry.edn"))
    (spit (io/file root "actors")
          (str/join (for [[who k] keys*]
                      (str (tik.composite-key/actors-line who ["tik-event"] (:public-key k)) "\n"))))
    (h/signs-no-definitions! root)
    (let [as (fn [who & args]
               (apply h/tik! {:root root :dir root :actor who
                              :env {"NO_COLOR" "1" "TIK_KEY" (:file (keys* who))}}
                      args))
          registry (str/trim (first (str/split-lines (:out (as "alice" "new" "identity-registry" "--title" "registry")))))]
      {:root root :registry registry :as as})))

(defn- bind!
  "Bind credential `cred` to `who` through the CLI."
  [{:keys [as registry]} who cred]
  (as who "passkey" "bind" registry (cose/b64url (:id cred)) (cose/b64url (:cose cred))))

(defn- set-cookies
  "name -> value of the cookies response `r` sets."
  [r]
  (into {} (for [c (let [v (get-in r [:headers "Set-Cookie"])] (if (string? v) [v] v))
                 :let [[k v] (str/split (first (str/split c #";")) #"=" 2)]]
             [k v])))

(defn- client
  "A browser on the board's localhost origin: it keeps its cookies and
  sends the CSRF token on every POST. Returns (fn [method uri & [body
  headers]] response)."
  [handler]
  (let [jar (atom {})]
    (fn [method uri & [body headers]]
      (let [[path qs] (str/split uri #"\?" 2)
            cookie (str/join "; " (for [[k v] @jar] (str k "=" v)))
            r (handler {:request-method method :uri path :query-string qs
                        :body (when body (if (string? body) body (json/write-string body)))
                        :headers (merge {"host" "localhost:7777" "cookie" cookie}
                                        (when (= :post method)
                                          {"origin" origin "sec-fetch-site" "same-origin"
                                           "x-tik-csrf" (get @jar "tik_csrf")})
                                        headers)})]
        (swap! jar #(reduce-kv (fn [m k v] (if (str/blank? v) (dissoc m k) (assoc m k v)))
                               % (set-cookies r)))
        r))))

(defn- body-json
  "The JSON body of response `r`."
  [r]
  (json/parse-string (:body r)))

(defn- sign-in
  "Run the sign-in ceremony with `cred` through browser `b`; `opts` go to
  the authenticator. Returns [the response, the answer sent]."
  [b cred & [opts]]
  (let [c (get (body-json (b :post "/login/options")) "challenge")
        answer (a/assertion cred c (merge {:origin origin} opts))]
    [(b :post "/login" answer) answer]))

(deftest a-bound-passkey-signs-in-as-its-actor-and-sees-its-own-work
  (let [{:keys [root] :as st} (store!)
        cred (a/credential :es256)]
    (bind! st "alice" cred)
    (h/with-cli-root root
      (fn []
        (let [handler (serve/request-handler {:host "127.0.0.1" :port port :board? true})
              b (client handler)]
          (is (= 200 (:status (b :get "/login"))))
          (testing "without a session there is no work of one's own"
            (is (= 401 (:status (b :get "/inbox.edn?who=me")))))
          (let [[r answer] (sign-in b cred {:count 5})]
            (is (= 200 (:status r)) (:body r))
            (is (= {"actor" "alice"} (body-json r)))
            (let [v (edn/read-string (:body (b :get "/inbox.edn")))]
              (is (= "alice" (:actor v)))
              (is (= {:kind :me} (:selection v)) "a session lands on its own work"))
            (testing "an answer is accepted once"
              (is (= 400 (:status (b :post "/login" answer))))))
          (testing "a counter that goes backwards reads as a cloned key"
            (is (= 403 (:status (first (sign-in b cred {:count 5})))))
            (is (= 200 (:status (first (sign-in b cred {:count 6}))))))
          (testing "signing out ends the session"
            (let [csrf (second (re-find #"name=\"csrf\" value=\"([^\"]+)\"" (:body (b :get "/"))))
                  r (b :post "/logout" (str "csrf=" csrf) {"x-tik-csrf" nil "content-type" "application/x-www-form-urlencoded"})]
              (is (= 303 (:status r)))
              (is (= 401 (:status (b :get "/inbox.edn?who=me")))))))))))

(deftest only-a-binding-signed-by-its-own-actor-counts
  (let [{:keys [root registry as] :as st} (store!)
        unbound (a/credential)
        revoked (a/credential)
        shared (a/credential)]
    (bind! st "alice" revoked)
    (as "alice" "passkey" "revoke" registry (cose/b64url (:id revoked)))
    (bind! st "alice" shared)
    (bind! st "bob" shared)
    (h/with-cli-root root
      (fn []
        (let [b (client (serve/request-handler {:host "127.0.0.1" :port port :board? true}))]
          (b :get "/login")
          (doseq [[what cred] [["an unbound key" unbound] ["a revoked key" revoked] ["a key two actors bind" shared]]]
            (is (= 403 (:status (first (sign-in b cred)))) what)))
        (is (empty? (passkey/trusted (fstore/file-store (str root)) (str root))))))))

(deftest a-registration-hands-back-the-command-that-binds-it
  (let [{:keys [root registry]} (store!)
        cred (a/credential)]
    (h/with-cli-root root
      (fn []
        (let [b (client (serve/request-handler {:host "127.0.0.1" :port port :board? true}))
              _ (b :get "/passkey")
              o (body-json (b :post "/passkey/options"))
              r (b :post "/passkey/register" (a/registration cred (get o "challenge") {:origin origin}))]
          (is (= "localhost" (get o "rpId")))
          (is (= 200 (:status r)) (:body r))
          (is (= (str "tik passkey bind " (subs registry 0 8) " " (cose/b64url (:id cred)) " " (cose/b64url (:cose cred)))
                 (get (body-json r) "command")))
          (testing "nothing is stored: the key signs nobody in until it is bound"
            (is (= 403 (:status (first (sign-in b cred)))))))))))

(deftest every-post-needs-the-localhost-origin-and-the-token
  (let [{:keys [root]} (store!)]
    (h/with-cli-root root
      (fn []
        (let [handler (serve/request-handler {:host "127.0.0.1" :port port :board? true})
              b (client handler)
              _ (b :get "/login")
              status #(:status (b :post "/login/options" nil %))]
          (is (= 200 (status {})))
          (is (= 403 (status {"origin" nil})) "no origin")
          (is (= 403 (status {"origin" "http://127.0.0.1:7777"})) "the address, not the name")
          (is (= 403 (status {"origin" "https://evil.example"})))
          (is (= 403 (status {"sec-fetch-site" "same-site"})))
          (is (= 403 (status {"sec-fetch-site" nil})))
          (is (= 403 (status {"x-tik-csrf" nil})))
          (is (= 403 (status {"x-tik-csrf" "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})))
          (is (= 421 (:status (handler {:request-method :get :uri "/" :headers {"host" "rebound.example:7777"}})))
              "a rebinding page's Host is refused before any route"))))))

(deftest every-response-forbids-inline-script-and-framing
  (let [{:keys [root]} (store!)]
    (h/with-cli-root root
      (fn []
        (let [b (client (serve/request-handler {:host "127.0.0.1" :port port :board? true}))]
          (doseq [uri ["/" "/inbox.json" "/login" "/board.css" "/board.js"]
                  :let [r (b :get uri)
                        csp (get-in r [:headers "Content-Security-Policy"])]]
            (is (= 200 (:status r)) uri)
            (is (str/includes? csp "script-src 'self'") uri)
            (is (str/includes? csp "frame-ancestors 'none'") uri)
            (is (not (str/includes? csp "unsafe")) uri)
            (is (= "nosniff" (get-in r [:headers "X-Content-Type-Options"]))))
          (let [csp (get-in (b :get "/board") [:headers "Content-Security-Policy"])]
            (is (not (str/includes? csp "script-src")) "the full board runs no script")
            (is (str/includes? csp "frame-ancestors 'none'")))
          (testing "the session and CSRF cookies are HttpOnly and SameSite=Strict"
            (let [r ((serve/request-handler {:host "127.0.0.1" :port port :board? true})
                     {:request-method :get :uri "/" :headers {"host" "localhost:7777"}})
                  c (first (get-in r [:headers "Set-Cookie"]))]
              (is (re-find #"^tik_csrf=[A-Za-z0-9_-]{43}; Path=/; HttpOnly; SameSite=Strict$" c)))))))))

(deftest a-board-off-loopback-offers-no-sign-in
  (let [{:keys [root]} (store!)]
    (h/with-cli-root root
      (fn []
        (let [handler (serve/request-handler {:host "0.0.0.0" :port port :board? true})]
          (doseq [uri ["/login" "/passkey" "/board.js"]]
            (is (= 404 (:status (handler {:request-method :get :uri uri :headers {"host" "tik.example.org"}}))) uri))
          (is (= 404 (:status (handler {:request-method :post :uri "/login/options"
                                        :headers {"host" "tik.example.org" "origin" "http://tik.example.org"}})))))))))

(deftest a-login-page-reached-by-address-sends-the-reader-to-localhost
  (let [{:keys [root]} (store!)]
    (h/with-cli-root root
      (fn []
        (let [r ((serve/request-handler {:host "127.0.0.1" :port port :board? true})
                 {:request-method :get :uri "/login" :headers {"host" "127.0.0.1:7777"}})]
          (is (str/includes? (:body r) "href=\"http://localhost:7777/login\""))
          (is (not (str/includes? (:body r) "id=\"sign-in\""))))))))

(deftest the-explain-page-and-unknown-routes
  (let [{:keys [root registry]} (store!)]
    (h/with-cli-root root
      (fn []
        (let [handler (serve/request-handler {:host "127.0.0.1" :port port :board? true})
              get* #(handler {:request-method :get :uri % :headers {"host" "localhost:7777"}})]
          (let [r (get* (str "/explain/" registry))]
            (is (= 200 (:status r)))
            (is (str/includes? (:body r) "href=\"../board.css\""))
            (is (str/includes? (:body r) "<h1>registry</h1>")))
          (is (= 404 (:status (get* "/explain/ffffffff"))))
          (is (= 200 (:status (get* "/tickets.edn"))) "the data contract stays")
          (is (= 404 (:status (get* "/nope")))))))))

(deftest a-store-below-a-multi-store-backend-scopes-its-cookies
  (is (= {:status 308 :headers {"Location" "/s/alpha/"} :body ""}
         ((serve/store-router {:host "127.0.0.1" :port port :stores {"alpha" {:ctx nil :board? true}}})
          {:request-method :get :uri "/s/alpha" :headers {"host" "localhost:7777"}}))))
