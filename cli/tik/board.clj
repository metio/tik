;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.board
  "The board as a per-role inbox (ADR 0047): a narrow column of roles,
  each with the number of tickets holding work it can do now, and a main
  column with those tickets, their derived stage and the actions. The
  data comes from tik.next/work and tik.next/role-index over the same
  per-ticket contributions `tik next` reads (tik.inspect/inbox-tickets),
  so the board and the inbox cannot list different work.

  `view` turns that input and a selection into plain data, which the
  board renders as HTML here and serve answers as EDN or JSON; nothing in
  the view depends on who asks except :me, which only a passkey session
  can select."
  (:require [clojure.string :as str]
            [tik.next :as next-lens]
            [tik.query :refer [html-escape]]
            [tik.render :refer [sid]])
  (:import (java.net URLDecoder URLEncoder)))

(defn query-params
  "The first value of each parameter of the query string `qs`, as a map
  of strings. A parameter that does not decode is left out."
  [qs]
  (reduce (fn [m pair]
            (let [[k v] (str/split pair #"=" 2)
                  dec #(try (URLDecoder/decode (str %) "UTF-8") (catch Exception _ nil))
                  k (dec k)
                  v (dec (or v ""))]
              (if (and k v (not (contains? m k))) (assoc m k v) m)))
          {}
          (remove str/blank? (str/split (str qs) #"&"))))

(defn role-name
  "A role keyword as the board names it: without the colon."
  [role]
  (subs (str role) 1))

(defn selection
  "What the query `params` select, given the roles of `index` and the
  session's `actor` (nil without one): {:kind :all}, {:kind :anyone},
  {:kind :me}, {:kind :role :role kw}, or {:kind :unknown-role :name s}
  and {:kind :sign-in} for a role no live ticket derives under and for
  :me without a session. A role parameter names a role by `role-name`;
  it is only ever compared with the roles the store has, never read."
  [params index actor]
  (let [r (get params "role")
        who (get params "who")]
    (cond
      (some? r) (if-let [role (first (filter #(= r (role-name %)) (keys index)))]
                  {:kind :role :role role}
                  {:kind :unknown-role :name r})
      (= who "anyone") {:kind :anyone}
      (= who "me") (if actor {:kind :me} {:kind :sign-in})
      (= who "all") {:kind :all}
      actor {:kind :me}
      :else {:kind :all})))

(defn- who-of
  "The tik.next/work selection of `sel` for the session's `actor`."
  [sel actor]
  (case (:kind sel)
    :role {:role (:role sel)}
    :anyone {:unrestricted? true}
    :me {:actor actor}
    {}))

(defn- ticket-view
  "One ticket of the view: what a reader needs, in plain data."
  [{:keys [ticket title current actions stale-ms blocked-by]}]
  (cond-> {:ticket ticket
           :title title
           :current (vec (sort-by str current))
           :stale-ms (or stale-ms 0)
           ;; sort-by is stable, so each tier keeps the order of
           ;; contributions
           :actions (vec (for [a (sort-by (juxt (comp boolean :escape?)
                                                (comp boolean :revises)
                                                (comp boolean :overwrites))
                                          actions)]
                           (cond-> (select-keys a [:action :stage :role :hint])
                             (:overwrites a) (assoc :overwrites? true)
                             (:revises a) (assoc :revises? true))))}
    (seq blocked-by) (assoc :blocked-by (vec blocked-by))))

(defn view
  "The board's data for selection `sel`: the roles with their counts, the
  tickets with work for the selection and the blocked ones, quietest
  first. `per-ticket` is tik.inspect/inbox-tickets' list, `actor` the
  session's actor or nil, `mine?` whether the roles column lists only the
  roles the register gives that actor, `settled` the count of settled
  tickets skipped, `at` the instant of the derivation, and `index`, when
  given, the tik.next/role-index of `per-ticket` already computed."
  [{:keys [per-ticket actor mine? settled at index]} sel]
  (let [index (or index (next-lens/role-index per-ticket))
        count-of #(count (:tickets (next-lens/work per-ticket %)))
        listed? (if (and actor mine?)
                  #(contains? (set %) actor)
                  (constantly true))
        selected (when (#{:all :anyone :me :role} (:kind sel))
                   (next-lens/work per-ticket (who-of sel actor)))
        order #(sort-by (juxt (comp - :stale-ms) (comp str :ticket)) %)]
    {:at at
     :actor actor
     :selection sel
     :mine? (boolean (and actor mine?))
     :counts (cond-> {:all (count-of {})
                      :anyone (count-of {:unrestricted? true})}
               actor (assoc :me (count-of {:actor actor})))
     :roles (vec (for [[role {:keys [members tickets blocked]}] index
                       :when (listed? members)]
                   {:role role :members (vec (sort members)) :tickets tickets :blocked blocked}))
     :tickets (mapv ticket-view (order (:tickets selected)))
     :blocked (mapv ticket-view (order (:blocked selected)))
     :waiting (count (mapcat :waiting (remove #(or (:settled? %) (seq (:blocked-by %))) per-ticket)))
     :settled (or settled 0)}))

(defn status
  "The HTTP status the view answers with: 404 for a role the store does
  not have, 401 for :me without a session, else 200."
  [v]
  (case (:kind (:selection v)) :unknown-role 404 :sign-in 401 200))

;; ------------------------------------------------------------------ HTML

(def css
  "The board's stylesheet, served as /board.css so the page needs no
  inline style and its policy can forbid every inline source. Only fonts
  the reader already has: nothing is fetched."
  (str/join
   "\n"
   [":root{color-scheme:light dark;--paper:#f5f6f3;--sheet:#fbfcfa;--ink:#1c2320;--quiet:#5d6964;--rule:#d8dcd7;--live:#1f6f5c;--held:#94640a;--focus:#2f55c9;--pick:#e6ece8}"
    "@media(prefers-color-scheme:dark){:root{--paper:#131816;--sheet:#19201d;--ink:#e3e8e5;--quiet:#9aa7a1;--rule:#2c3632;--live:#6cc6ac;--held:#e0b44c;--focus:#93adff;--pick:#1f2a26}}"
    "*{box-sizing:border-box}"
    "html{-webkit-text-size-adjust:100%}"
    "body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}"
    "a{color:inherit;text-underline-offset:.18em}"
    ":focus-visible{outline:3px solid var(--focus);outline-offset:2px}"
    ".skip{position:absolute;left:-999px;top:0}.skip:focus{left:1rem;top:.5rem;background:var(--sheet);padding:.4rem .8rem;z-index:2}"
    ".bar{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:baseline;justify-content:space-between;padding:.8rem clamp(1rem,3vw,2rem);border-bottom:1px solid var(--rule)}"
    ".brand{font-family:Charter,'Bitstream Charter','Iowan Old Style','Source Serif Pro',Georgia,serif;font-weight:700;font-size:1.15rem}.brand span{color:var(--quiet);font-weight:400}"
    ".who{color:var(--quiet);font-size:.92rem;display:flex;gap:.75rem;align-items:baseline;flex-wrap:wrap}"
    ".who strong{color:var(--ink)}.who form{display:inline;margin:0}"
    "button,.button{font:inherit;font-size:.92rem;color:inherit;background:transparent;border:1px solid var(--quiet);border-radius:3px;padding:.3rem .75rem;cursor:pointer;text-decoration:none;display:inline-block}"
    "button.primary{background:var(--ink);border-color:var(--ink);color:var(--paper);padding:.55rem 1.1rem;font-weight:600}"
    ".layout{display:grid;grid-template-columns:minmax(12rem,15rem) minmax(0,1fr);gap:clamp(1.25rem,4vw,3.5rem);padding:clamp(1rem,3vw,2rem);max-width:76rem}"
    ".layout.single{grid-template-columns:minmax(0,1fr)}"
    "@media(max-width:46rem){.layout{grid-template-columns:1fr}}"
    "nav h2{font-size:.9rem;margin:1.6rem 0 .3rem;color:var(--quiet);font-weight:600}nav h2:first-child{margin-top:0}"
    "nav ul{list-style:none;margin:0;padding:0}"
    "nav li a{display:grid;grid-template-columns:1fr auto;gap:0 .75rem;align-items:baseline;padding:.3rem .6rem .3rem .75rem;text-decoration:none;border-left:3px solid transparent}"
    "nav li a:hover{background:var(--pick)}"
    "nav li a[aria-current=page]{border-left-color:var(--ink);background:var(--pick);font-weight:600}"
    "nav .n{font-family:Charter,'Bitstream Charter','Iowan Old Style',Georgia,serif;font-variant-numeric:tabular-nums lining-nums;font-size:1.35rem;line-height:1.2;font-weight:700;color:var(--live)}"
    "nav .zero .n,nav .zero .name{color:var(--quiet);font-weight:400}"
    "nav .members{grid-column:1/-1;font-size:.8rem;color:var(--quiet);font-weight:400}"
    "nav .switch{display:flex;gap:0;margin:0 0 .5rem}"
    "nav .switch a{padding:.15rem .7rem;border:1px solid var(--quiet);text-decoration:none;font-size:.85rem}"
    "nav .switch a+a{border-left:0}"
    "nav .switch a[aria-current=true]{background:var(--ink);color:var(--paper);border-color:var(--ink)}"
    "@media(max-width:46rem){nav ul.roles{display:flex;flex-wrap:wrap;gap:.25rem}nav ul.roles .members{display:none}nav li a{border-left:0;border-bottom:3px solid transparent}nav li a[aria-current=page]{border-bottom-color:var(--ink)}}"
    "main{min-width:0;max-width:50rem}"
    "h1{font-family:Charter,'Bitstream Charter','Iowan Old Style','Source Serif Pro',Georgia,serif;font-size:clamp(1.7rem,3.6vw,2.4rem);line-height:1.15;font-weight:700;margin:0 0 .4rem}"
    ".lede{color:var(--quiet);margin:0 0 1.75rem;max-width:38rem}"
    "ol.tickets{list-style:none;margin:0;padding:0;border-top:2px solid var(--ink)}"
    ".ticket{padding:1rem 0 1.1rem;border-bottom:1px solid var(--rule)}"
    ".ticket h3{font-family:Charter,'Bitstream Charter','Iowan Old Style','Source Serif Pro',Georgia,serif;font-size:1.15rem;line-height:1.3;font-weight:600;margin:0 0 .25rem;max-width:42rem}"
    ".ticket h3 a{text-decoration:none}.ticket h3 a:hover{text-decoration:underline}"
    ".meta{display:flex;flex-wrap:wrap;gap:.2rem 1rem;color:var(--quiet);font-size:.85rem;margin:0 0 .6rem}"
    ".stage{color:var(--live);font-weight:600}.held .stage{color:var(--held)}"
    "code,.id,pre{font-family:ui-monospace,'SFMono-Regular','Cascadia Mono','DejaVu Sans Mono',Menlo,monospace}"
    ".id{font-size:.82rem}"
    "ul.actions{list-style:none;margin:0;padding:0 0 0 .9rem;border-left:2px solid var(--live);display:grid;gap:.35rem}"
    ".held ul.actions{border-left-color:var(--held)}"
    "ul.actions li{display:flex;flex-wrap:wrap;gap:.1rem .8rem;align-items:baseline}"
    "ul.actions code{font-size:.92rem;font-weight:600;overflow-wrap:anywhere}"
    ".unlocks{font-size:.88rem;color:var(--quiet)}.role{font-size:.8rem;color:var(--quiet);border-bottom:1px dotted var(--quiet)}"
    ".hint{flex-basis:100%;font-size:.8rem;color:var(--quiet)}"
    ".warn{color:var(--held);font-size:.86rem}"
    ".empty{border-top:2px solid var(--ink);padding:1.2rem 0;color:var(--quiet)}"
    "section.blocked{margin-top:2.5rem}section.blocked h2{font-family:Charter,'Bitstream Charter','Iowan Old Style',Georgia,serif;font-size:1.25rem;margin:0 0 .3rem}"
    "section.blocked ol.tickets{border-top-color:var(--held)}"
    "footer{margin-top:3rem;color:var(--quiet);font-size:.85rem;border-top:1px solid var(--rule);padding-top:.8rem}"
    "footer p{margin:.2rem 0}"
    ".panel{max-width:34rem}"
    ".panel label{display:block;font-weight:600;margin:.8rem 0 .3rem}.panel input{font:inherit;padding:.45rem .6rem;width:100%;border:1px solid var(--quiet);border-radius:3px;background:var(--sheet);color:var(--ink)}"
    "pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--sheet);border:1px solid var(--rule);padding:.8rem;font-size:.85rem;line-height:1.45}"
    "[role=status]:empty{display:none}[role=status]{margin-top:1rem;font-weight:600}"
    "@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}"]))

(def js
  "The passkey ceremonies, served as /board.js. The only script the
  board loads, and only on the sign-in and passkey pages: the read-only
  views need none."
  (str/join
   "\n"
   ["'use strict';"
    "const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');"
    "const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));"
    "const csrf = document.querySelector('meta[name=tik-csrf]').content;"
    "const say = (t) => { document.getElementById('status').textContent = t; };"
    "async function post(path, body) {"
    "  const r = await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Tik-CSRF': csrf}, body: JSON.stringify(body || {}), credentials: 'same-origin'});"
    "  const data = await r.json().catch(() => ({error: 'The server did not answer with JSON.'}));"
    "  if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));"
    "  return data;"
    "}"
    "async function signIn() {"
    "  say('Touch your security key when it blinks.');"
    "  const o = await post('login/options');"
    "  const c = await navigator.credentials.get({publicKey: {challenge: unb64(o.challenge), rpId: o.rpId, timeout: o.timeout, userVerification: 'required', allowCredentials: []}});"
    "  const r = c.response;"
    "  await post('login', {id: c.id, authenticatorData: b64(r.authenticatorData), clientDataJSON: b64(r.clientDataJSON), signature: b64(r.signature)});"
    "  say('Signed in.');"
    "  window.location.assign('./?who=me');"
    "}"
    "async function register() {"
    "  const label = document.getElementById('label').value.trim() || 'tik board';"
    "  say('Touch your security key when it blinks.');"
    "  const o = await post('passkey/options');"
    "  const c = await navigator.credentials.create({publicKey: {challenge: unb64(o.challenge), rp: {id: o.rpId, name: 'tik board'}, user: {id: unb64(o.userId), name: label, displayName: label}, pubKeyCredParams: [{type: 'public-key', alg: -8}, {type: 'public-key', alg: -7}], authenticatorSelection: {residentKey: 'required', requireResidentKey: true, userVerification: 'required'}, attestation: 'none', timeout: o.timeout}});"
    "  const d = await post('passkey/register', {clientDataJSON: b64(c.response.clientDataJSON), attestationObject: b64(c.response.attestationObject)});"
    "  document.getElementById('bind').textContent = d.command;"
    "  document.getElementById('bound').hidden = false;"
    "  say('Passkey created. Run the command below to bind it to your actor.');"
    "}"
    "const run = (f) => () => f().catch((e) => say(e.message || String(e)));"
    "const s = document.getElementById('sign-in'); if (s) s.addEventListener('click', run(signIn));"
    "const g = document.getElementById('register'); if (g) g.addEventListener('click', run(register));"]))

(defn- href
  "A relative link to the board with `params`, keeping the roles column's
  choice `roles` when one was made."
  [params roles]
  (let [ps (cond-> (vec (remove (comp nil? val) params))
             roles (conj ["roles" roles]))]
    (if (empty? ps)
      "./"
      (str "./?" (str/join "&" (for [[k v] ps]
                                 (str k "=" (URLEncoder/encode (str v) "UTF-8"))))))))

(defn selection-params
  "The query parameters that select `sel` again, whoever asks."
  [sel]
  (case (:kind sel)
    :role {"role" (role-name (:role sel))}
    :unknown-role {"role" (:name sel)}
    (:all :anyone :me) {"who" (name (:kind sel))}
    :sign-in {"who" "me"}
    {}))

(defn- data-href
  "A link to the data twin `file` (inbox.edn or inbox.json) of `sel`."
  [file sel]
  (str/replace (href (selection-params sel) nil) #"^\./" file))

(defn- current
  "The aria-current attribute for a link that names the page shown."
  [yes?]
  (if yes? " aria-current=\"page\"" ""))

(defn- days
  "Whole days in `ms`."
  [ms]
  (quot (or ms 0) 86400000))

(defn- action-text
  "An action as tik next prints it: its verb and the path or claim."
  [[verb what]]
  (str (name verb) " " (pr-str what)))

(defn- ticket-html
  "One ticket of the list, with the actions the selection admits."
  [{:keys [ticket title current stale-ms actions blocked-by]} sel]
  (let [hid (str "t-" (sid ticket))]
    (str "<li class=\"ticket" (when (seq blocked-by) " held") "\"><article aria-labelledby=\"" hid "\">"
         "<h3 id=\"" hid "\"><a href=\"explain/" (html-escape ticket) "\">" (html-escape title) "</a></h3>"
         "<p class=\"meta\"><span class=\"stage\">"
         (html-escape (if (seq current) (str/join ", " (map name current)) "no stage reached"))
         "</span><span class=\"id\">" (html-escape (sid ticket)) "</span>"
         (when (>= (days stale-ms) 2) (str "<span>quiet for " (days stale-ms) " days</span>"))
         "</p>"
         (when (seq blocked-by)
           (str "<p class=\"warn\">Waits on "
                (str/join ", " (for [b blocked-by]
                                 (if (uuid? b)
                                   (str "<a href=\"explain/" (html-escape b) "\">" (html-escape (sid b)) "</a>")
                                   (str "<code>" (html-escape b) "</code>"))))
                ", which has not settled.</p>"))
         "<ul class=\"actions\" aria-label=\"Actions\">"
         (str/join
          (for [{:keys [action stage role hint overwrites? revises?]} actions]
            (str "<li><code>" (html-escape (action-text action)) "</code>"
                 "<span class=\"unlocks\">for " (html-escape (name stage)) "</span>"
                 (when (and role (not= :role (:kind sel)))
                   (str "<span class=\"role\">" (html-escape (role-name role)) "</span>"))
                 (when overwrites? "<span class=\"warn\">replaces a settled fact</span>")
                 (when revises? "<span class=\"hint\">re-signs a held fact</span>")
                 (when hint (str "<span class=\"hint\">" (html-escape hint) "</span>"))
                 "</li>")))
         "</ul></article></li>")))

(defn- heading
  "The main column's heading and lede for view `v`."
  [{:keys [selection tickets actor roles]}]
  (let [n (count tickets)
        tickets-text (if (= 1 n) "1 ticket has" (str n " tickets have"))]
    (case (:kind selection)
      :all [ "All open work" (str tickets-text " work somebody can do now.")]
      :anyone ["Open to anyone" (str tickets-text " work no role restricts.")]
      :me [(str "Work for " actor) (str tickets-text " work " actor " can do now, through the roles the register gives them or because no role restricts it.")]
      :role (let [r (:role selection)
                  members (:members (first (filter #(= r (:role %)) roles)))]
              [(role-name r)
               (str tickets-text " work only the " (role-name r) " role can do now. "
                    (if (seq members)
                      (str "Members: " (str/join ", " members) ".")
                      "The role has no members, so nobody can do it."))])
      :unknown-role ["No such role" (str "No open ticket derives under a role named “" (:name selection) "”. Pick one from the list.")]
      :sign-in ["Sign in to see your work" "Your work is the work the register's roles give your actor. Sign in with the passkey bound to it."])))

(defn page
  "A complete HTML page titled `title` around `body`, with the board's
  stylesheet and, when `script?`, its passkey script and the CSRF token
  `csrf` the script sends with each POST. `up` is the relative path from
  the page to the board's directory, such as \"../\" below /explain/."
  ([title body script?] (page title body script? nil))
  ([title body script? csrf] (page title body script? csrf ""))
  ([title body script? csrf up]
  (str "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
       "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
       (when (and script? csrf) (str "<meta name=\"tik-csrf\" content=\"" (html-escape csrf) "\">"))
       "<title>" (html-escape title) "</title>"
       "<link rel=\"stylesheet\" href=\"" up "board.css\">"
       (when script? (str "<script src=\"" up "board.js\" defer></script>"))
       "</head><body>" body "</body></html>")))

(defn bar
  "The top bar: the store's name and who is signed in, with sign-in or
  sign-out. `csrf` is the session's token for the sign-out form."
  [{:keys [store actor csrf login?]}]
  (str "<header class=\"bar\"><span class=\"brand\">tik"
       (when store (str " <span>" (html-escape store) "</span>")) "</span>"
       "<span class=\"who\">"
       (cond
         actor (str "Signed in as <strong>" (html-escape actor) "</strong>"
                    "<form method=\"post\" action=\"logout\"><input type=\"hidden\" name=\"csrf\" value=\""
                    (html-escape csrf) "\"><button type=\"submit\">Sign out</button></form>")
         login? "<a class=\"button\" href=\"login\">Sign in</a>"
         :else "")
       "</span></header>"))

(defn inbox-html
  "The board page for view `v`. `ctx` carries :store (its name, or nil),
  :csrf (the session's token) and :login? (whether passkey sign-in is
  offered here)."
  [{:keys [selection counts roles tickets blocked waiting settled at actor mine?] :as v} ctx]
  (let [roles-param (when actor (if mine? "mine" "all"))
        kind (:kind selection)
        [h1 lede] (heading v)
        nav-link (fn [label n params here?]
                   (str "<li" (when (zero? n) " class=\"zero\"") "><a href=\"" (html-escape (href params roles-param)) "\""
                        (current here?) "><span class=\"name\">" (html-escape label) "</span>"
                        "<span class=\"n\" aria-label=\"" n (if (= 1 n) " ticket" " tickets") "\">" n "</span></a></li>"))]
    (page
     (str (or (:store ctx) "tik") ": " h1)
     (str "<a class=\"skip\" href=\"#work\">Skip to the work</a>"
          (bar (assoc ctx :actor actor))
          "<div class=\"layout\"><nav aria-labelledby=\"views\">"
          "<h2 id=\"views\">Views</h2><ul>"
          (when actor (nav-link "Your work" (:me counts) {"who" "me"} (= :me kind)))
          (nav-link "All open work" (:all counts) {"who" (when actor "all")} (= :all kind))
          (nav-link "Open to anyone" (:anyone counts) {"who" "anyone"} (= :anyone kind))
          "</ul><h2 id=\"roles\">Roles</h2>"
          (when actor
            (str "<p class=\"switch\" aria-label=\"Which roles to list\">"
                 "<a href=\"" (html-escape (href (cond-> {} (= :role kind) (assoc "role" (role-name (:role selection))) (#{:all :anyone :me} kind) (assoc "who" (name kind))) "mine")) "\" aria-current=\"" (boolean mine?) "\">Yours</a>"
                 "<a href=\"" (html-escape (href (cond-> {} (= :role kind) (assoc "role" (role-name (:role selection))) (#{:all :anyone :me} kind) (assoc "who" (name kind))) "all")) "\" aria-current=\"" (not mine?) "\">All</a></p>"))
          (if (seq roles)
            (str "<ul class=\"roles\" aria-labelledby=\"roles\">"
                 (str/join
                  (for [{:keys [role members tickets]} roles
                        :let [here? (and (= :role kind) (= role (:role selection)))]]
                    (str "<li" (when (zero? tickets) " class=\"zero\"") "><a href=\"" (html-escape (href {"role" (role-name role)} roles-param)) "\""
                         (current here?) "><span class=\"name\">" (html-escape (role-name role)) "</span>"
                         "<span class=\"n\" aria-label=\"" tickets (if (= 1 tickets) " ticket" " tickets") "\">" tickets "</span>"
                         "<span class=\"members\">" (html-escape (if (seq members) (str/join ", " members) "no members")) "</span></a></li>")))
                 "</ul>")
            (str "<p class=\"lede\">" (if mine? "The register gives you no role on an open ticket." "No open ticket derives under a role.") "</p>"))
          "</nav><main id=\"work\" tabindex=\"-1\">"
          "<h1>" (html-escape h1) "</h1><p class=\"lede\">" (html-escape lede) "</p>"
          (when (= :sign-in kind)
            "<p><a class=\"button\" href=\"login\">Sign in with a passkey</a></p>")
          (when (#{:all :anyone :me :role} kind)
            (if (seq tickets)
              (str "<ol class=\"tickets\">" (str/join (map #(ticket-html % selection) tickets)) "</ol>")
              "<p class=\"empty\">Nothing to do here right now. Every ticket either waits on something no one can act on yet or has settled.</p>"))
          (when (seq blocked)
            (str "<section class=\"blocked\" aria-labelledby=\"blocked\"><h2 id=\"blocked\">Blocked on another ticket</h2>"
                 "<p class=\"lede\">This work starts once the tickets it depends on settle.</p>"
                 "<ol class=\"tickets\">" (str/join (map #(ticket-html % selection) blocked)) "</ol></section>"))
          "<footer><p>Derived at " (html-escape at) " from the store's events. Nothing on this page is stored.</p>"
          (when (pos? waiting) (str "<p>" waiting (if (= 1 waiting) " stage waits" " stages wait") " on time or on an earlier stage, so nobody can act on them yet.</p>"))
          (when (pos? settled) (str "<p>" settled " settled tickets are not shown.</p>"))
          "<p><a href=\"board\">Every ticket with its facts</a>, or this view as "
          "<a href=\"" (html-escape (data-href "inbox.edn" selection)) "\">EDN</a> and "
          "<a href=\"" (html-escape (data-href "inbox.json" selection)) "\">JSON</a>.</p>"
          "</footer></main></div>")
     false)))

(defn login-html
  "The sign-in page. `reachable?` is false when the page was reached
  through an address WebAuthn cannot use; `localhost-url` is where it can."
  [ctx reachable? localhost-url]
  (page "tik: sign in"
        (str (bar (assoc ctx :login? false))
             "<div class=\"layout single\"><main id=\"work\"><div class=\"panel\">"
             "<h1>Sign in</h1>"
             (if reachable?
               (str "<p>Sign in with the passkey on your security key. Your key asks for its PIN or your fingerprint, and then for a touch.</p>"
                    "<p><button class=\"primary\" id=\"sign-in\" type=\"button\">Sign in with a passkey</button></p>"
                    "<p class=\"lede\">No passkey yet? <a href=\"passkey\">Create one and bind it to your actor.</a></p>"
                    "<p id=\"status\" role=\"status\" aria-live=\"polite\"></p>")
               (str "<p>Passkeys work only when the board is opened as localhost, because a passkey belongs to a host name and never to an address.</p>"
                    "<p><a class=\"button\" href=\"" (html-escape localhost-url) "\">Open the board on localhost</a></p>"))
             "</div></main></div>")
        reachable?
        (:csrf ctx)))

(defn passkey-html
  "The page that creates a passkey and shows the command binding it."
  [ctx reachable? localhost-url]
  (page "tik: create a passkey"
        (str (bar ctx)
             "<div class=\"layout single\"><main id=\"work\"><div class=\"panel\">"
             "<h1>Create a passkey</h1>"
             (if reachable?
               (str "<p>The passkey stays on your security key. It signs you in only after you bind it to your actor with your own tik key, so creating one here grants nothing by itself.</p>"
                    "<label for=\"label\">Name shown on the key</label><input id=\"label\" autocomplete=\"off\" maxlength=\"64\" value=\"tik board\">"
                    "<p><button class=\"primary\" id=\"register\" type=\"button\">Create a passkey</button></p>"
                    "<p id=\"status\" role=\"status\" aria-live=\"polite\"></p>"
                    "<div id=\"bound\" hidden><p>Run this as the actor the passkey is for, with that actor's key:</p><pre id=\"bind\"></pre></div>")
               (str "<p>Passkeys work only when the board is opened as localhost.</p>"
                    "<p><a class=\"button\" href=\"" (html-escape localhost-url) "\">Open this page on localhost</a></p>"))
             "</div></main></div>")
        reachable?
        (:csrf ctx)))
