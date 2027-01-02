;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.ranking
  "tik next --rank: the order in which a role could start its tickets
  (tik.rank), over a store on this host or, through tik.sync-server,
  over the one a server holds. This namespace reads the order and the
  readings, joins the open tickets with their upstreams, and prints the
  answer; it writes nothing."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.args :refer [parse-value read-edn-file]]
            [tik.cli-core :refer [cache-flush! now the-store]]
            [tik.derivation-cache :as dc]
            [tik.inspect :as inspect]
            [tik.rank :as rank]
            [tik.render :refer [emit-data sid tint]]))

(defn- refuse [& msg]
  (throw (ex-info (str/join msg) {:reason :rank/bad-request})))

(defn- edn-file
  "The EDN in the file `path` that --`flag` names."
  [flag path]
  (let [f (io/file (str path))]
    (when-not (.isFile f)
      (refuse "--" flag " names no file: " path
              (when (= "rank" flag)
                (str " (the orders with a name are " (str/join ", " (sort (map name (keys rank/presets)))) ")"))))
    (read-edn-file f)))

(defn asked
  "What `tik next` with `opts` asks to have ranked, {:role :order
  :readings} with both maps checked, or nil when it asks for the inbox."
  [opts]
  (cond
    (:rank opts)
    (let [preset (keyword (str (:rank opts)))
          role (some-> (:role opts) parse-value)]
      (when (:all opts)
        (refuse "--all lists settled tickets, which --rank never ranks"))
      (when-not (keyword? role)
        (refuse "--rank orders the tickets of one role: name it with --role :worker"))
      {:role role
       :order (rank/check-order (if (contains? rank/presets preset) {:preset preset} (edn-file "rank" (:rank opts))))
       :readings (rank/check-readings (when-let [path (:readings opts)]
                                        ;; an empty file holds no map, which is not
                                        ;; the same as naming no file
                                        (or (edn-file "readings" path) (refuse "--readings holds no EDN map: " path))))})
    (:readings opts) (refuse "--readings belongs to --rank")))

(defn- known-role!
  "Refuse a `role` neither the definition or register of an open ticket
  among `records` nor `order` names, so a typo does not read as a role
  with nothing to do."
  [role records {:keys [holds-new stage-roles]}]
  (let [known (-> (into #{} (mapcat (comp keys :roles)) records)
                  (into holds-new)
                  (into (map second) stage-roles))]
    (when-not (contains? known role)
      (refuse "no open ticket and no field of the order names the role " (rank/abridged role)
              (when (seq known) (str "; they name " (str/join ", " (map rank/abridged (take 20 (sort-by str known))))
                                     (when (< 20 (count known)) " and others")))))))

(defn open-tickets
  "The open tickets of store `s` at `t` as tik.rank reads them, each
  joined with its unsettled upstreams: {:tickets :records :settled
  :unread}. :records holds their cache records in the same order,
  :settled the ids of the settled tickets, and :unread the tickets that do
  not derive, each with its error."
  [s t]
  (let [{:keys [open settled]} (dc/open-records s t)
        blocked-by (inspect/warm-blocked-by (into open (map #(hash-map :id % :settled? true)) settled))
        {unread true records false} (group-by (comp some? dc/unexplained) open)]
    {:tickets (mapv #(assoc (select-keys % [:title :current :acts-next :trail :facts])
                            :ticket (:id %) :blocked-by (blocked-by %))
                    records)
     :records (vec records)
     :settled settled
     :unread (mapv #(hash-map :ticket (:id %) :error (dc/unexplained %)) unread)}))

(defn answer
  "tik.rank/rank over the open tickets of store `s` at `t`, with :unread,
  the tickets that do not derive, each with its error."
  [s t {:keys [role order readings]}]
  (let [{:keys [tickets records unread]} (open-tickets s t)]
    (known-role! role records order)
    (assoc (rank/rank tickets role order readings t) :unread unread)))

;; ------------------------------------------------------------ the text

(defn why-text
  "Why a ranked ticket stands before the next one."
  [{:keys [why since]}]
  (let [{:keys [key this next]} why]
    (case key
      :oldest (str "oldest: waits since " since)
      :last (str "last: waits since " since)
      :begun "begun, the next is new"
      :frees-limit "its repository is full, the next one's is not"
      :blocks-others (str "holds back " this " open ticket(s), the next " next)
      :waited (str "waits since " this ", the next since " next)
      :id "level with the next, whose id is larger"
      ;; a newer server may know more keys
      (str "by " (pr-str key)))))

(defn because-text
  "Why a ticket is held back."
  [{:keys [reason group open running limit]}]
  (case reason
    :running "already running"
    :depends-on "waiting on an unsettled ticket (:depends-on)"
    :unstartable "not startable, as the caller says"
    :limit (str "no free place in " group " (" open " open, " running " running, limit " limit ")")
    ;; a newer server may know more reasons
    (pr-str reason)))

(defn- ticket-line [{:keys [ticket title current]} & more]
  (println (apply str (tint "2" (sid ticket)) "  " title "  " (tint "36" (pr-str current)) more)))

(defn print-answer
  "Print the ranking `answer` in the format `opts` choose. As text, the
  first line is the ticket to start next, and the tickets held back are
  counted per reason."
  [opts {:keys [role ranked held unowned off unread] :as answer}]
  (when-not (emit-data opts answer)
    (doseq [t ranked] (ticket-line t "  " (why-text t)))
    (when (empty? ranked) (println "Nothing to start for" (pr-str role)))
    (doseq [[text n] (sort (frequencies (map (comp because-text :because) held)))]
      (println (str "held back: " n " " text)))
    (when (seq unowned)
      (println "begun, and no role is responsible:")
      (doseq [t unowned] (print "  ") (ticket-line t)))
    (doseq [{:keys [part needs slots]} off]
      (println (str "not applied: " (name part)
                    (cond
                      needs (str ", which needs " (str/join " and " (map name needs)))
                      slots (str ", which needs two slots and has " slots)))))
    (doseq [{:keys [ticket error]} unread]
      (println (str "unread: " (sid ticket) ": " error)))))

(defn cmd-next
  "`tik next` over a store on this host: the inbox, or with --rank the
  ranked list."
  [{:keys [opts] :as parsed}]
  (if-let [request (asked opts)]
    (do (print-answer opts (answer (the-store) (now) request))
        (cache-flush!))
    (inspect/cmd-next parsed)))
