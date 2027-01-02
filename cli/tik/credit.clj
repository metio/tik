;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.credit
  "What derivation credits (ADR 0055 point 6): before the reducer runs,
  the events of a ticket split into those a composite signature by their
  own actor covers, or the store's migration anchor lists as verified for
  that actor, and every other event, which stays in the log and
  contributes nothing.

  An event is credited when

  - its bytes, emitted canonically from the event the reducer would read,
    hash to its id, and
  - a `.csig.` sidecar names a key `actors` registers for the event's
    actor with `tik-event` and verifies under it, or a verified identity
    binding (`bridge oidc`, `bridge workload`) grants the actor that
    composite key at the event's claimed instant and it verifies the
    sidecar, as `tik verify` judges it, or a trusted delegation
    on the identity registry covers the event and its composite key
    verifies the sidecar (tik.delegation-trust), or
  - a crediting migration anchor lists the event `:verified` for the
    actor the event names. An anchor credits when it reads as a valid
    anchor under its own name and carries witness signatures that all
    verify; when the reader pins a digest (`:anchor` in the store's entry
    of stores.edn), only the anchor of that digest credits, or
  - it is a fact assertion and a trusted delegation of its own actor names
    the SHA-512 of its stored bytes (ADR 0068), which is how a batch
    review signs many events once.

  Each uncredited event carries the reason, as data, for explain and
  status to name: `:credit/unaddressed`, `:credit/unsigned`,
  `:credit/signature` (with each sidecar's verdict),
  `:credit/anchor-unsigned`, `:credit/anchor-failed` and
  `:credit/anchor-other-actor`.

  Verifying a composite signature costs milliseconds, so positive
  verdicts are kept in `.verdict-cache` in the store root. A line there
  records that the signature in one sidecar verifies, over bytes hashing
  to its event id, under the key whose fingerprint the sidecar's name
  carries. That is a fact about bytes and a key, which no change of
  `actors` alters, so the grant is checked on every derive by a map
  lookup and a revoked key stops crediting at once. A failed verdict is
  never kept: a sidecar of the same name may be corrected. The cache
  also records the digests of anchors that were read and found valid,
  so later processes extract the anchor's verdicts without parsing its
  EDN. `tik verify` and the evidence bundle never read the cache
  (ADR 0013); it is disposable, and a missing or unreadable file is a
  miss."
  (:require [briko.fs :as bfs]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.canonical :as canonical]
            [tik.composite-key :as ck]
            [tik.delegation :as delegation]
            [tik.delegation-trust :as delegation-trust]
            [tik.event-signature :as event-signature]
            [tik.identity-trust :as identity-trust]
            [tik.key-source :as key-source]
            [tik.migration-anchor :as anchor]
            [tik.register :as register]
            [tik.sign :as sign]
            [tik.store.protocol :as store])
  (:import (java.io File)
           (java.nio.file Files)
           (java.util Base64)))

(set! *warn-on-reflection* true)

;; ------------------------------------------------------------ verdict cache

(def cache-name
  "The verdict cache's file name in the store root."
  ".verdict-cache")

(def ^:private cache-header
  "The first line of a verdict cache file of the format this reader knows."
  "tik-verdict-cache 1")

(def ^:private max-cache-bytes
  "The largest cache file read; a larger one is a miss. A line is about
  150 bytes, so this holds about 200000 verdicts."
  (* 32 1024 1024))

(defonce ^{:private true
           :doc "Each store's verdict cache, by root: {:read? bool
  :signatures #{sidecar-name} :anchors #{digest} :added? bool}."}
  caches
  (atom {}))

(defn- cache-file ^File [root] (io/file (str root) cache-name))

(defn- read-cache
  "{:signatures #{…} :anchors #{…}} from the cache file of `root`; empty
  when it is missing, too large, or not of this format."
  [root]
  (let [f (cache-file root)
        empty-cache {:signatures #{} :anchors #{}}]
    (or (try
          (when (and (.isFile f) (<= (.length f) max-cache-bytes))
            (let [[header & lines] (str/split-lines (slurp f))]
              (when (= cache-header header)
                (reduce (fn [acc ^String l]
                          (cond
                            (str/starts-with? l "s ") (update acc :signatures conj (subs l 2))
                            (str/starts-with? l "a ") (update acc :anchors conj (subs l 2))
                            :else acc))
                        empty-cache
                        lines))))
          (catch Exception _ nil))
        empty-cache)))

(defn- cache-of
  "The verdict cache of `root`, read from its file on first use."
  [root]
  (let [k (str root)]
    (or (get @caches k)
        (let [c (assoc (read-cache k) :added? false)]
          (get (swap! caches #(if (contains? % k) % (assoc % k c))) k)))))

(defn cached-signature?
  "Whether the verdict cache of `root` holds the signature `name`; false without a root."
  [root name]
  (and root (contains? (:signatures (cache-of root)) name)))

(defn- cached-anchor?
  "Whether the cache of `root` holds the anchor `digest`; false without a root."
  [root digest]
  (and root (contains? (:anchors (cache-of root)) digest)))

(defn remember!
  "Add `x` to the `kind` set of the cache of `root`; nothing without a root."
  [root kind x]
  (when root
    (cache-of root)
    (swap! caches update (str root) #(-> % (update kind conj x) (assoc :added? true)))))

(defn flush!
  "Write every store's verdict cache that gained verdicts since it was
  read, merged with what its file holds now, so concurrent writers lose
  at most each other's newest verdicts. A cache that cannot be written
  is left as it is: it only costs re-verification."
  []
  (doseq [[root {:keys [added?] :as c}] @caches
          :when added?]
    (try
      (let [on-disk (read-cache root)
            sigs (into (:signatures on-disk) (:signatures c))
            anchors (into (:anchors on-disk) (:anchors c))
            text (str cache-header "\n"
                      (str/join (map #(str "a " % "\n") (sort anchors)))
                      (str/join (map #(str "s " % "\n") (sort sigs))))]
        (when (.isDirectory (io/file root))
          (bfs/atomic-write! (str (cache-file root)) (.getBytes text "UTF-8")))
        (swap! caches assoc root (assoc c :signatures sigs :anchors anchors :added? false)))
      (catch Exception _ nil))))

(defonce ^:private flush-hook
  (delay (.addShutdownHook (Runtime/getRuntime) (Thread. ^Runnable flush!))))

;; ------------------------------------------------------------------ anchors

(def ^:private verdict-pattern
  "One verdict in an anchor's canonical bytes: the event id, then the
  verdict map, whose keys canonical EDN sorts. An actor is a principal
  and a key a token of base64 and `:._-`, so neither holds a quote or a
  brace."
  #"\"(sha256-[0-9a-f]{64})\" \{(?::actor \"([^\"]*)\" :key \"([^\"]*)\" )?:verdict :(verified|unsigned|failed)\}")

(defn- extract-verdicts
  "{event-id [verdict actor key]} from the bytes of an anchor already found
  valid."
  [^bytes anchor-bytes]
  (let [m (re-matcher verdict-pattern (String. anchor-bytes "UTF-8"))]
    (loop [acc (transient {})]
      (if (.find m)
        (recur (assoc! acc (.group m 1) [(keyword (.group m 4)) (.group m 2) (.group m 3)]))
        (persistent! acc)))))

(defn- key-name-fingerprint
  "The fingerprint a sidecar name carries for the key an anchor recorded
  as `k`, an OpenSSH `SHA256:<unpadded base64>`: the first 16 hex digits
  of that digest, as tik.sign/fingerprint takes them. nil for any other
  text."
  [k]
  (when-let [[_ b64] (re-matches #"SHA256:([A-Za-z0-9+/]{43})" (str k))]
    (when-let [digest (try (.decode (Base64/getDecoder) ^String b64)
                           (catch IllegalArgumentException _ nil))]
      (subs (.formatHex (java.util.HexFormat/of) ^bytes digest) 0 16))))

(defn- anchor-of
  "A crediting anchor as `anchors` answers it: its `digest`, its
  `verdicts` {event-id [verdict actor key]}, and the name fingerprint of
  each distinct key they record."
  [digest verdicts]
  {:digest digest
   :verdicts verdicts
   :fingerprints (into {}
                       (keep (fn [k] (when-let [fpr (key-name-fingerprint k)] [k fpr])))
                       (into #{} (keep peek) (vals verdicts)))})

(defn anchor-view
  "The crediting anchor of `digest` with the parsed `body`
  (tik.migration-anchor/read-anchor) in the shape `anchors` answers, for
  a reader that judged the anchor itself, such as the evidence bundle."
  [digest body]
  (anchor-of digest
             (update-vals (:anchor/events body)
                          (fn [{:keys [verdict actor key]}] [verdict actor key]))))

(defn- anchor-files
  "The anchors under `root`'s anchors/ directory: [[stem File] …]."
  [root]
  (let [dir (io/file (str root) anchor/directory)]
    (sort-by first
             (for [^File f (or (.listFiles dir) [])
                   :let [n (.getName f)]
                   :when (and (.isFile f) (str/ends-with? n ".edn"))]
               [(subs n 0 (- (count n) 4)) f]))))

(defn anchors-token
  "The identity of `root`'s anchors directory as one string: every file
  name with its size and modification time. A changed anchor or a new
  witness signature is a new token."
  [root]
  (let [dir (io/file (str root) anchor/directory)]
    (str/join "\n" (sort (for [^File f (or (.listFiles dir) [])]
                           (str (.getName f) " " (.length f) "@" (.lastModified f)))))))

(defn- anchor-verdicts
  "The anchor stored as `stem` in `f` as `anchor-of` shapes it, or
  {:problem why} when it does not credit: it is not the anchor `pin`
  names, it does not read as a valid anchor under its name, or its
  witness signatures are missing or do not all verify under `registry`.
  `cache-root` is the store whose verdict cache remembers valid anchors,
  or nil."
  [cache-root registry pin [stem ^File f]]
  (let [bytes (Files/readAllBytes (.toPath f))
        digest (anchor/digest bytes)
        dir (.getParentFile f)
        sigs (for [^File g (or (.listFiles dir) [])
                   :let [n (.getName g)]
                   :when (str/starts-with? n (str stem "." event-signature/kind "."))]
               {:stem stem :anchor-bytes bytes :name n
                :signature (Files/readAllBytes (.toPath g))})]
    (cond
      (and pin (not= pin digest)) {:digest digest :problem :not-pinned}
      (empty? sigs) {:digest digest :problem :no-witness}
      (not (every? #(= :verified (:verdict (anchor/judge registry %))) sigs))
      {:digest digest :problem :witness-signature}
      (and (not (cached-anchor? cache-root digest))
           (:error (anchor/read-anchor stem bytes)))
      {:digest digest :problem :malformed}
      :else (do (when-not (cached-anchor? cache-root digest)
                  (remember! cache-root :anchors digest))
                (anchor-of digest (extract-verdicts bytes))))))

;; ------------------------------------------------------------------- context

(defonce ^{:doc "Each store's credit context, by root, with the stamp
  of the trust files it was built from."}
  contexts
  (atom {}))

(defn- file-stamp [^File f]
  (if (.isFile f) (str (.length f) "@" (.lastModified f)) "absent"))

(defn- read-bytes ^bytes [^File f]
  (when (.isFile f) (Files/readAllBytes (.toPath f))))

(defn- judged-anchors
  "What the anchors of the credit context `ctx` say, as `anchor-verdicts`
  judges each. An anchor holds a line for every event of the store it
  migrated, so it is read at the first call and kept with the context. A
  reading that throws is not kept: the next call reads again."
  [{:keys [read-anchors judged]}]
  (or @judged
      (locking judged
        (or @judged (reset! judged (read-anchors))))))

(defn anchors
  "The anchors that credit under the context `ctx`:
  [{:digest :verdicts {event-id [verdict actor key]} :fingerprints} …]."
  [ctx]
  (filterv :verdicts (judged-anchors ctx)))

(defn anchor-problems
  "The anchors that credit nothing under the context `ctx`, each with its
  reason: [{:digest :problem} …]."
  [ctx]
  (filterv :problem (judged-anchors ctx)))

(defn context
  "The credit context of the store `s` at `root`: the composite keys
  `actors` registers, the anchors (`anchors`, `anchor-problems`) and the
  trusted delegations, both read on first need, and :token, a string that
  changes whenever any of them may. `opts`:

    :pin              the anchor digest the reader pins, or nil
    :registry-events  a thunk returning the events of the store's
                      identity-registry tickets, where delegations live;
                      it runs only when an event's answer needs one
    :register         a thunk of the store's role source
                      (tik.role-source/resolve), which alone credits the
                      events of a role register's ticket; without it they
                      credit nothing
    :cache?           false keeps the verdict cache unread and unwritten,
                      for a caller that must not write to the store

  Built once per process for
  as long as `actors`, `oidc.edn`, the anchors directory and the pin stay
  the same; `forget!` drops it when the registry may have changed."
  [s root {:keys [pin registry-events register cache?] :or {cache? true}}]
  @flush-hook
  (let [root (str root)
        k [root (boolean cache?)]
        actors-file (io/file root "actors")
        stamp [(file-stamp actors-file) (file-stamp (io/file root "oidc.edn"))
               (anchors-token root) pin]
        cached (get @contexts k)
        cache-root (when cache? root)]
    (if (= stamp (:stamp cached))
      (assoc (:context cached) :register register)
      (let [actors-bytes (read-bytes actors-file)
            registry (or (key-source/composite-keys root register) {})
            ctx {:root root
                 :cache-root cache-root
                 :registry registry
                 :read-anchors (fn [] (mapv #(anchor-verdicts cache-root registry pin %) (anchor-files root)))
                 :judged (atom nil)
                 :pin pin
                 :assess (fn []
                           (let [evs (registry-events)
                                 delegations (delegation-trust/assess root s evs)]
                             {:delegations delegations
                              :manifests (delegation-trust/manifest-index delegations)
                              :bound-at (identity-trust/composite-view root evs)}))
                 :token (canonical/sha256-hex
                         (str (if actors-bytes (canonical/sha256-hex-bytes actors-bytes) "no-actors")
                              "\n" (anchors-token root) "\n" (or pin "unpinned")))}
            ctx (assoc ctx :trust (delay ((:assess ctx))))]
        (swap! contexts assoc k {:stamp stamp :context ctx})
        (assoc ctx :register register)))))

(defn with-registry
  "The credit context `ctx` judging against the identity registry that
  `view`, a thunk of tik.verify/registry-view, answers, instead of the one
  the context keeps for the process. `view` is called at most once, when
  an event's credit first needs the registry. The kept context is not
  changed, so the anchors stay read."
  [ctx view]
  (assoc ctx :trust (delay (let [{:keys [delegations manifests composite-bound-at]} (view)]
                             {:delegations delegations
                              :manifests manifests
                              :bound-at composite-bound-at}))))

(defn refresh-delegations!
  "Read the delegations of every store's identity registry afresh on
  their next use, keeping everything else of each credit context. A
  long-running server calls it once per pass, since a new or revoked
  delegation changes no file of the store root."
  []
  (swap! contexts update-vals
         (fn [{:keys [context] :as c}]
           (assoc-in c [:context :trust] (delay ((:assess context)))))))

(defn forget!
  "Drop every store's credit context and in-memory verdicts, after
  writing the verdicts the cache files lack. A long-running server calls
  it when the identity registry may have changed under it."
  []
  (flush!)
  (reset! caches {})
  (reset! contexts {}))

;; ------------------------------------------------------------------ judging

(defn- composite-credit
  "How the composite sidecar `name` over event `e`, whose canonical bytes
  are `bytes`, stands: {:credited? true :via :actors|:binding|:delegation} or
  {:credited? false :verdict v}, plus :registry? when the answer rests on
  the identity registry rather than `actors` alone, and :keys, the
  fingerprints of the composite keys the credit rests on: the key that
  signed the event, or the keys that signed the delegations covering it."
  [{:keys [cache-root registry trust]} s ticket-id e ^bytes bytes name]
  (let [fpr (event-signature/sidecar-fingerprint (:event/id e) name)
        reg (when fpr (get registry fpr))
        ;; a key `actors` registers is judged by its line there alone, so a
        ;; binding never widens what that line grants
        bound (delay (when (and fpr (nil? reg))
                       (get ((:bound-at @trust) (:event/at e)) fpr)))
        granted? (and reg
                      (= (:event/actor e) (:actor reg))
                      (contains? (:namespaces reg) event-signature/context))
        sig (delay (store/read-sidecar s ticket-id name))
        verifies? (fn [pk]
                    (or (cached-signature? cache-root name)
                        (when (and @sig (event-signature/verify-with-key pk bytes @sig))
                          (remember! cache-root :signatures name)
                          true)))]
    (cond
      (nil? fpr) {:credited? false :verdict :bad-name}
      granted? (if (verifies? (:public-key reg))
                 {:credited? true :via :actors :keys #{fpr}}
                 {:credited? false :verdict :bad-signature})
      (and @bound (= (:event/actor e) (:actor @bound)))
      (if (verifies? (:public-key @bound))
        {:credited? true :via :binding :registry? true :keys #{fpr}}
        {:credited? false :verdict :bad-signature :registry? true})

      :else
      (if-let [covering (seq (filter (fn [d]
                                       (when (and (:trusted? d) (delegation/covers? d e))
                                         (when-let [pk (ck/parse-public-key-line (:public-key d))]
                                           (and (= fpr (ck/fingerprint pk)) (verifies? pk)))))
                                     (:delegations @trust)))]
        {:credited? true :via :delegation :registry? true
         :keys (into #{} (mapcat :fingerprints) covering)}
        {:credited? false :registry? true
         :verdict (cond (nil? reg) :unknown-key
                        (not= (:event/actor e) (:actor reg)) :other-actor
                        :else :not-granted)}))))

(def max-classical-bytes
  "The largest classical sidecar that stands without being verified. An
  armored Ed25519 SSHSIG takes about 300 bytes and one by an RSA key of
  8192 bits about 3000."
  4096)

(defn classical-named?
  "Whether the classical sidecar `name` carries the fingerprint of the key
  its bytes `sig` embed, within `max-classical-bytes`: what a sidecar
  nobody verifies must at least show. The bytes are parsed, and no
  signature is checked."
  [name ^bytes sig]
  (boolean (and sig
                (<= (alength sig) (long max-classical-bytes))
                (when-let [fpr (sign/signature-fingerprint sig)]
                  (str/ends-with? name (str "." fpr))))))

(defn supersedable?
  "Whether the classical sidecar `name` with bytes `sig`, which does not
  verify, may stand beside a composite signature that does: it is well
  named (`classical-named?`) and no line of the allowed-signers text
  `registry` (nil for none) names its key. A key the registry still names,
  the event's actor's or anybody else's, is one a reader can judge, so its
  signature has to verify."
  [registry name ^bytes sig]
  (boolean (and (classical-named? name sig)
                (let [fpr (sign/signature-fingerprint sig)]
                  (not-any? (fn [[_ key-type blob]]
                              (= fpr (try (sign/fingerprint (str key-type " " blob))
                                          (catch IllegalArgumentException _ nil))))
                            (re-seq #"(?<!\S)(\S+)[ \t]+(AAAA[A-Za-z0-9+/]+=*)" (str registry)))))))

(defn classical-anchor
  "The first of the crediting `anchors` that lists event `e` `:verified`
  for its own actor, or nil. Its witness vouches that a classical
  signature by that actor verified when the store migrated (ADR 0055
  point 8), so a signature policy counts the event as classically
  signed."
  [anchors e]
  (first (filter (fn [{:keys [verdicts]}]
                   (let [[verdict actor] (get verdicts (:event/id e))]
                     (and (= :verified verdict) (some? actor) (= actor (:event/actor e)))))
                 anchors)))

(defn classical-cover
  "{:digest d} when a crediting anchor of `anchors` stands for the
  classical sidecar `name` with the bytes `sig` over event `e`, so nobody
  verifies it (ADR 0055 point 8): the anchor `d` lists `e` `:verified`
  for its own actor, under the key whose fingerprint both the name and
  the bytes carry (`classical-named?`). nil otherwise."
  [anchors e name sig]
  (some (fn [{:keys [digest verdicts fingerprints] :as a}]
          (let [fpr (get fingerprints (peek (get verdicts (:event/id e))))]
            (when (and fpr
                       (classical-anchor [a] e)
                       (str/ends-with? name (str "." fpr))
                       (classical-named? name sig))
              {:digest digest})))
        anchors))

(defn- anchor-credit
  "The crediting anchors' word on event `e`: {:credited? true} when one
  lists it verified for its own actor, else the reason it does not."
  [ctx e]
  (let [id (:event/id e)
        listed (keep #(get (:verdicts %) id) (anchors ctx))]
    (cond
      (some (fn [[v actor]] (and (= :verified v) (= actor (:event/actor e)))) listed)
      {:credited? true}
      (some (fn [[v]] (= :verified v)) listed) {:reason :credit/anchor-other-actor}
      (some (fn [[v]] (= :failed v)) listed) {:reason :credit/anchor-failed}
      (seq listed) {:reason :credit/anchor-unsigned}
      :else nil)))

(defn- addressed-bytes
  "The stored bytes of event `e` of ticket `ticket-id` in store `s` when
  they hash to its id, else nil: a signature endorses those bytes, and
  the parsed event alone need not re-emit them."
  ^bytes [s ticket-id e]
  (let [id (:event/id e)
        b (when (string? id) (store/event-bytes s ticket-id id))]
    (when (and b (= id (canonical/address-of-bytes b))) b)))

(defn manifests
  "The trusted manifest delegations of the credit context `ctx`, by the
  digest of each event they name (tik.delegation-trust/manifest-index)."
  [ctx]
  (:manifests @(:trust ctx)))

(defn- manifest-credit
  "The answer of the manifest delegations on event `e` with the stored
  bytes `bytes`: {:credited? bool :via :manifest :registry? true}, or nil
  for an event of a type no manifest covers, whose answer no delegation
  can change."
  [ctx e ^bytes bytes]
  (when (= :fact/assert (:event/type e))
    {:credited? (some? (delegation-trust/credit-bytes (manifests ctx) e bytes))
     :via :manifest
     :registry? true}))

(defn- judge-register
  "`judge` for the events `evs` of a ticket `ticket-id` that pins the
  role-register process. Only the register in use credits them, by the
  keys it names itself: neither `actors` nor a binding, a delegation or an
  anchor says who governs a store's roles. A register the store does not
  use credits nothing, and neither does any while the store's role source
  is refused."
  [{:keys [register]} ticket-id evs]
  (let [source (when register (try (register) (catch clojure.lang.ExceptionInfo _ ::refused)))
        unused (if (= ::refused source) :register/refused :register/not-the-register)
        {:keys [credited reasons]} (when (= ticket-id (:ticket source)) @(:credits source))]
    (reduce (fn [acc {id :event/id :as e}]
              (if (contains? credited id)
                (-> acc (update :credited conj e) (assoc-in [:via id] :register))
                (update acc :uncredited conj
                        {:event id :actor (:event/actor e) :type (:event/type e)
                         :reason (get reasons id unused)})))
            {:credited [] :uncredited [] :registry? false :via {}}
            evs)))

(defn- judge-events
  "`judge` for the events of a ticket that is no role register."
  [ctx s ticket-id evs]
  (let [names (store/sidecar-names s ticket-id)
        by-event (group-by #(first (str/split % #"\.csig\." 2))
                           (filter event-signature/sidecar? names))]
    (reduce
     (fn [acc e]
       (let [id (:event/id e)
             bytes (addressed-bytes s ticket-id e)
             cnames (when bytes (filterv #(event-signature/sidecar-fingerprint id %)
                                         (get by-event id)))
             results (mapv #(assoc (composite-credit ctx s ticket-id e bytes %) :sidecar %) cnames)
             by-sig (first (filter :credited? results))
             anchor (when (and bytes (not by-sig)) (anchor-credit ctx e))
             manifest (when (and bytes (not by-sig) (not (:credited? anchor)))
                        (manifest-credit ctx e bytes))
             registry? (boolean (or (:registry? manifest) (some :registry? results)))
             acc (cond-> acc registry? (assoc :registry? true))
             via (cond by-sig (:via by-sig)
                       (:credited? anchor) :anchor
                       (:credited? manifest) :manifest)
             uncredited (fn [reason extra]
                          (update acc :uncredited conj
                                  (merge {:event id :actor (:event/actor e)
                                          :type (:event/type e) :reason reason}
                                         extra)))]
         (cond
           (nil? bytes) (uncredited :credit/unaddressed nil)
           via (-> acc (update :credited conj e) (assoc-in [:via id] via))
           (seq results) (uncredited :credit/signature
                                     {:signatures (mapv #(select-keys % [:sidecar :verdict]) results)})
           anchor (uncredited (:reason anchor) nil)
           :else (uncredited :credit/unsigned nil))))
     {:credited [] :uncredited [] :registry? false :via {}}
     evs)))

(defn judge
  "Split the events `evs` of ticket `ticket-id` by what `ctx` (`context`)
  credits: {:credited [event …] :uncredited [{:event id :actor :type
  :reason …} …] :registry? bool :via {id how}}, where :via says of each
  credited event what credits it: :actors, :binding, :delegation, :anchor,
  :manifest or, on a role register's ticket, :register. Order of `evs` is kept. :registry? is
  true when some event's answer rests on the identity registry's
  delegations, which no file of the store root stamps."
  [ctx s ticket-id evs]
  (if (some register/register-create? evs)
    (judge-register ctx ticket-id evs)
    (judge-events ctx s ticket-id evs)))

(defn authenticated
  "Which of the credited events `evs` of ticket `ticket-id` a human's own
  key vouches for (ADR 0039 point 6): {:events #{id} :registry? bool}.
  `humans` maps an actor to the composite key fingerprints the role
  register pins for them. A fact counts when any credit it has rests on a
  key pinned for its actor: the key that signed it, or the key that signed
  a delegation covering it, by key or by digest. A migration anchor vouches
  for no key. :registry? as in `judge`."
  [ctx s ticket-id evs humans]
  (let [names (delay (filterv event-signature/sidecar? (store/sidecar-names s ticket-id)))]
    (reduce
     (fn [acc {id :event/id :as e}]
       (let [pins (set (get humans (:event/actor e)))
             pinned? (fn [fprs] (some pins fprs))
             bytes (when (and (= :fact/assert (:event/type e)) (seq pins))
                     (addressed-bytes s ticket-id e))]
         (if-not bytes
           acc
           (let [signed (map #(composite-credit ctx s ticket-id e bytes %)
                             (filter #(event-signature/sidecar-fingerprint id %) @names))]
             (if-let [by (first (filter #(and (:credited? %) (pinned? (:keys %))) signed))]
               (cond-> (update acc :events conj id)
                 (:registry? by) (assoc :registry? true))
               (cond-> (assoc acc :registry? true)
                 (some #(pinned? (:fingerprints %))
                       (delegation-trust/naming (manifests ctx) e bytes))
                 (update :events conj id)))))))
     {:events #{} :registry? false}
     evs)))

(def reason-text
  "What each reason an uncredited event carries says, after the event."
  {:credit/unaddressed "does not hash to its id"
   :credit/unsigned "carries no composite signature, no trusted delegation of its actor names its digest, and no migration anchor lists it"
   :credit/signature "carries no composite signature that credits it"
   :credit/anchor-unsigned "is listed unsigned in the migration anchor"
   :credit/anchor-failed "is listed with a failed signature in the migration anchor"
   :credit/anchor-other-actor "is listed verified in the migration anchor for another actor"
   :register/not-the-register "belongs to a role register this store does not use"
   :register/refused "belongs to a role register, and the store's own cannot be read"
   :register/no-genesis "belongs to a role register without a genesis every root signed"
   :register/before-genesis "edits the role register without the genesis among its ancestors"
   :register/malformed-value "gives the role register a value it does not read"
   :register/not-an-authority "is by no authority of the role register in force where it was written"
   :register/revoked "is signed by an authority a later edit removed without having seen it"
   :register/below-threshold "carries the signatures of fewer authorities than the role register asks for"
   :register/untouched "lacks the touch of the security key its authority names"
   :register/bad-signature "carries no signature by a key the role register names for its actor"
   :register/not-an-edit "is no edit the role register reads"})

(def signature-text
  "What each composite verdict says about a sidecar that does not credit."
  (merge event-signature/verdict-text
         {:unknown-key "names a key actors does not register and no trusted delegation covers"}))

(defn describe
  "One line naming the uncredited event `u` and why it contributes
  nothing; `shorten` shortens an event id."
  [shorten {:keys [event actor type reason signatures]}]
  (str (shorten event) " " (subs (str type) 1) " by " actor " "
       (reason-text reason (name reason))
       (when (seq signatures)
         (str " (" (str/join "; " (for [{:keys [sidecar verdict]} signatures]
                                    (str (subs sidecar (- (count sidecar) 12)) "… "
                                         (signature-text verdict (name verdict)))))
              ")"))))

(defn anchor-problem-text
  "What a migration anchor that credits nothing says, for a reader."
  [{:keys [digest problem]}]
  (str "the migration anchor " (subs digest 0 16) "… credits nothing: "
       (case problem
         :not-pinned "it is not the anchor you pinned"
         :no-witness "it carries no witness signature"
         :witness-signature "a witness signature does not verify"
         :malformed "it is not a valid migration anchor"
         (name problem))))

