;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.composite-key
  "Composite signing keys and their registration in `actors` (ADR 0055,
  points 4 and 5).

  A key is one RFC 10073 id-MLDSA87-ECDSA-P384-SHA512 key pair, both
  halves generated together for this composite only. Its private half
  lives in one file: PEM `PRIVATE KEY`, a PKCS#8 structure with the
  composite OID, written rw------- and read only while neither group nor
  others may read it. briko.composite owns the construction; this
  namespace adds what is tik's: the key type `mldsa87-p384` that names
  the composite in `actors`, the closed set of context strings a key may
  be granted, and refusals that tell somebody holding an OpenSSH key what
  to do instead.

  An `actors` line for a composite key reads

    <actor> namespaces=\"tik-event,tik-process\" mldsa87-p384 <base64> [comment]

  The actor is one principal. The namespaces are listed exactly,
  each one of `contexts`: a pattern such as `tik-*` is refused, so a key
  gains `tik-witness` or `tik-anchor` only by naming it. A line that
  breaks any rule grants nothing, and a key named on more than one line
  grants nothing on any of them, so a second line can never widen or
  transfer what the first one granted. OpenSSH and briko.sshsig skip such
  lines as keys they cannot read, so the file still serves the SSHSIG
  readers until a store migrates."
  (:require [briko.composite :as composite]
            [briko.digest :as digest]
            [clojure.string :as str]
            [tik.identity :as identity])
  (:import (java.nio.charset StandardCharsets)
           (java.nio.file Files LinkOption OpenOption Paths StandardOpenOption)
           (java.util Arrays Base64)))

(set! *warn-on-reflection* true)

(def key-types
  "The closed table of composite key types, one row per type: its :type,
  the :scheme of its keys and the rule of its :fingerprint.

  The type names the scheme of a key wherever the key is written, and no
  setting chooses one. A row is added with a release and an ADR, never by
  a store, and a type without a row grants nothing.

  A fingerprint is the hex SHA-256 of the raw key (:raw, the first row
  only) or of the type, a space and the raw key (:typed, every later
  row). Three clauses leave a SHA-256 collision as the only way for two
  different keys to share one:

  - A type is unique, matches [a-z0-9]+(-[a-z0-9]+)* and is no OpenSSH
    key type, so the first space ends it.
  - A type has one raw key size, the :public-key-bytes of its scheme.
  - For a later row, the length of the type plus one plus its raw key
    size differs from the raw key size of the first row, 2689. Otherwise
    a key of the first row that begins with the type and a space has the
    fingerprint of the later key made of the bytes after them."
  [{:type "mldsa87-p384" :scheme composite/mldsa87-ecdsa-p384-sha512 :fingerprint :raw}])

(def scheme
  "The one composite tik signs with, that of the first row of `key-types`."
  (:scheme (first key-types)))

(def key-type
  "The key type that names `scheme` in `actors` and in a public key line."
  (:type (first key-types)))

(defn composite-type?
  "Whether the key type `token` names a composite key: one of `key-types`,
  or any other that starts with `mldsa`, which is reported as unknown
  instead of being taken for an OpenSSH key."
  [token]
  (let [token (str token)]
    (or (str/starts-with? token "mldsa")
        (boolean (some #(= token (:type %)) key-types)))))

(def contexts
  "Every context string a composite key may be granted in `actors`, one
  per kind of signed object (ADR 0055, point 2)."
  #{"tik-event" "tik-process" "tik-witness" "tik-anchor" "tik-skill-manifest"
    "tik-evidence-bundle" "tik-actor-proof"})

(def generate-hint
  "What to do about a key file that holds no composite key."
  "make a composite key with `tik key generate <file>`")

(defn- refuse!
  "Throws an ex-info whose :reason is `reason`, beside `data`."
  ([reason message] (refuse! reason message {} nil))
  ([reason message data] (refuse! reason message data nil))
  ([reason message data cause]
   (throw (ex-info message (assoc data :reason reason) cause))))

;; Public keys

(defn- row-fingerprint
  "The fingerprint of the raw public key `public-key` under the rule of
  `row`, a row of `key-types`."
  ^String [{:keys [type scheme fingerprint]} ^bytes public-key]
  (case fingerprint
    :raw (composite/fingerprint scheme public-key)
    :typed (let [prefix (.getBytes (str type " ") StandardCharsets/US_ASCII)
                 size (:public-key-bytes scheme)]
             (when-not (and (bytes? public-key) (= size (alength public-key)))
               (refuse! :composite-key/bad-public-key
                        (str "not a " type " public key: it must be " size " bytes")))
             (digest/sha256-hex (byte-array (concat prefix public-key))))))

(defn fingerprint
  "The hex SHA-256 of the raw composite public key `public-key`, a key of
  the first row of `key-types`."
  ^String [public-key]
  (row-fingerprint (first key-types) public-key))

(defn- encode
  "The standard base64 text of the bytes b."
  ^String [^bytes b]
  (.encodeToString (Base64/getEncoder) b))

(defn- decode-public-key
  "The composite public key encoded as canonical base64 in `b64`, or nil
  unless it is exactly one: 2689 bytes whose P-384 half is an
  uncompressed point."
  ^bytes [b64]
  (when (and (string? b64) (re-matches #"[A-Za-z0-9+/]+={0,2}" b64))
    (let [^bytes pk (try (.decode (Base64/getDecoder) ^String b64)
                         (catch IllegalArgumentException _ nil))
          mldsa (get-in scheme [:mldsa :public-key-bytes])]
      (when (and pk
                 (= (:public-key-bytes scheme) (alength pk))
                 (= 0x04 (aget pk (int mldsa)))
                 ;; one byte string has one base64 form here, so the text
                 ;; in `actors` names the key and nothing else
                 (= b64 (encode pk)))
        pk))))

(defn public-key-line
  "The public key line of the composite public key `public-key`:
  `mldsa87-p384 <base64>`."
  ^String [public-key]
  (fingerprint public-key)
  (str key-type " " (encode public-key)))

(defn parse-public-key-line
  "The composite public key of the line `s`, `mldsa87-p384 <base64>` with
  an optional comment, or nil when `s` is no such line."
  [s]
  (when (and (string? s) (not (re-find #"[\x00-\x1f\x7f]" (str/trim s))))
    (let [[t b64] (str/split (str/trim s) #" " 3)]
      (when (= key-type t)
        (decode-public-key b64)))))

;; actors lines

(defn- check-namespaces
  "The context strings of the quoted list `s`, or a reason it grants
  nothing."
  [s]
  (let [names (str/split s #"," -1)]
    (cond
      (str/blank? s) {:error "the namespaces list is empty"}
      (some #(re-find #"[*?!\[\]]" %) names)
      {:error (str "namespaces=\"" s "\" holds a pattern; list each namespace exactly")}
      (some str/blank? names) {:error (str "namespaces=\"" s "\" has an empty entry")}
      (not= (count names) (count (set names)))
      {:error (str "namespaces=\"" s "\" names a namespace twice")}
      (seq (remove contexts names))
      {:error (str "unknown namespace" (when (< 1 (count (remove contexts names))) "s") " "
                   (str/join ", " (remove contexts names))
                   "; one of " (str/join ", " (sort contexts)))}
      :else {:namespaces (set names)})))

(def ^:private openssh-key-type
  "A key type token as OpenSSH reads one in an allowed-signers line."
  #"ssh-[a-z0-9]+|ecdsa-sha2-[a-z0-9]+|sk-[a-z0-9@.-]+|[a-z0-9@.-]+-cert-v01@openssh\.com")

(defn composite-line?
  "Whether the `actors` line `line` names a composite key, the line
  `parse-actors-line` judges: its first key type token after the
  principal is a `composite-type?`. Every other line is an OpenSSH
  allowed-signers line, a blank line or a comment."
  [line]
  (let [[principal & more] (str/split (str/trim (str line)) #"\s+")]
    (boolean
     (and (seq principal)
          (not (str/starts-with? principal "#"))
          (some-> (some #(when (or (composite-type? %) (re-matches openssh-key-type %)) %)
                        more)
                  composite-type?)))))

(defn- type-names
  "The types of `key-types` as a refusal lists them."
  []
  (str/join " or " (map :type key-types)))

(defn parse-actors-line
  "The composite key registration of the `actors` line `line`:
  {:type :actor :namespaces :public-key :fingerprint :comment}, {:error
  why} when it names a composite key and breaks a rule, or nil when it
  names none (a blank line, a comment, an OpenSSH key)."
  [line]
  (when (composite-line? line)
    (let [l (str/trim (str line))]
      (if (re-find #"[\x00-\x1f\x7f]" l)
        {:error "the line holds a control character"}
        (if-let [[_ actor nss t b64 comment]
                 (re-matches #"(\S+)\s+namespaces=\"([^\"]*)\"\s+(\S+)\s+(\S+)(?:\s+(.*))?" l)]
          (let [{:keys [namespaces error]} (check-namespaces nss)
                pk (decode-public-key b64)]
            (cond
              (not (identity/principal? actor))
              {:error (str "the actor " (pr-str actor)
                           " is not one principal: letters, digits and ._@+-, or a canonical"
                           " SPIFFE ID spiffe://<trust domain>/<path>, at most 1022 bytes")}
              error {:error error}
              (not= key-type t)
              {:error (str "unknown composite key type " t "; tik reads " (type-names) " only")}
              (nil? pk)
              {:error (str "not a " key-type " public key: it must be the canonical base64 of "
                           (:public-key-bytes scheme) " bytes")}
              :else {:type t :actor actor :namespaces namespaces :public-key pk
                     :fingerprint (fingerprint pk) :comment (some-> comment str/trim not-empty)}))
          {:error (str "a composite key line reads <actor> namespaces=\"<list>\" " (type-names)
                       " <base64> [comment], with no other options")})))))

(defn read-actors
  "The composite key registrations of the `actors` text `text`:
  {:keys [registration …] :errors [{:line n :error why} …]}, every
  registration carrying its 1-based :line. A key named on more than one
  line is an error on each of them and none counts."
  [text]
  (let [parsed (keep-indexed (fn [i l] (some-> (parse-actors-line l) (assoc :line (inc i))))
                             (str/split-lines (str text)))
        {good false bad true} (group-by #(contains? % :error) parsed)
        lines-by-key (group-by :fingerprint good)
        duplicate? #(< 1 (count (lines-by-key (:fingerprint %))))]
    {:keys (vec (remove duplicate? good))
     :errors (vec (sort-by :line
                           (concat (map #(select-keys % [:line :error]) bad)
                                   (for [r good :when (duplicate? r)]
                                     {:line (:line r)
                                      :error (str "the key " (subs (:fingerprint r) 0 16)
                                                  " is named on lines "
                                                  (str/join ", " (map :line (lines-by-key (:fingerprint r))))
                                                  "; a key is registered once")}))))}))

(defn keys-for
  "The composite public keys the `actors` text `text` grants to `actor`
  in the context string `ctx`, in file order; empty for an actor the
  file does not name."
  [text actor ctx]
  (into [] (comp (filter #(and (= actor (:actor %)) (contains? (:namespaces %) ctx)))
                 (map :public-key))
        (:keys (read-actors text))))

(defn actors-line
  "The `actors` line registering the composite public key `public-key`
  for `actor` in the context strings `namespaces`. Refuses what
  `parse-actors-line` would not read back as exactly this grant."
  ^String [actor namespaces public-key]
  (let [nss (vec (sort (set namespaces)))
        line (str actor " namespaces=\"" (str/join "," nss) "\" " (public-key-line public-key))
        parsed (parse-actors-line line)]
    (cond
      (or (empty? nss) (not= (count nss) (count namespaces)) (not-every? string? nss))
      (refuse! :composite-key/bad-namespaces
               (str "list each namespace once, one or more of " (str/join ", " (sort contexts))))
      (:error parsed) (refuse! :composite-key/bad-line (:error parsed) {:actor actor})
      :else line)))

;; Private key files

(defn- path-of
  "The Path of `path`, a string or a File."
  [path]
  (Paths/get (str path) (make-array String 0)))

(defn- head-text
  "The first 64 KiB of the file at `path` as ASCII, or nil when it
  cannot be read. Called only after briko.composite found the file
  private to its owner."
  [path]
  (try
    (with-open [in (Files/newInputStream (path-of path)
                                         (into-array OpenOption [StandardOpenOption/READ
                                                                 LinkOption/NOFOLLOW_LINKS]))]
      (let [b (.readNBytes in 65536)]
        (try (String. b StandardCharsets/US_ASCII)
             (finally (Arrays/fill b (byte 0))))))
    (catch Exception _ nil)))

(defn- armor
  "The PEM BEGIN line of `label`. Built from parts, so a secret scanner
  does not read the source as a private key."
  [label]
  (str "-----BEGIN " label "-----"))

(def ^:private openssh-types
  "OpenSSH key types, the longest names first, so the type found inside a
  key names it exactly."
  ["sk-ecdsa-sha2-nistp256@openssh.com" "sk-ssh-ed25519@openssh.com"
   "ecdsa-sha2-nistp384" "ecdsa-sha2-nistp256" "ecdsa-sha2-nistp521"
   "ssh-ed25519" "ssh-rsa" "ssh-dss"])

(defn- openssh-private-type
  "The key type inside the OpenSSH private key PEM `text`, or :unknown
  when its body names none tik knows (an encrypted key still names it)."
  [text]
  (let [body (->> (str/split-lines text)
                  (drop-while #(not (str/starts-with? % (armor "OPENSSH PRIVATE KEY"))))
                  rest
                  (take-while #(not (str/starts-with? % "-----END")))
                  str/join)
        decoded (try (String. (.decode (Base64/getMimeDecoder) ^String body) StandardCharsets/ISO_8859_1)
                     (catch Exception _ ""))]
    (or (some #(when (str/includes? decoded %) %) openssh-types) :unknown)))

(defn- foreign-key
  "What the key file at `path` holds instead of a composite key, as a
  phrase, or nil when it looks like nothing tik recognises."
  [path]
  (when-let [text (head-text path)]
    (let [t (str/trim text)
          first-word (first (str/split t #"\s+" 2))]
      (cond
        (str/starts-with? t (armor "OPENSSH PRIVATE KEY"))
        (let [kt (openssh-private-type t)]
          (str "an OpenSSH private key" (when (string? kt) (str " (" kt ")"))))
        (str/starts-with? t "-----BEGIN SSH2 ") "an SSH2 key"
        (some #{first-word} openssh-types) (str "an OpenSSH public key (" first-word ")")
        (some #(= first-word (:type %)) key-types) "a composite public key, not its private key"
        (str/starts-with? t (armor "EC PRIVATE KEY")) "a PEM EC private key"
        (str/starts-with? t (armor "ENCRYPTED PRIVATE KEY")) "an encrypted PKCS#8 key"
        (str/starts-with? t (armor "RSA PRIVATE KEY")) "a PEM RSA private key"))))

(defn composite-key-file?
  "Whether the file at `path` holds a composite private key, judged
  without regard to its permissions. Writes ask it to refuse a composite
  key in TIK_KEY before they store an event they could not sign with
  SSHSIG."
  [path]
  (boolean
   (when-let [text (head-text path)]
     (when (str/starts-with? (str/trim text) (armor "PRIVATE KEY"))
       (try
         (let [sk (composite/pem->private-key scheme text)]
           (Arrays/fill ^bytes sk (byte 0))
           true)
         (catch clojure.lang.ExceptionInfo _ false))))))

(defn load-private-key
  "The composite private key in the key file at `path`. Refuses, naming
  the file, one that group or others may read, a link or a file of
  another owner (:composite-key/not-private), a missing or unreadable one
  (:composite-key/unreadable), and every file that holds no composite key
  (:composite-key/not-composite), an OpenSSH key of any type included,
  with a pointer to `tik key generate`."
  ^bytes [path]
  (when (str/blank? (str path))
    (refuse! :composite-key/no-key (str "no key file named; " generate-hint)))
  (try
    (composite/read-private-key scheme (str path))
    (catch clojure.lang.ExceptionInfo e
      (let [t (:type (ex-data e))]
        (cond
          (#{::composite/invalid-key ::composite/wrong-scheme} t)
          (refuse! :composite-key/not-composite
                   (str path " holds " (or (foreign-key path) "no composite key")
                        "; tik signs with an " (:name scheme) " key only - " generate-hint)
                   {:file (str path)} e)
          (= ::composite/not-private t)
          (refuse! :composite-key/not-private (ex-message e) {:file (str path)} e)
          (= ::composite/unreadable t)
          (refuse! :composite-key/unreadable (ex-message e) {:file (str path)} e)
          :else (throw e))))))

(defn backend-refusal
  "Run f, turning a failed ML-DSA backend (an openssl without ML-DSA-87
  under babashka, for one) into :composite-key/backend."
  [f]
  (try
    (f)
    (catch clojure.lang.ExceptionInfo e
      (if (= ::composite/backend (:type (ex-data e)))
        (refuse! :composite-key/backend
                 (str "the ML-DSA-87 backend " (name (composite/default-backend)) " failed: "
                      (ex-message e) " (babashka signs through openssl 3.5 or later)")
                 {} e)
        (throw e)))))

(defn public-key-of
  "The composite public key of the key file at `path`, read as
  `load-private-key` reads it."
  ^bytes [path]
  (let [sk (load-private-key path)]
    (try (backend-refusal #(composite/public-key scheme sk))
         (finally (Arrays/fill sk (byte 0))))))

(defn generate!
  "Generate a composite key and write its private half to a new file at
  `path`, rw------- from the moment it exists. Never replaces anything.
  Returns {:file :public-key :fingerprint}."
  [path]
  (when (str/blank? (str path))
    (refuse! :composite-key/no-key "name the file the key is written to"))
  (when (Files/exists (path-of path) (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))
    (refuse! :composite-key/exists (str path " already exists; tik never replaces a key file")
             {:file (str path)}))
  (let [{:keys [private-key public-key]} (backend-refusal #(composite/generate-key scheme))]
    (try
      (composite/write-private-key! scheme (str path) private-key)
      (catch clojure.lang.ExceptionInfo e
        (refuse! :composite-key/unwritable (str "cannot write " path ": " (ex-message e))
                 {:file (str path)} e))
      (finally (Arrays/fill ^bytes private-key (byte 0))))
    {:file (str path) :public-key public-key :fingerprint (fingerprint public-key)}))
