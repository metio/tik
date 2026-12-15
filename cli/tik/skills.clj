;; SPDX-FileCopyrightText: The tik Authors
;; SPDX-License-Identifier: 0BSD
(ns tik.skills
  "The agent skills tik serves over MCP (the Skills extension,
  io.modelcontextprotocol/skills), and the signed manifest that lets our
  own tooling check what an agent received.

  The one source is the repository's `skills/` tree, which is a classpath
  root: `skills/tik/SKILL.md` is the resource `tik/SKILL.md` on babashka,
  on the JVM and in the uberjar. The file list is taken from the
  directory when this namespace is compiled, and the bytes are read when
  it loads; the native image initializes it at build time, so the bytes
  live in the image heap and no resource is read at run time.
  briko.skill-catalog builds the catalog from them and serves it.

  A manifest lists every file of a skill with its sha256 digest and size,
  as the extension demands. Those digests only say the bytes match the
  manifest, so the manifest is also signed: the canonical bytes of
  briko.skill-manifest are signed with the serving actor's composite key
  under the context string `tik-skill-manifest` (ADR 0055), and the
  signature travels in the skill entry's `_meta` under
  `wtf.metio/skill-manifest` as

    {\"format\" \"skill-manifest-composite-v1\" \"signed\" true
     \"context\" \"tik-skill-manifest\" \"actor\" … \"key\" <fingerprint>
     \"signature\" <base64>}

  The key is named by its fingerprint, because a composite signature does
  not name its key. Without a key, or with a key that is not composite,
  the entry says it is unsigned and why, so a missing signature is never
  silent. A verifier still reads the SSHSIG format `skill-manifest-v1`,
  which kajero serves and tik servers served before ADR 0055."
  (:require [briko.skill-catalog :as catalog]
            [briko.skill-catalog.tree :as tree]
            [briko.skill-manifest :as sm]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [tik.event-signature :as event-signature]
            [tik.object-signature :as object-signature])
  (:import (java.util Base64)))

(def meta-key
  "The `_meta` key of a skill entry that carries the manifest signature,
  shared with kajero so one verifier checks both (reverse DNS of
  metio.wtf, as MCP's `_meta` prefix rule asks)."
  sm/meta-key)

(def signature-namespace
  "The context string of manifest signatures, so no event, definition or
  witness signature can pass as a manifest signature. A composite key
  signs manifests only when `actors` grants it this context."
  object-signature/skill-manifest-context)

(def composite-format
  "The `format` of a composite manifest signature in `_meta`."
  "skill-manifest-composite-v1")

(def accepted-namespaces
  "Namespaces a verifier accepts: one per product (tik, kajero), so one
  verifier checks both while a signature made for any other purpose is
  refused before the key is looked at."
  #{"tik-skill-manifest" "kajero-skill-manifest"})

(def ^:private skill-file catalog/skill-file)

(def max-files
  "The most files a skill may hold: the extension's own ceiling (servers
  SHOULD NOT exceed it)."
  512)

(def max-skill-bytes
  "The most bytes a skill may hold: the extension's own ceiling."
  (* 16 1024 1024))

(def limits
  "What a manifest may declare, in serving, signing and verifying: the
  extension's ceilings, with one file allowed to be the whole skill."
  {:max-files max-files :max-file-bytes max-skill-bytes :max-skill-bytes max-skill-bytes})

;; ------------------------------------------------------------ the catalog

(defmacro ^:private tree-paths
  "The relative paths of every file under the classpath directory
  `skill`, listed when this namespace is compiled. Compilation always
  sees the directory itself (babashka and the JVM read `skills/` from the
  checkout, the uberjar build compiles before it copies the skills in),
  so the list holds no matter how the bytes are later read.

  briko.skill-catalog.tree lists the directory, so a symbolic link, a
  file that is not regular, a name a skill may not serve or more than
  `max-files` entries stop compilation instead of being served.

  The skill `tik` shares its classpath prefix with the tik namespaces. A
  directory that also holds this namespace's own source is a merged
  class directory, and listing it would serve the sources as skill
  files, so compilation stops there instead."
  [skill]
  (let [url (or (io/resource (str skill "/" skill-file))
                (throw (ex-info (str "skills/" skill "/" skill-file " is not on the classpath")
                                {:reason :skills/not-on-classpath})))
        dir (.getParentFile (io/as-file url))]
    (when (.exists (io/file dir "skills.clj"))
      (throw (ex-info (str dir " holds both the skill " skill " and tik's sources;"
                           " copy skills/ into a class directory only after compiling")
                      {:reason :skills/merged-directory})))
    (tree/tree dir {:max-entries max-files})))

(defn- read-resource
  "The bytes of the classpath resource `path`."
  ^bytes [path]
  (with-open [in (io/input-stream (or (io/resource path)
                                      (throw (ex-info (str "resource missing: " path)
                                                      {:reason :skills/not-on-classpath}))))]
    (.readAllBytes in)))

(defn- classpath-files
  "The files of the classpath skill `skill` at `paths`, relative path to
  bytes."
  [skill paths]
  (into {} (for [p paths] [p (read-resource (str skill "/" p))])))

(def catalog
  "Every skill this build serves, as a briko.skill-catalog catalog."
  (catalog/catalog {"tik" (classpath-files "tik" (tree-paths "tik"))} limits))

;; --------------------------------------------------------- the manifest

(defn canonical-bytes
  "The bytes a manifest signature covers, or nil when the manifest
  cannot be encoded without ambiguity under `limits` (see
  briko.skill-manifest)."
  [entry]
  (when-not (sm/problem entry limits)
    (sm/canonical-bytes entry limits)))

(defn sign-manifest
  "The `_meta` value for the manifest `entry`: signed with the composite
  key in the key file `key` as `actor`, or an explicit unsigned marker
  naming the reason when no key is configured or signing failed."
  [entry {:keys [key actor]}]
  (cond
    (str/blank? key) (sm/unsigned "no signing key is configured (TIK_KEY is unset)")
    (str/blank? actor) (sm/unsigned "no actor is configured to sign as")
    :else
    (try
      (let [{:keys [signature fingerprint]}
            (object-signature/sign key signature-namespace (sm/canonical-bytes entry limits))]
        {"format" composite-format "signed" true "context" signature-namespace
         "actor" actor "key" fingerprint
         "signature" (.encodeToString (Base64/getEncoder) ^bytes signature)})
      (catch Exception e
        (sm/unsigned (str "signing with TIK_KEY failed: " (or (ex-message e) (.getName (class e)))))))))

;; --------------------------------------------------------- verification

(defn- composite-verdict
  "The verdict on the composite manifest signature `marker` of `entry`
  against the composite keys `actors` (the text `signers`) registers."
  [signers entry marker]
  (let [{:strs [signed context actor key signature]} marker
        problem (sm/problem entry limits)
        sig (when (and (string? signature) (re-matches #"[A-Za-z0-9+/]+={0,2}" signature))
              (try (.decode (Base64/getDecoder) ^String signature)
                   (catch IllegalArgumentException _ nil)))]
    (cond
      problem {:verdict :malformed :reason problem}
      (not= #{"format" "signed" "context" "actor" "key" "signature"} (set (keys marker)))
      {:verdict :malformed :reason "a composite manifest signature names format, signed, context, actor, key and signature only"}
      (not (true? signed)) {:verdict :malformed :reason "a composite manifest signature is signed"}
      (not= signature-namespace context)
      {:verdict :malformed :reason (str "not an accepted skill-manifest context: " (pr-str context))}
      (not (and (string? actor) (seq actor) (string? key) (re-matches #"[0-9a-f]{64}" key) sig))
      {:verdict :malformed :reason "a signed value needs an actor, a key fingerprint and a base64 signature"}
      :else
      (let [{:keys [verdict] signer :actor}
            (object-signature/judge (event-signature/registry signers) signature-namespace
                                    {:fingerprint key :message (sm/canonical-bytes entry limits)
                                     :signature sig})]
        (if (and (= :verified verdict) (= actor signer))
          {:verdict :verified :actor actor :namespace signature-namespace}
          {:verdict :bad-signature :actor actor
           :reason (if (= :verified verdict)
                     (str "the key is registered for " signer ", not " actor)
                     (str "the signature " (object-signature/verdict-text verdict)))})))))

(defn verify-entry
  "Judge one skill entry (string keys, as parsed from JSON) against the
  `actors` text `signers`:

    {:verdict :verified :actor a :namespace ns}
    {:verdict :unsigned :reason r}   the server said it holds no signature
    {:verdict :missing}              no manifest signature in _meta at all
    {:verdict :malformed :reason r}  the manifest or the marker cannot be
                                     read, or names a context or namespace
                                     that is not accepted
    {:verdict :bad-signature}        the signature does not verify for its
                                     actor, or no reader could judge it

  A composite signature (`composite-format`) counts when `actors`
  registers the key it names for its actor with `tik-skill-manifest`; an
  SSHSIG one (`skill-manifest-v1`) when a principal `actors` registers
  made it in one of `accepted-namespaces`. Only :verified passes."
  [signers entry]
  (let [marker (when (map? entry) (get-in entry ["_meta" meta-key]))]
    (if (and (map? marker) (= composite-format (get marker "format")))
      (composite-verdict signers entry marker)
      (let [v (sm/verify signers entry {:namespaces accepted-namespaces :limits limits})]
        (case (:verdict v)
          :wrong-namespace {:verdict :malformed
                            :reason (str "not an accepted skill-manifest namespace: " (pr-str (:namespace v)))}
          :unchecked {:verdict :bad-signature :actor (:actor v)}
          v)))))

(def check-file
  "nil when the bytes match the manifest line for `uri` in `entry`
  (string keys), else the reason."
  sm/check-file)

(defn content-bytes
  "The raw bytes of one `resources/read` contents item (string keys):
  `text` as UTF-8, `blob` base64-decoded, or no bytes when it holds
  neither."
  ^bytes [item]
  (or (sm/content-bytes item) (byte-array 0)))
