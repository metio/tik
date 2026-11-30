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
  briko.skill-manifest are signed with the serving actor's key in the
  SSHSIG namespace `tik-skill-manifest`, and the signature travels in the
  skill entry's `_meta` under `wtf.metio/skill-manifest`. Without a key
  the entry says it is unsigned and why, so a missing signature is never
  silent."
  (:require [briko.skill-catalog :as catalog]
            [briko.skill-catalog.tree :as tree]
            [briko.skill-manifest :as sm]
            [clojure.java.io :as io]
            [clojure.string :as str]))

(def meta-key
  "The `_meta` key of a skill entry that carries the manifest signature,
  shared with kajero so one verifier checks both (reverse DNS of
  metio.wtf, as MCP's `_meta` prefix rule asks)."
  sm/meta-key)

(def signature-namespace
  "The SSHSIG namespace of manifest signatures. `actors` lines grant
  `tik-*`, so the serving actor's registered key covers it, and no event,
  definition or witness signature can pass as a manifest signature."
  "tik-skill-manifest")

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
  "The `_meta` value for the manifest `entry`: signed with `key` as
  `actor`, or an explicit unsigned marker naming the reason when no key
  is configured or signing failed."
  [entry {:keys [key actor]}]
  (if (str/blank? key)
    (sm/unsigned "no signing key is configured (TIK_KEY is unset)")
    (try
      (sm/sign entry {:key-file key :actor actor :namespace signature-namespace :limits limits})
      (catch Exception e
        (sm/unsigned (str "signing with TIK_KEY failed: " (or (ex-message e) (.getName (class e)))))))))

;; --------------------------------------------------------- verification

(defn verify-entry
  "Judge one skill entry (string keys, as parsed from JSON) against the
  allowed-signers text `signers`:

    {:verdict :verified :actor a :namespace ns}
    {:verdict :unsigned :reason r}   the server said it holds no signature
    {:verdict :missing}              no manifest signature in _meta at all
    {:verdict :malformed :reason r}  the manifest or the marker cannot be
                                     read, or names a namespace that is
                                     not one of `accepted-namespaces`
    {:verdict :bad-signature}        the signature does not verify for its
                                     actor, or no reader could judge it

  Only :verified passes."
  [signers entry]
  (let [v (sm/verify signers entry {:namespaces accepted-namespaces :limits limits})]
    (case (:verdict v)
      :wrong-namespace {:verdict :malformed
                        :reason (str "not an accepted skill-manifest namespace: " (pr-str (:namespace v)))}
      :unchecked {:verdict :bad-signature :actor (:actor v)}
      v)))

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
