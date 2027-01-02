(ns tik.cli
  "The tik CLI. babashka-first, JVM-compatible.

  Work commands:      new set dispute attach comment status explain log ls verify
  Process developer:  lint

  Conventions:
  - store root:  $TIK_ROOT or the current directory
  - actor:       --actor, else $TIK_ACTOR, else the OS user
  - fact keys:   dotted paths -> keyword vectors
  - fact values: parsed as EDN; bare words become keywords"
  (:require [clojure.string :as str]
            [tik.args :refer [parse-args switch-flags]]
            [tik.adopt :as adopt]
            [tik.admin :as admin]
            [tik.agent :as agent]
            [tik.audit :as audit]
            [tik.authoring :as authoring]
            [tik.bridge :as bridge]
            [tik.build-info :as build-info]
            [tik.cli-core :refer [*exit-fn* exit!]]
            [tik.design :as design]
            [tik.direct :as direct]
            [tik.effects :as effects]
            [tik.gallery :as gallery]
            [tik.inspect :as inspect]
            [tik.keys :as key-cmd]
            [tik.linting :as linting]
            [tik.migrate :as migrate]
            [tik.passkey :as passkey]
            [tik.quarantine :as quarantine]
            [tik.query :as query]
            [tik.ranking :as ranking]
            [tik.rederive :as rederive]
            [tik.remote :as remote]
            [tik.register-cmd :as register-cmd]
            [tik.reporter-cmd :as reporter-cmd]
            [tik.review :as review]
            [tik.self :as self]
            [tik.store-registry :as registry]
            [tik.storeops :as storeops]
            [tik.submit :as submit]
            [tik.tls-groups :as tls-groups]
            [tik.workcmd :as workcmd]
            [tik.write :as write]))

(def ^:private usage
  "tik — a process system, not a ticket system

  start here:
    tik author                       answer questions; tik writes the process
    tik new expense-approval         mint a ticket against it
    tik set <id> amount=120          record facts; the stage derives itself
    tik explain <id>                 what is missing, who can act

  tik init [--sqlite] [--hidden]                mark this directory as a store
                                                (--sqlite: single-file tik.db backend;
                                                default is the file/git store. --hidden:
                                                everything inside .tik/, e.g. above many repos).
  tik store migrate --to sqlite|file            convert this store's backend in place
                                                (where events live; `tik reprocess`
                                                moves a TICKET to newer rules)
                                                Commands find the store git-style:
                                                TIK_ROOT, else the store
                                                `tik --store <name> …` or TIK_STORE
                                                names in ~/.config/tik/stores.edn,
                                                else the nearest ancestor with
                                                .tik/ or tickets/, else here
  tik store ls [--edn]                          the stores this host's registry names
  tik store which [--edn]                       the registered store a command here
                                                acts on; exit 1 when it is not named
  tik adopt <process|template.edn>              bring a library process into this store:
            [--params <p.edn>]                  a plain definition is copied; a template
                                                (:tik/params) is filled — interactively by
                                                default, its spec driving typed prompts —
                                                expanded, linted, and written with its
                                                runbooks. The expanded EDN is authoritative
  tik new <process> [--title T] [--actor A]     mint a ticket (pins process hash);
                                                created beneath a store it inherits
                                                context as signed facts: repo=<name>
                                                from the enclosing git repo, plus any
                                                .tik-facts.edn maps on the way down
                                                (nearest wins; explicit beats auto);
                                                --repo R / --no-repo name the context
                                                instead of the working directory;
                                                refused when definitions.edn does not
                                                admit the definition (an actors file
                                                means a registered actor must have
                                                signed it); --published-only needs an
                                                actor other than the minter
  tik set <id> k=v [k=v ...] [--actor A]        assert facts (dotted keys nest)
  tik retract <id> <k> [--reason R]             withdraw a fact (no replacement)
  tik dispute <id> <k> [--reason R]             reject a fact; stage regresses by derivation
                       [--withdraw]             (--withdraw: take back the disputes YOU
                                                raised on <k>; a dispute otherwise stands
                                                until a DIFFERENT value supersedes it)
  tik diff <id> [n]                             evidence gained over the last n events
  tik attach <id> <file> [--as <path>]          attach an artifact (stored by hash);
                                                --as sets the path a guard matches on
                                                (default repro/<name>)
  tik comment <id> <text...>                    add a comment (a text blob, attached by hash)
  tik status <id> [--at <instant>]              derived stage, facts, what's next
                  [--links :stage]              (--at: the state at ANY moment;
                                                --links: only that stage's links —
                                                the header still counts them all)
  tik explain <id> [--actor A] [--edn]          what is needed to advance
                                                (--actor: only what THIS person can
                                                act on, with a count of the rest;
                                                --edn: the ADR 0016 data contract —
                                                stable plumbing; text is never stable)
  tik log <id>                                  the event history
  tik causal <id> [--edn]                       which signed events made each reached
                                                stage true (negations and time say so
                                                honestly) — the auditor's \"prove it\"
  tik ls [--all] [--long] [--where SELECTOR]    tickets with derived stages (open by
                                                default; --all includes settled);
                                                --long adds description + links;
                                                --where filters by a selector
  tik search <text...>                          ALL tickets whose title/facts hold
                                                every word (sugar for --all --where '~w …')
  tik dupes [--threshold 0.4]                   near-title lookalike report over open
                                                tickets (selection is `ls --where`)

  A SELECTOR is space-separated terms, all ANDed, each optionally `not`:
    stage=:blocked   fact:severity   fact:severity=:high   actor=seb
    disputed   conflicted   unsigned   derived-from=<hash>   ~text   (bare word)
    acts-next=:role   acts-next=seb   (who may sign a ticket's next step)
    e.g.  stage=:blocked and fact:severity=:high and not disputed

  Machine output — any lens: --edn (short for --format edn) | --format json | human
  tik whatif <id> k=v|retract:k|+PT48H ...      counterfactual: stage diff, nothing
                                                written — e.g. tik whatif 3184 sev=:low
                                                +P2D (two days pass) retract:category
  tik debug <id> | <process> [<id>]             the fixpoint with its working shown
                                                (an id alone debugs the definition the
                                                ticket PINS — same answer as status;
                                                naming a process asks about that one
                                                instead, and says so when they differ)
  tik board [<file.html>]                       the whole board as ONE dependency-free
                                                HTML file — mail it, archive it
  tik-server serve|backend|notify|mcp|webhook   the listeners live in tik-server, built
             |rederive|version                  from the same commit; `tik-server help`
                                                lists them. For one release, tik serve,
                                                backend, notify and mcp still run them
                                                through tik-server, saying so on stderr
  tik mcp-auth --origin URL [--actor A]         a signed connection assertion for the /mcp of
            [--key F] [--ttl PT15M]             the server at URL, printed as the JSON headers
                                                a headersHelper returns (TIK_ACTOR/TIK_KEY)
  tik skill verify <mcp-url|entry.json>         check the agent skills an MCP server serves:
            [--token-file F] [--signers F]      the manifest signature against the actors
                                                file, and every file against the manifest
  tik notify desktop [--config desktop.edn]    one desktop notification of what waits for
                   [--actor A]                  your review (freedesktop, replaced, never
                                                stacked); a click opens a confirming review
                                                of exactly the items it announced, or signs
                                                them with :on-click :sign
  tik dispatch run --role R --config F          watch the agent sessions of a role in this account:
             [--actor A]                        judge each one every minute and, with :mode :end,
                                                end a stalled one; with :mode :run also start, wake
                                                and end what tik dispatch plan names. Signs nothing
  tik dispatch check --role R --config F        try each configured command once, print the verdicts
  tik dispatch status --role R [--config F]     what the dispatcher last saw, the tickets to start
             [--edn | --format json]            again and those given up, the last starts, the slots
  tik dispatch retry <ticket> --role R          forget the stalled ends of a ticket, that it was
             [--config F]                       given up and its last start
  tik dispatch adopt --role R --config F        take over the starts of another starter, a JSON
             < list.json                        array of {ticket, heads, outcome}
  tik dispatch plan --role R [--readings F]     what the role's dispatcher does now: sessions to
                                                continue, end and keep, tickets to start, and why
                                                each other one waits. Starts nothing
  tik dispatch why <ticket> --role R            where one ticket stands in that answer
             [--readings F]
  tik dispatch policy --role R|every-role       the signed policy and who decided each field
  tik dispatch policy set standing|override     change fields of a record; nil removes one. An
             '{:slots 2}' --role R [--for PT4H] override ends after --for. --ticket puts a new
             [--ticket ID] [--allow-empty]      dispatch-policy ticket in force
             [--yes]
  tik dispatch policy first <ticket> --role R   take one ticket before every other new start,
             --for PT8H --note T | --drop       with a note for its session
  tik dispatch policy end|repair|retire         end the override, sign damaged records again,
             --role R [--ticket ID] [--yes]     or take a policy ticket out of use
  tik bridge email [--config F] < msg           mail in: sender->actor per config;
                                                [tik <id>] comments that ticket and
                                                tik> key=value lines become facts;
                                                else a new ticket. loop-safe, idempotent
  tik bridge imap [--config imap.edn]           poll an IMAP mailbox over TLS and ingest
                  [--watch]                     new mail: same routing, DKIM gate, and loop
                                                guards, one message at a time, skip-and-go.
                                                --watch holds the connection open (IMAP
                                                IDLE) and ingests the instant mail arrives
  tik bridge pop3 [--config pop3.edn]           same, for POP3 mailboxes (:delete false by
                                                default — dedup makes a re-fetch harmless)
  tik bridge pimdir [--config pimdir.edn]       same, from a local pimdir store (neverest's),
                    [--watch]                   read-only and lock-free, following its change
                                                feed from a cursor; --watch sweeps again
                                                whenever the store changes
  tik reporter show <pseudonym>                 resolve a mail reporter's pseudonym through
               [--table DIR | --config F]       the local table outside the store
  tik reporter forget <address|pseudonym>       delete its rows (an erasure request); the
                                                pseudonym on the tickets stops resolving
  tik reporter stats [--mailbox ID]             tickets per reporter pseudonym, resolved
                                                where a row exists, else (forgotten)
  tik bridge github [--config github.edn]       failed GitHub Actions runs -> ci-failure
                    [--delivery FILE]           tickets, one per failure streak of a
                                                workflow on a branch; a green run closes
                                                the streak. polls once, or syncs the one
                                                workflow_run delivery tik-server webhook
                                                github authenticated and handed over;
                                                a repository whose runs answer 304 to
                                                the ETag of its last sync is skipped;
                                                with :pulls, an open ticket whose
                                                github.com pr.url changed re-runs its
                                                own probe (polled only); :pulls {:reclaim
                                                :role} does what tik probe --reclaim does
  tik bridge gitlab [--config gitlab.edn]       failed GitLab pipelines -> the same
                                                ci-failure tickets; :tunnel holds an SSH
                                                port forward open for the sweep
  tik bridge redmine [--config redmine.edn]     Redmine issues -> redmine-issue tickets
                                                mirroring status, assignee and notes
  tik bridge odoo [--config odoo.edn]           Odoo project tasks -> odoo-task tickets
                                                mirroring stage, assignee and messages
  tik bridge odoo describe --model M            a model's fields as Odoo's read-only
                  [--config odoo.edn]           fields_get reports them (type, selection,
                  [--edn | --format json]       tracked), and how its profile fits
  tik bridge oidc [--registry ID] [--actor A]   identity rung 2: device-flow login ->
                  [--user U]                    a signed key-binding attestation on the
                  [--password-command C |       registry ticket; verification never
                   --password-file F]           calls the IdP. Give the password via a
                                                secret manager / file / TIK_OIDC_PASSWORD,
                                                not a literal --password (argv is public);
                                                fetches require HTTPS (loopback excepted)
  tik bridge intoto <id> <statement.json>       read an in-toto statement — a SLSA
                                                provenance, an SPDX or CycloneDX SBOM,
                                                a vuln report — as an attestation. Its
                                                predicateType maps onto the claim a
                                                guard already reads, so an
                                                :attested-within guard takes a real one.
                                                The
                                                predicate is NOT parsed: tik checks that
                                                a trusted attester said so, it does not
                                                form its own opinion about an SBOM
  tik bridge gate --from <id> --stage :s      a stage reached over there becomes a
                  --to <id> [--as name]         fact over here. The downstream never
                  [--store <name>]              reads the upstream: this bridge looks
                                                once and mints into the downstream's own
                                                log, so the guard evaluates locally and
                                                still holds after the other store is gone.
                                                A fact (what the guard reads) plus an
                                                attestation (the signature and pinned
                                                head). The upstream stage must be sticky,
                                                or the gate rests on something that can
                                                evaporate. Records the reverse link too:
                                                which tickets a release gated
  tik bridge jwks --issuer <url>                pin an issuer's signing keys: rung 2's
                  [--jwks-url U | --jwks F]     trust anchor. Fetched ONCE and committed,
                                                so a key binding stays checkable offline
                                                after the IdP is gone; re-pinning MERGES
                                                by kid and key material, so neither a
                                                rotated key nor new material under an
                                                old kid retires the key that signed an
                                                older binding
  tik bridge workload --github                  identity rung 2 for MACHINES: a pipeline
                 | --token-file F               generates a keypair per run, presents the
                 | --token-env VAR              OIDC token its platform already issues,
                 [--audience A] [--registry ID] and binds the two — so no long-lived key
                 [--public-key <key.pub>]
                                                is stored anywhere and a leaked one stops
                                                mattering when the job ends. The token is
                                                verified against the PINNED keys before
                                                the binding is written
  tik bridge oid4vci --credential vc.jwt        ingest a verifiable credential: verify
                  --registry ID                 the issuer signature against its JWKS,
                  [--jwks-url U | --jwks FILE]   mint it as a bridge-signed attestation
                                                (a VC is an attestation with an external
                                                issuer); offline-verifiable thereafter
  tik effects run [--config F] [--dry-run]      alerts out: derived transitions to
                                                slack|discord|matrix|teams|mattermost|
                                                rocketchat|googlechat|ntfy|gotify|
                                                pushover|telegram|opsgenie|alertmanager|
                                                pagerduty|webhook|email|command sinks
                                                (ADR 0019). Per-sink :template puts the
                                                message in your words ({{title}}
                                                {{stage}} {{short}} {{ticket}}). ANY sink
                                                field (a :url, :token, a :headers value)
                                                may be a secret: a literal, {:env \"NAME\"},
                                                {:command [\"pass\" \"show\" \"x\"]} (or a
                                                \"shell string\"), {:file \"/path\"}, or
                                                {:credential \"NAME\"} (systemd) — resolved
                                                at send time, so no secret sits in
                                                effects.edn; :command pipes the JSON to ANY
                                                program; email renders explain and its
                                                tik> replies close the loop
  tik rollout <process> [--parent <id>]         one ticket per member of a population (the
              [--parent-title T]                git repos under the store unless one is
              [--period <label>] [--at <inst>]  named), wired as link facts on a parent:
              [--scope C] [--retire]            a checklist whose checkmarks derive from
              [--population P]                  each child's evidence.
                                                Idempotent; re-runs report coverage.
                                                --population (or the process's
                                                :population) takes the members from
                                                populations.edn instead: a :list, or a
                                                :command printing subject[<TAB>dir]
                                                lines; the process's :subject names
                                                their fact ([:project] by default).
                                                --scope (or the process's :scope)
                                                narrows the members: exit 0 = in, 1 = out.
                                                Children whose member left are reported;
                                                --retire records [:population :left].
                                                In direct mode the working directory
                                                stands in for the store's, and a
                                                :command or :scope runs only as a script
                                                the server serves, probes/<name>
                                                --period/--at pin the claimed instant,
                                                so schedulers on separate replicas
                                                mint identical events
  tik recur <process> --period <label>          mint THIS period's ticket for a recurring
            [--title T]                         process, once: create only if no ticket
                                                already carries period=<label>, else no-op.
                                                Run it from cron/a timer — the schedule
                                                lives outside the log; tik just derives
                                                \"does this period exist yet?\" (§19)
  tik probe [<id> | --where SEL] [--command C]  auto-derive facts from the world: run
            [--reclaim ROLE]                    each repo ticket's probe (the :probe
            [--at I | --period L]               script of its process; any executable
                                                printing key=value) with cwd in that
                                                repo, or in a scratch directory when
                                                the process says :probe-cwd :scratch;
                                                changed values land as signed facts
                                                and stages derive. Idempotent. Exits 1
                                                when this host lacks what blocked a
                                                ticket for every open one needing it.
                                                --where limits the sweep to the tickets
                                                an ls selector picks (process=<name>).
                                                --reclaim names the role the probe speaks
                                                for: an unchanged value the process wants
                                                signed by ROLE is signed again when an
                                                actor outside the roles it trusts for it
                                                signed it; refused unless you hold ROLE.
                                                With an id, --edn or --format edn|json
                                                prints the outcome as one map
  tik probe <id> --server                       in direct mode, ask the server to run that
                                                probe and sign as its own actor; waits up
                                                to two minutes. Exit 0 = it ran, 1 = it did
                                                not, 3 = refused, 75 = outcome unknown
  tik next [--actor A] [--role :r] [--all]      the inbox: tickets waiting on your
                                                role first, then what unlocks the most
                                                work, escape hatches last; --actor =
                                                what I can do, grouped by ticket, --role
                                                = what a role is being waited on for
                                                (--all adds settled)
  tik next --rank <order> --role :r             the tickets the role could start, the next
           [--readings <file.edn>]              one first, each with the reason for its
                                                place; <order> = finish-first,
                                                oldest-first or an EDN file; the readings
                                                hold what only a dispatcher knows: open
                                                pull requests, slots, running and
                                                unstartable tickets. Starts nothing
  tik pack [<id>]                               consolidate settled tickets into one
                                                content-addressed pack file each —
                                                fewer inodes and git objects; verify
                                                checks every packed slice against its
                                                id; later events land loose and merge
  tik stats --by <fact> [--split <fact>]        tickets grouped by a fact's value: counts,
            [--until :stage] [--where SEL]      a breakdown by a second fact, and the time
                                                from creation to a stage (median/p90/mean)
  tik plan [<file.html>]                        the dependency-link roadmap: ready /
                                                blocked / done / cyclic, the critical
                                                path, and each item's unlock impact —
                                                derived, never stale. .html arg writes
                                                the fancy self-contained page
  tik gc [--apply]                              remove archived process definitions no
                                                ticket pins and no named definition is
                                                at (versions every ticket has been moved
                                                off with `tik reprocess`), with their
                                                signatures;
                                                dry-run by default, verify stays PASS,
                                                only historical --at degrades
  tik verify [<id>] [--changed]                 the verify ladder; no id = whole store
             [--expect-anchor <sha256>]         (--changed: skip unchanged heads —
             [--expect-register-root <fpr,…>]   drift check, not the full audit;
                                                --expect-anchor, or :anchor in the
                                                store's entry of stores.edn, pins the
                                                migration anchor: it must be in the
                                                store with a verifying witness
                                                signature, and no other anchor counts;
                                                --expect-register-root, or
                                                :register-root there, pins the role
                                                register's roots)
  tik migrate composite [--dry-run] [--edn]     ADR 0055: judge every event no composite
                                                signature covers by its SSHSIG signature
                                                and write anchors/<instant>.edn with each
                                                verdict, signed by the witness key TIK_KEY
                                                names; first lists every ticket whose
                                                stages change once only covered events
                                                count (--dry-run: only that) and prints
                                                the digest readers pin
  tik root [--witness] [--anchor]               ONE hash committing to the entire
                                                store; --witness countersigns it;
                                                --anchor adds a third-party timestamp
                                                (needs the external ots tool; optional)
  tik process sign <name> [--key K]             publish: sign the archived definition
  tik review [k=v ...] [<process>|<id> ...]     sign in one batch what waits on you alone:
         [--list] [--yes]                       unpublished definitions, and tickets whose
                                                next stage needs only your signature on
                                                recorded facts plus the k=v you pass;
                                                a pin, the :pin of a row in --list
                                                --format json, names one item only while
                                                the same facts would be signed
         [--pick]                               --pick shows each item and signs the ones
                                                you mark, in the terminal or by number
         [--batch [--touch-key K]]              --batch signs one delegation that names
                                                every fact event by its SHA-512 digest;
                                                --touch-key (or TIK_TOUCH_KEY) names
                                                the security key that adds the touch a
                                                store with :require-touch asks for
  tik agent actions|set|attest <id> --actor A   the GATED agent surface: only what the
                                                frontier admits for the role; everything
                                                else is refused with the derived reason
  tik prepare set <id> k=v --actor A            the bytes of the event `tik agent` would
          | attest <id> <claim-edn>             append for A, for A to sign with ssh-keygen
                                                -Y sign -n tik-event (a key or a key.pub
                                                ssh-agent holds); writes nothing
  tik submit <id> <event-b64> <sig-b64>         store a client-signed event once the
          [<pq-sig-b64>] [--as A]               admission gate admits it for actor A;
                                                exits 3 when it refuses anything
  tik clone <url> [dir] [--accept-trust]        a replica of a remote store (ADR 0050):
                                                pins the trust inputs it serves once
                                                accepted, then pulls and verifies every
                                                ticket. In a replica every command pulls
                                                first and submits what it wrote after;
                                                TIK_ROOT may name the URL instead
  tik sync                                      submit the outbox, pull every change
  tik outbox                                    what this replica has not submitted yet,
                                                and what the server refused and why
  tik remote trust [--accept]                   compare the served trust inputs with the
                                                pins; --accept pins the served ones
  tik remote blob <id> <hash>                   fetch one blob into the replica
  tik witness <id> [--key K]                    countersign the head(s): one signature
                                                timestamps the entire ancestry
  tik anchor                                    countersign every ticket's heads with the
                                                ML-DSA-65 key TIK_PQ_KEY names, sealing
                                                classical history when signatures.edn
                                                takes effect
  tik attest <id> <claim-edn>                   record a signed claim (kernel ignores
                                                semantics; :attested-within reads it)
  tik work record|week|cost                     work evidence (H6): telemetry claims in,
                                                machine-drafted human-signed records out,
                                                usage totals derived — never stored
  tik actor add <name> <key.pub>                register a signer (identity rung 1);
        [--namespaces tik-event,…]              a composite key names its namespaces
  tik actor check                               report actors lines that grant nothing
  tik key generate <file>                       write a new composite key (mode 0600),
                                                print its public key line
  tik key public [<file>]                       the public key line of a composite key
                                                (default --key or TIK_KEY)
  tik key sign <event-file> [--key K]           the composite signature of a prepared
                                                event's bytes, in base64, for tik submit
  tik sign <id> [--key K]                       sign your events (or set TIK_KEY to
                                                sign every write as it happens)
  tik reprocess <id> <new.edn|sha256-…>         migrate ONE ticket onto a newer version
                [--reason R] [--apply]          of its process, named by its file or by
                                                the hash of a definition the store
                                                archived (direct mode: the hash only):
                                                re-pins by hash as a signed event, so
                                                the log keeps which rules judged it
                                                when. Prints the derived-stage diff and
                                                dry-runs unless --apply
  tik export <dir>                              materialize any store as the file/git
                                                format (the audit interchange)
  tik version [--edn]                           this build: its commit and the digest of
                                                its kernel sources
  tik import <bundle.tgz|dir> [--verbose]       bring somebody else's events in: the
                                                inverse of export, and how a release
                                                that CI could not push reaches the store
                                                that cares. Union by content address, so
                                                importing twice is a no-op; every event
                                                and sidecar passes the admission gate's
                                                steps 1 to 3 (bytes, parents,
                                                signatures) before it is stored.
                                                --verify adds the actor --as A names,
                                                write-policy.edn and the definition a
                                                create or re-pin pins (definitions.edn)
  tik quarantine <id> [<event>…] --reason R     the maintainer's repair of a ticket the
                [--apply]                       store holds and a replica refuses: moves
                                                the named events, their descendants and
                                                their signatures into the store's
                                                quarantine after a signed record; by
                                                default the events a replica refuses.
                                                Dry-runs unless --apply
  tik admit <bundle.tgz|dir> [--as A] [--edn]   judge a batch by the admission gate a
                                                server runs before storing (ADR 0050):
                                                bytes, parents, signatures, actor,
                                                write-policy.edn and definitions.edn.
                                                Writes nothing; exits
                                                3 when it refuses anything
  tik bundle <id> [--out file.tgz]              ONE ticket as a portable evidence
                                                bundle: events, signatures, witness
                                                marks, pinned ruleset, verify.sh —
                                                checkable with coreutils + openssl,
                                                no tik required
  tik rederive <bundle.tgz|dir|url> [--edn]     the other half: check a bundle and
              [--expect-stage :a,:b]            recompute what its facts imply under
              [--expect-definition sha256-…]    the rules it pinned. verify.sh proves
              [--expect-bindings oidc.edn]      the bytes; this says what they add up
              [--expect-anchor <sha256>]
              [--expect-register-root <fpr,…>]
                                                to, at the instant you ask. The
                                                expectations make it a gate for a
                                                consumer's CI. Stage and definition
                                                belong together: a supplier picks the
                                                rules judging their own ticket, so a
                                                stage means something only once you
                                                pin WHICH definition. Bindings names
                                                which CI subjects may stand behind a
                                                bound key, by your policy and the
                                                issuer keys in jwks/ beside it rather
                                                than the supplier's. An anchor pin
                                                credits history only through the
                                                migration anchor you name. --serve does the same over
                                                HTTP, per request, including a badge
                                                that names the derivation rather than
                                                grading it
  tik gallery <dir>... [--out dir]              a process library as pages to READ:
              [--assets dir] [--intro f.md]
                                                every definition's shape, roles, facts
                                                and guards in prose, derived from the
                                                definition itself so a catalog cannot
                                                drift from what it describes. Templates
                                                render too — expanded with the answer
                                                sheet beside them, listing what you
                                                choose and which stages depend on it.
                                                --assets serves what those pages cite
                                                (archived bytes, signatures, actors) so
                                                a reader fetches one by its address and
                                                adopts it without cloning anything
  tik author [--from answers.edn] [--force]     guided interview -> a linted process
             [--template bug|change-request|    definition + test skeleton; no EDN
              purchase-approval] [--name N]     knowledge needed; templates are
                                                finished interviews to edit from;
                                                `author prompt` prints an LLM recipe
                                                that yields an answers.edn;
                                                `author check <answers.edn>` lints it
                                                without writing (schema + smells)
  tik roles [--edn]                             who gates what: where roles come from,
                                                every role on the open board, its
                                                effective members, and the stages
                                                waiting on its signature
  tik roles add <role> <actor> --key K          a signed edit of the store's role
  tik roles remove <role> <actor> --key K       register: who is in a role, for every
            [--touch-key T]                     ticket at once. The key is an
                                                authority's, with a touch where its
                                                entry names a security key. A
                                                definition declares which roles exist
                                                and who starts in them; the register
                                                decides who is in one today, so a hire
                                                or departure takes effect on in-flight
                                                tickets with no version bump and no
                                                per-ticket migration
  tik register init --key K [--touch-key T]     create the signed role register rooted in
            [--key K2 [--touch-key T2]]         these keys, import roles.edn and take it
            [--threshold N] [--human A=FPR,…]   into use; refuses when a member would
            [--dry-run]                         never count, and --dry-run says which
  tik register pin [--root FPR,…]               pin the register's roots for this host
                                                (:register-root in stores.edn), so a
                                                store showing another one is refused
  tik lint [<process.edn>]                      lint a process definition; with no
                                                argument, lint the STORE — open tickets
                                                missing descriptions/titles/signatures
  tik show <process|file.edn> [<id>]            draw the process as a vertical stage
                                                graph — stages, guards, forks, joins —
                                                under its hash, who published it and
                                                whether you may pin it; with a ticket,
                                                overlay its progress (✓ reached
                                                ◆ actionable · blocked); --format
                                                edn|json prints hash, publishers and
                                                pin verdict as one record instead
  tik sim <process.edn>                         live process design (scratch ticket,
                                                auto-reloading definition)
  tik test <tests.edn>                          run scripted process tests (steps in,
                                                expected stages out)")

(def known-flags
  "Every flag any command reads. Deliberately GLOBAL rather than
  per-command: the job is to refuse what nothing reads, and a flag
  misapplied to the wrong verb is inert, while a per-verb table drifts
  the moment a command grows an option and silently rejects it.

  Unknown flags cannot be tolerated, because `parse-args` gives an
  unrecognised token to `:opts` and leaves `pos` empty — and an empty
  `pos` means \"the whole store\" to `probe`, `verify`, `ls` and friends.
  `tik probe --help` therefore read as \"probe every ticket\" and wrote
  signed facts nobody asked for. A verb that can write to every ticket
  in the store has earned the stricter reading of its arguments."
  #{"accept" "accept-trust" "actor" "all" "allow-empty" "anchor" "apply" "assets" "at" "audience" "batch" "body" "by" "changed"
    "as" "client-id" "command" "config" "credential" "delivery" "derived-from" "drop" "dry-run" "edn"
    "expect-anchor" "expect-bindings" "expect-definition" "expect-register-root" "expect-stage" "facts" "for" "force"
    "format" "from" "github" "help" "hidden" "host" "human" "intro" "issuer" "jwks" "jwks-url"
    "key"
    "links" "list" "long" "mailbox" "mcp-origin" "mcp-token-file" "model" "name" "namespaces" "no-repo" "note" "origin" "out" "params" "parent" "parent-title"
    "password" "password-command" "password-file" "period" "pick" "population" "port" "pricing" "public-key" "published-only"
    "rank" "readings" "reason" "reclaim" "registry" "repo" "retire" "role" "root" "scope" "serve" "server" "sign" "signers" "socket" "split" "sqlite" "stage" "store" "surfaces" "table" "template"
    "threshold" "ticket" "title" "touch-key"
    "to" "token-env" "token-file" "ttl" "until" "user" "verbose" "verify" "watch" "webhook" "where"
    "withdraw"
    "witness" "yes"})

(defn- check-flags!
  "Refuse flags nothing reads, and valued flags given no value, naming
  them, before any command runs."
  [cmd {:keys [opts]}]
  (when-let [unknown (seq (sort (remove known-flags (map name (keys opts)))))]
    (binding [*out* *err*]
      (println (str "tik: unknown flag" (when (< 1 (count unknown)) "s") " "
                    (str/join ", " (map #(str "--" %) unknown))
                    (when cmd (str " for '" cmd "'"))))
      (println "  nothing ran — `tik help` lists every command and its flags"))
    (exit! 1))
  ;; parse-args reads a valued flag at the end of argv, or before another
  ;; flag, as true; every consumer expects a string, and a write would
  ;; sign the parser artifact into the log
  (when-let [bare (seq (sort (for [[k v] opts
                                   :when (and (true? v) (not (switch-flags (name k))))]
                               (name k))))]
    (binding [*out* *err*]
      (println (str "tik: " (str/join ", " (map #(str "--" %) bare))
                    (if (< 1 (count bare)) " need" " needs") " a value"
                    (when cmd (str " for '" cmd "'"))
                    " — nothing ran")))
    (exit! 1)))

(declare run-command dispatch-local)

(defn- dispatch
  "Run the command `cmd` with the `parsed` arguments: --help prints the usage, unknown flags are refused, and an unknown verb says so."
  [cmd parsed]
  ;; --help asks to be TOLD, never to act; on a verb whose empty
  ;; positional means "the whole store", running anyway is a write
  (when (:help (:opts parsed))
    (println usage)
    (exit! 0))
  (check-flags! cmd parsed)
  (if-let [e (when-not (direct/store-free? cmd (:pos parsed)) (direct/entry))]
    (direct/run e cmd parsed)
    (dispatch-local cmd parsed)))

(defn- dispatch-local
  "Run `cmd` against a store this host holds: a store on disk or a
  replica."
  [cmd parsed]
  ;; a replica of a remote store pulls before the verb and submits
  ;; what it wrote after (ADR 0050); any other store is left alone
  (remote/before-command! cmd parsed)
  ;; a verb may end through exit! (submit, import --verify, the bridges)
  ;; and the binary's exit! never returns, so the submit runs inside the
  ;; exit as well as after a return, once, whatever the exit code
  (let [submitted? (volatile! false)
        submit! #(when-not @submitted?
                   (vreset! submitted? true)
                   (remote/after-command! cmd parsed))
        exit-fn *exit-fn*
        result (binding [*exit-fn* (fn [code] (submit!) (exit-fn code))]
                 (run-command cmd parsed))]
    (submit!)
    result))

(defn- run-command
  "Run the verb `cmd` with the `parsed` arguments."
  [cmd parsed]
  (case cmd
      "clone"   (remote/cmd-clone parsed)
      "sync"    (remote/cmd-sync parsed)
      "outbox"  (remote/cmd-outbox parsed)
      "remote"  (remote/cmd-remote parsed)
      "init"    (storeops/cmd-init parsed)
      "store"   (storeops/cmd-store parsed)
      "rollout" (storeops/cmd-rollout parsed)
      "recur"   (storeops/cmd-recur parsed)
      "probe"   (storeops/cmd-probe parsed)
      "pack"    (storeops/cmd-pack parsed)
      "gc"      (storeops/cmd-gc parsed)
      "plan"    (query/cmd-plan parsed)
      "show"    (linting/cmd-show parsed)
      "new"     (write/cmd-new parsed)
      "adopt"   (adopt/cmd-adopt parsed)
      "set"     (write/cmd-set parsed)
      "retract" (write/cmd-retract parsed)
      "dispute" (write/cmd-dispute parsed)
      "diff"    (write/cmd-diff parsed)
      "attach"  (write/cmd-attach parsed)
      "comment" (write/cmd-comment parsed)
      "status"  (inspect/cmd-status parsed)
      "explain" (inspect/cmd-explain parsed)
      "log"     (inspect/cmd-log parsed)
      "causal"  (inspect/cmd-causal parsed)
      "ls"      (query/cmd-ls parsed)
      "stats"   (query/cmd-stats parsed)
      "next"    (ranking/cmd-next parsed)
      "search"  (query/cmd-search parsed)
      "dupes"   (query/cmd-dupes parsed)
      "whatif"  (design/cmd-whatif parsed)
      "debug"   (design/cmd-debug parsed)
      "board"   (query/cmd-board parsed)
      ;; serve, mcp, backend, notify and webhook are tik-server's verbs
      ;; (ADR 0048), resolved lazily so this namespace never links them:
      ;; the tik binary (tik.main.cli) hands them to tik-server before
      ;; dispatch, and a runtime that links both (babashka, tik.jar's
      ;; tik.main) runs them here.
      "serve"   ((requiring-resolve 'tik.serve/cmd-serve) parsed)
      ;; resolved lazily so no other verb loads the served skill's bytes;
      ;; tik.main force-requires it for the native image.
      "skill"   ((requiring-resolve 'tik.skill-verify/cmd-skill) parsed)
      "mcp"     ((requiring-resolve 'tik.mcp/-main))
      ;; resolved lazily with tik.mcp, whose identity half it is
      "mcp-auth" ((requiring-resolve 'tik.mcp-auth/cmd-mcp-auth) parsed)
      "backend" ((requiring-resolve 'tik.backend/cmd-backend) parsed)
      ;; the desktop subscriber signs reviews and is the one form of
      ;; notify the CLI runs itself
      "notify"  (if (= "desktop" (first (:pos parsed)))
                  ((requiring-resolve 'tik.desktop-notifier/cmd-desktop) (:opts parsed) (:runner parsed))
                  ((requiring-resolve 'tik.notifier/cmd-notify) parsed))
      ;; resolved lazily, so no other verb loads the supervisor
      "dispatch" ((requiring-resolve 'tik.dispatcher/cmd-dispatch) parsed)
      "webhook" ((requiring-resolve 'tik.webhook-github/cmd-webhook) parsed)
      "bridge"  (bridge/cmd-bridge parsed)
      "reporter" (reporter-cmd/cmd-reporter parsed)
      "effects" (effects/cmd-effects parsed)
      "verify"  (audit/cmd-verify parsed)
      "root"    (audit/cmd-root parsed)
      "import"  (audit/cmd-import parsed)
      "admit"   (audit/cmd-admit parsed)
      "prepare" (submit/cmd-prepare parsed)
      "submit"  (submit/cmd-submit parsed)
      "author"  (authoring/cmd-author parsed)
      "bundle"  (audit/cmd-bundle parsed)
      "rederive" (rederive/cmd-rederive parsed)
      "gallery" (gallery/cmd-gallery parsed)
      "lint"    (linting/cmd-lint parsed)
      "actor"   (admin/cmd-actor parsed)
      "key"     (key-cmd/cmd-key parsed)
      ;; `tik roles` alone is the read-only view; a positional makes it
      ;; the register's add/remove, so one noun owns one subject
      "roles"   (if (seq (:pos parsed))
                  (register-cmd/cmd-role parsed)
                  (query/cmd-roles parsed))
      "register" (register-cmd/cmd-register parsed)
      "attest"  (admin/cmd-attest parsed)
      "passkey" (passkey/cmd-passkey parsed)
      "work"    (workcmd/cmd-work parsed)
      "witness" (audit/cmd-witness parsed)
      "anchor"  (audit/cmd-anchor parsed)
      "migrate" (migrate/cmd-migrate parsed)
      "agent"   (agent/cmd-agent parsed)
      "process" (admin/cmd-process parsed)
      "review"  (review/cmd-review parsed)
      "sign"    (admin/cmd-sign parsed)
      "reprocess" (admin/cmd-reprocess parsed)
      "quarantine" (quarantine/cmd-quarantine parsed)
      "export"  (audit/cmd-export parsed)
      "version" (build-info/cmd-version parsed)
      "sim"     (design/cmd-sim parsed)
      "test"    (design/cmd-test parsed)
      ("help" "--help" "-h" nil) (println usage)
      (do (println (str "tik: '" cmd "' is not a command — the full list:\n"))
          (println usage))))

(defn- guidance
  "What to DO about a kernel rejection. The kernel names what it refused,
  in the only language it speaks; a person at a terminal needs the next
  move, and that belongs out here in the porcelain."
  [{:keys [reason value]}]
  (case reason
    :canonical/unsupported-type
    (str "  " (pr-str value) " has no byte-stable written form — decimals,"
         " ratios and\n  bigdecimals print differently across runtimes, so a"
         " signed event cannot\n  carry one. Record the text instead"
         " (key=\"" value "\"), or use a whole\n  number in the smallest unit"
         " (cents, minutes, bytes).")

    :mail/msgid-collision
    (str "  a Message-ID is chosen by the sender, so this one is either"
         " reused or\n  crafted. The message was NOT recorded; decide whether"
         " it belongs on that\n  ticket and ingest it with an explicit"
         " X-Tik-Ticket header if so.")

    :forge/unreachable
    (str "  nothing was written. Check the URL and the network; a TLS failure"
         " means\n  the server's certificate does not chain to a CA this host"
         " trusts.")

    nil))

(defn- store-prefix
  "argv split into the store name a leading `--store <name>` (or
  `--store=<name>`) gives and the rest. Only a flag BEFORE the verb names
  the store: after it, `--store` is the verb's own option (notify, the
  bridges). A leading `--store` without a name is an empty string, which
  the caller refuses."
  [argv]
  (let [[a b & more] argv]
    (cond
      (= "--store" a) (if (and (string? b) (not (str/starts-with? b "--")))
                        [b (vec more)]
                        ["" (vec (rest argv))])
      (and (string? a) (str/starts-with? a "--store=")) [(subs a 8) (vec (rest argv))]
      :else [nil (vec argv)])))

(defn- dispatch-guarded
  "dispatch with the standard escape handling every entry point shares:
  an ex-info becomes its own one-line message (the kernel already words
  its rejections), anything else a this-is-a-bug line — both exit 1 via
  exit!, so the caller (binary vs in-process runner) decides whether
  that ends the process or is captured. The exit SIGNAL that exit! may
  throw in-process is re-thrown untouched, never reworded as a command
  error. Argument parsing runs INSIDE the guard, so a hostile argv
  (a non-string element from an embedder) fails well like any other
  input, on both entry points. TIK_DEBUG=1 rethrows for developers.

  `io` holds the implementations a command reaches the outside world
  through, merged into the parsed arguments: :runner, the
  briko.process Runner every program a command starts runs through (nil
  for the local runner), and :transport, the briko.http Transport its
  webhooks are sent through (nil for the JDK client)."
  [argv io]
  (letfn [(run [] (let [[store-name argv] (store-prefix argv)
                        [cmd & more] argv]
                    (when (or (= "" store-name) (and store-name (nil? cmd)))
                      (throw (ex-info "--store needs a store name before the command: tik --store <name> <command> …"
                                      {:reason :registry/bad-name})))
                    (binding [registry/*selected* store-name]
                      (dispatch cmd (merge (parse-args (vec more))
                                           (select-keys io [:runner :transport]))))))]
    (if (System/getenv "TIK_DEBUG")
      (run)
      (try
        (run)
        (catch clojure.lang.ExceptionInfo e
          (if (contains? (ex-data e) ::exit)
            (throw e)
            (do (binding [*out* *err*]
                  (println (str "tik: " (ex-message e)))
                  (when-let [g (guidance (ex-data e))] (println g))
                  (when-let [file (:file (ex-data e))]
                    (println (str "  in: " file))))
                (exit! 1))))
        (catch Throwable e
          (binding [*out* *err*]
            (println (str "tik: unexpected error ("
                          (.getSimpleName (class e)) "): "
                          (or (ex-message e) "no message")))
            (println "  this is a bug in tik — TIK_DEBUG=1 shows the trace"))
          (exit! 1))))))

(defn- check-tls-groups!
  "Say on stderr when a -Djdk.tls.namedGroups of this process has no
  effect, and exit 2 when `argv` runs a server verb, as tik-server does."
  [argv]
  (when-let [problem (tls-groups/problem)]
    (let [server? (self/server-form (second (store-prefix argv)))]
      (binding [*out* *err*]
        (println (str "tik: " (if server? "refusing to start: " "warning: ") problem)))
      (when server? (exit! 2)))))

(defn -main
  "The binary entry point: dispatch with the shared escape handling,
  every exit! terminating the process (the default *exit-fn*)."
  [& args]
  (check-tls-groups! args)
  (dispatch-guarded (vec args) {}))

(defn run-argv-to
  "Run one CLI invocation in process with its stdout and stderr going to
  the writers `out` and `err` as it runs, every exit! trapped into the
  returned exit code instead of terminating. A long-running verb (serve,
  a watching bridge) streams through this; run-argv captures instead.

  argv must be a sequence of strings; a non-string element is a caller
  error answered as a clean exit-1 result, never a raw NPE from the
  parser (the fail-well contract reaches the embedding seam too).

  `io` is dispatch-guarded's: {:runner r} runs every program the command
  starts through the briko.process Runner r, {:transport t} sends its
  webhooks through the briko.http Transport t."
  ([argv out err] (run-argv-to argv out err {}))
  ([argv out err io]
  (let [code (volatile! 0)]
    (binding [*out* out
              *err* err
              *exit-fn* (fn [c]
                          (vreset! code c)
                          (throw (ex-info "tik exit" {::exit c})))]
      (if-not (and (sequential? argv) (every? string? argv))
        (do (vreset! code 1)
            (binding [*out* *err*]
              (println "tik: run-argv requires a sequence of string arguments")))
        (try
          (dispatch-guarded argv io)
          (catch clojure.lang.ExceptionInfo e
            ;; the only ex-info that reaches here is the exit signal —
            ;; dispatch-guarded handles every real command escape and
            ;; re-throws this one; @code already carries the exit value
            (when-not (contains? (ex-data e) ::exit)
              (vreset! code 1))))))
    @code)))

(defn run-argv
  "The IN-PROCESS entry point beside -main: run one CLI invocation with
  the exact same dispatch and escape handling, but stdout/stderr are
  captured and every exit! — a command's own die/refuse, or the escape
  handler's — is trapped into an exit CODE instead of terminating.
  Returns {:exit int :out string :err string}. The MCP server (and any
  embedder) reuse the whole CLI through this, no subprocess. `io` is
  run-argv-to's."
  ([argv] (run-argv argv {}))
  ([argv io]
   (let [out (java.io.StringWriter.)
         err (java.io.StringWriter.)
         code (run-argv-to argv out err io)]
     {:exit code :out (str out) :err (str err)})))























