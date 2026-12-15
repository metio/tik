---
type: decision
status: accepted
date: 2026-12-04
title: an IMAP mailbox reads named folders and prefix patterns of its own account, resolved on every read, and IDLEs on its first folder while reading the others on every wake
supersedes: null
---

# ADR 0053: an IMAP mailbox reads named folders and prefix patterns, and IDLEs on one

## Decision

Proposed on 2026-12-04 and accepted by the maintainer on 2026-12-13. It is implemented under ticket
03439e68 of the metio store, in `tik.imap` and `tik.mailbox`. A mailbox
of `bridge imap` reads several folders of one account from one config
entry, so a provider that files plus-addressed mail into one folder per
tag (Migadu delivers `suppliers+apple@` into a folder named `apple`) is
read without a config change per tag. The pimdir bridge of ADR 0051 takes
the same entry shape for its `:collections`. Each choice names the
alternatives, ranked by security first, then extensibility and re-use,
then performance.

### Folder entries

**`:imap {:folders [...]}` is a non-empty vector of folder names and
prefix patterns, a pattern being a string whose only `*` is its last
character.** `"suppliers/*"` names every folder whose decoded name starts
with `suppliers/`, and `"*"` every folder of the account. `:folders`
replaces `:mailbox`, which keeps its meaning of one folder; a config
giving both is refused. A name twice, a `*` anywhere but at the end, a
blank entry and a control character are refused when the config loads.

1. **Explicit names keep their strict errors.** An explicit folder that
   the server will not SELECT fails the poll of that mailbox, as `:mailbox`
   does, and a watch reconnects with backoff and says why.
2. **A pattern that matches nothing is reported on stdout and is no
   error.** A tag folder exists only once the first mail for that tag
   arrived.
3. **Patterns are resolved on every read.** A poll, and every wake of a
   watch, asks LIST and NAMESPACE anew, so a folder that appears between
   two reads is read from the next one on. A mailbox without patterns
   never sends LIST.

Declined: IMAP's own LIST wildcards (`*`, `%`) sent to the server. Their
matching crosses hierarchy levels in server-specific ways, and a server
answering more than was asked would decide what tik reads. tik lists
every folder once and matches the prefix itself, on decoded names.
Declined: regular expressions, which the authserv-id patterns showed to
need a sanitiser of their own; a prefix answers the tag-folder case.

### The account's own folders only

**A pattern matches only selectable folders of the account's personal
namespace.** The namespaces come from NAMESPACE (RFC 2342); a folder
belongs to the longest namespace prefix it starts with, and it is the
account's own only when that namespace is personal and no other-users or
shared namespace has a prefix as long. INBOX is always the account's own.
A server without NAMESPACE has the personal namespace `""` alone.
Folders flagged `\Noselect` or `\NonExistent` are skipped. So `"*"` never
reaches `Shared/…` or `Other Users/…` on a Dovecot server, and
`"Shared/*"` matches nothing and is reported.

Declined: trusting LIST alone. A server lists other users' and shared
folders the account may read, and reading one would credit mail sent to
somebody else's address to this mailbox's process.

### Names on the wire

**Folder names are modified UTF-7 (RFC 3501 5.1.3) on the wire and
decoded text in the config and the output.** A pattern is matched against
decoded names; a folder is SELECTed by the exact name the server listed,
as an IMAP quoted string with `\` and `"` escaped, and a listed name sent
as a literal is read from it. A listed name that is not valid modified
UTF-7 is reported and never read, and a name that cannot be quoted
(an octet outside printable ASCII) is refused before it is sent, so a
name never splits a command line. Output names a folder with `pr-str`, so
no folder name writes a control sequence into the log.

### Every message as before

Each message of each folder goes through `ingest-one!` alone: the DKIM
gate at the pinned authserv-id, isolation of one message's failure, dedup
by content address and the loop guards are unchanged. With `:folders`, a
message is named `"<folder>":<uid>` in the output, since a UID is unique
only within its folder.

### Watching several folders

**A watched mailbox holds one connection and IDLEs on its first folder;
every wake, pushed or timed out, re-resolves the patterns and reads every
folder from its UID cursor.** The IDLE wait is `:poll-ms`, by default 25
minutes for a mailbox that reads one folder and 5 minutes for one with
several folders or a pattern. Mail in the first folder arrives at once;
mail in the others, and a newly created folder, within one wait.

Each folder keeps a cursor, its UIDVALIDITY and the next UID, across
reconnects. The first visit, and a visit after the server changed the
UIDVALIDITY, sweeps the folder with `:search` (`UNSEEN` by default);
every later visit fetches the UIDs from the cursor on, read or unread.
Mail that arrives while the watch reads another folder or is
disconnected is fetched on the next visit, and a wake that carries no
push still reads.

Declined, ranked:

1. **One IDLE connection per resolved folder, with a cap.** Push for
   every folder, at the cost of one TLS connection and one login per
   folder. The folder count grows with every supplier tag, servers limit
   the connections of one user from one address (Dovecot's
   `mail_max_userip_connections` defaults to 10), and a cap leaves the
   folders beyond it to polling anyway. Starting and stopping connections
   as patterns resolve differently would add a supervisor whose failures
   are hard to see. An operator who needs push on a second folder can
   give it its own `:mailboxes` entry with the same account.
2. **NOTIFY (RFC 5465).** One connection with push for many folders, but
   few providers offer it, and it was not checked whether Migadu does. It
   can replace the timed reads later without changing the config.
3. **Polling every folder without IDLE.** Simplest, but it gives up the
   immediate delivery the inbox has today.

### POP3

**`bridge pop3` refuses `:folders` and `:mailbox` in its `:pop3` block.**
POP3 reads the one mailbox of an account and has no folders, so an
entry that names folders is a config written for IMAP and is refused
with a message that says so, rather than ignored.
