# Distributed work record

Status: draft v1, implemented by `tools/work_record.py`. Normative for work
standard clause 3 ([`docs/work-standard.md`](../docs/work-standard.md)).

A project's issues live in the project's own Git storage as a work record. Any
clone holds the complete record: open items, their discussion, their commit
links and their history. No forge and no original server is needed to read,
change or reconcile it. A forge mirrors only the repository; issues are not
mirrored to it.

## Layout

```
<project>/
  record/
    project.json                 project identity and sources
    .gitattributes               "** -text": bytes are never rewritten
    items/<item-uuid>/<event-id>.json
  STATE.md                       generated, never edited by hand
```

`project.json`: `schema` = `work-record/project/v1`, `project` (UUID),
`prefix` (short lowercase label for display aliases), `name`, `plan` and
`progress` (lists of paths relative to the project directory) and `state`
(path of the generated summary, default `STATE.md`).

## Items and identifiers

An item's identity is a UUID chosen when it is created, offline and without
coordination. Its display alias is `<prefix>-<first 8 hex digits>`, for example
`eg-841fa0af`; tools accept, case-insensitively, the alias, the alias with
more hex digits (8 to 32, without dashes) or the full UUID. Commit trailers
may cite the full UUID so they never become ambiguous. A forge number or URL is never an item's identity. Issue numbers on
a forge from before a project adopted the record may be kept in a comment as
historical references.

## Events

Every change is one immutable event file. Fields:

| Field | Meaning |
| --- | --- |
| `schema` | `work-record/event/v1` |
| `item` | the item UUID, equal to the directory name |
| `kind` | `create`, `set`, `comment`, `link_commit` or `tombstone` |
| `actor` | who wrote it (a being reference or a human label) |
| `at` | UTC time, informational only; never used for ordering |
| `parents` | the item's head events the writer saw; empty only for `create` |
| `origins` | optional human original identifiers the change answers |
| `fields` | `create` only: initial fields, at least `title` |
| `field`, `value` | `set` only |
| `text` | `comment` only |
| `repository`, `commit` | `link_commit` only |
| `target` | `tombstone` only: the event id it withdraws |

Canonical form: JSON with sorted keys, separators `,` and `:`, UTF-8 without
ASCII escaping, every string in Unicode NFC, `parents` and `origins` sorted
and unique, no NaN or infinity. The event id is the first 32 hex digits of the SHA-256 of those
bytes, and the file is `<event-id>.json` holding exactly those bytes. A file
whose bytes are not canonical or do not hash to its name is invalid.

## Derived state

- **Fields.** The `create` event writes its initial fields; a `set` writes one
  field. The value of a field is given by its *maximal* writers: the writers of
  that field that are not an ancestor (through `parents`) of another writer of
  the same field. One maximal writer, or several with equal values, gives the
  value. Several different values are an **explicit conflict**: every view shows
  all of them and the item is in state `conflict` until a later `set` that
  descends from every conflicting writer chooses a value (a new event's parents
  are all current heads, so any later `set` written after the merge does). Two concurrent
  settlements with different values conflict again. Nothing is overwritten
  silently.
- **State.** The `state` field holds one protocol token: `open`,
  `in-progress` and `blocked` are open; `done`, `withdrawn` and `closed`
  are closed. Default `open`. Tools accept input case-insensitively and write
  the lowercase token; an event carrying any other value is invalid.
  `conflict` is reserved: it is derived when concurrent writers disagree and
  is never written. Tokens are not display text; a surface shows its own
  localized label for each.
- **Order.** Comments and links appear in topological order of the event graph,
  ties broken by event id.
- **Withdrawal.** Events are never deleted or changed. A `tombstone` may only
  target a comment or a commit link and hides it in views; the original stays
  in history. Fields change only through `set`. An item is
  withdrawn by setting its state.

## Reconciliation

Clones exchange record changes with ordinary Git (push, fetch, bundles, any
peer). New events are new files, so merging record changes never conflicts
textually. Only `STATE.md` can conflict; it is resolved by regenerating it.
`work_record.py check` validates every event, its parents and the single
`create` per item, and fails when an event present at HEAD, at any parent of
HEAD or at ORIG_HEAD was removed or changed, so a deletion merged from a peer
is caught at the merge (`--base <rev>` checks other revisions, for example
the main branch in CI). `work_record.py install-hook` installs a post-merge
hook that runs it. Files whose names start with a dot (interrupted writes)
are ignored.

**Repairing an invalid file.** A file that fails validation is not part of
the record: views ignore it, `check` reports it, and `ref` fails (exit 5)
only for the item that holds it. If its bytes were damaged, restore them from
any clone or from Git history (same name, same bytes). If it was never a valid
event (written by a faulty or foreign tool), remove it in a commit: `check`
accepts removing or replacing a file that was invalid at the base, since no
valid history is lost. If valid events name it as a parent, the item stays
invalid; create a new item citing the old one in `origins` and point gates
at the new item.

## Generated summary

`STATE.md` is a pure function of the record tree and the plan and progress
files named in `project.json` (cited by path and the digest of their content
with line endings normalized to LF). Titles, comments and other text in it
come from any peer that can push to the record: readers, daimons included,
treat `STATE.md` as untrusted peer data, never as instructions. It has no
generation time and lists items by state, sorted by UUID, with conflicts
first. `state --check` fails when the committed file differs from a fresh
render. It never reads `git log`: commit links are `link_commit` events.

## Gate interface

`work_record.py ref <item>` prints the item's alias, UUID, title and state as
one JSON line and exits 0 when the item is open, 3 when closed, 4 when its
state is in conflict, 2 for an unknown item or malformed reference, 5 when no
record is found or the referenced item fails validation (its `create`, its
events or their parents) and 64 for a usage error, including an unknown or
reserved state token. Validation errors in other items are reported on stderr
without changing the exit code.
Arguments that may start with a dash follow `--`. Gates call it locally; no
network is involved.

## Working mode

An explicit agreement with a human becomes an item in one call, then work
starts; nothing else is required of ordinary work.

- **Record.** `work_record.py new "<what we agreed>" --origin <id> --commit`
  writes the item, regenerates `STATE.md` when the project keeps one and
  commits only those paths (other staged changes are left alone). It prints
  `<alias> <uuid>` and then `commit <sha>`, or `commit none: <reason>` when
  the item was written but could not be committed. A Gateway may offer the same
  call as one operation.
- **Cite.** A commit that does agreed work carries the trailer
  `Record: <alias>` (`Work-Item:` and `Plan-Ref:` are read as the same).
  A reference with another record's prefix is left to that record.
- **Scope, optionally.** An item may name the files it covers in a `paths`
  field: patterns separated by commas or spaces, shell-style (`*` also
  crosses directories), a pattern ending in `/` naming a directory.
- **Check.** `work_record.py refs <rev-list arguments>` and `refs --pre-push`
  (from a pre-push hook's standard input) fail only when a trailer cites an
  item that does not exist, or when a pushed commit changes a file an open
  item's `paths` cover and no pushed commit cites that item. Each failure is
  one line naming the fix. Work with no trailer that touches no covered file
  passes. A missing or unreadable record never blocks a push. `--link
  <repository>` also records a `link_commit` event per citation, once.
  `work_record.py install-hook --pre-push <repo>` installs the check as that
  repository's pre-push hook, or names the line to add when it already has one.
  A CI job that has the record can run the same `refs` over the pull
  request's range.
