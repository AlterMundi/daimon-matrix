# Daimon work standard

This document states what "on the standard" means for every topic of every
daimon, and marks for each clause what exists today and what is still a gap.
It gathers rules that are defined in more detail elsewhere: the
[topic contract](topic-contract.md), the
[project contract](project-contract.md), the Tribe conversation and membership
specifications and the shared Skills commons. Where this document and one of
those disagree, the detailed source wins and this document is corrected.

Status markers used below:

- **Exists**: implemented in the owning component and in production use.
- **Partial**: implemented in part, or implemented but not yet qualified on a
  real topic.
- **Gap**: specified here, not implemented.

The status reflects the state when this document was last edited (see its Git
history). Each daimon's actual deployment and per-topic inventory live in its
private operations record, not here.

## Summary

| Clause | Status |
| --- | --- |
| 1. Permanent topic workspace | Exists for new topics; Partial for existing topics |
| 2. Repositories as own checkouts with a project link | Partial |
| 3. Distributed issue record | Partial |
| 4. Topic created complete by Gateway | Partial |
| 5. Mailbox messaging with the echo in the general conversation | Partial |
| 6. Standing identity block | Partial |
| 7. Shared skills parity | Partial |
| 8. Leftovers cleaned by the procedure that made them | Partial |

## 1. Permanent topic workspace

**Rule.** Every topic has one permanent workspace, allocated by Gateway under
the owner's workspace root and named from the topic title and its stable
identifiers. Renaming the topic keeps the folder. The execution directory
(working directory of every harness that serves the topic) and the per-turn
output directories are inside that workspace and are resolved once per topic.
A topic never runs inside a checkout shared with other topics or with the
canonical repository.

**Exists.** Gateway allocates the workspace with an ownership marker when a
topic is created and the owner has a configured workspace root; a new empty
Claude or Codex topic starts in it. The owner can read and adopt a topic's
workspace through Gateway's owner control (`topics workspace status` and
`adopt`). Per-turn output directories are created inside the workspace.

**Partial.** Topics created before the workspace root existed, or created
with a shared-directory binding, still execute in a shared checkout. Gateway
has a migration operation for them (`topics workspace plan`, `prepare`,
`commit`, `abort`): it adopts the folder, prepares the checkout and
`CONTINUITY.md`, then switches the working directory of an idle topic in one
transaction while keeping the same native session. For Claude, the next turn
relocates the native transcript to the new directory and resumes the same
session. Only Claude and Codex topics are supported; fixed portable profiles
and other harnesses are refused. On the first body migrated, Claude topics
with an existing native session kept their resident console and transcript in
the old directory after the commit; the
[tidy runbook](runbooks/topic-workspace-tidy.md) holds those migrations as a
stop condition and gives the repeatable per-body procedure and its read-only
audit.

## 2. Repositories: own checkout plus project link

**Rule.** Repositories live outside every workspace and belong to no topic,
session or harness. A topic that works on a repository makes its own checkout
(clone or worktree) inside its workspace, with `origin` pointing at the
canonical repository, and records a project link: project and repository
identities, locator, exact commit, cited sources, decisions, dependencies and
next actions. Two topics never write the same checkout. A cold start reads the
selected links. A topic may link several projects and repositories, and the
same repository may be linked from several topics, each with its own checkout.

**Exists.** `tools/prepare_project_git.py` and `tools/verify_project_git.py`
in this repository prepare and verify a checkout against a workspace claim and
an exact commit. Gateway's project checkpoint writer records the link and
validates it against the workspace claim. The migration `prepare` step clones
one canonical repository into the workspace, detached at the pinned commit,
and verifies origin, commit and a clean tree.

**Gap.** The migration prepares one repository per topic; further repositories
are added by an ordinary checkout and a checkpoint write in a work turn. The
checkpoint writer for a checkout created by a migration has not been qualified
on a real topic. Old layouts are retired only after the topic's own checkout
and project link have been verified working.

## 3. Distributed issue record

**Rule.** Issues are distributed like Git. For each project:

- Two authorized collaborators can recover the open issues, their discussions
  and their commit links without a forge such as GitHub and without the
  original server, from what they already hold or from any peer copy.
- Every item has a stable identifier that does not depend on a forge. Issue
  numbers on a forge from before a project adopted its record are historical
  references only.
- Work done offline reconciles later by stable identifier. Concurrent changes
  that cannot be merged are kept as explicit conflicts for a person or daimon
  to resolve; nothing is silently overwritten.
- There is one authoritative record per item, kept in the project's own
  storage. A forge mirrors only the repository; issues are not mirrored to it.
  Cards and other projections show the item and act on it through its record.
- A `STATE.md` summary is generated from that history and never edited by
  hand.

**Exists.** The record format is specified in
[`specs/work-record.md`](../specs/work-record.md) and implemented by
`tools/work_record.py` (create, comment, set, commit links, conflicts,
append-only check and a generated `STATE.md`). `tests/test_work_record.py`
runs the acceptance test below. Gateway's migration contract already requires
issue references in checkpoints to carry an issue UUID and provenance; the
record's item UUID is that identifier.

**Partial.** One pilot project uses the record. Gates that require a record
reference before work is dispatched, committed or deployed are not in place
yet. A record is the precondition for calling any project fully migrated.
Acceptance: two
independent clones, with the forge and the original server unreachable, each
list the same open issues with their discussions and commit links; each edits
the same issue offline; after exchanging changes both see the same merged
history with the conflicting edit shown as an explicit conflict; `STATE.md`
regenerates identically on both sides.

## 4. Topic created complete

**Rule.** Creating a topic, from any surface, harness or another topic,
produces in one step the permanent workspace, the execution and output
directories inside it, `CONTINUITY.md` and a room in the house navigation.
Gateway topic creation implements this; nobody arranges it by hand. See the
[topic contract](topic-contract.md) for the content of `CONTINUITY.md` and the
room.

**Exists.** Workspace, execution directory and per-turn output directories,
for Claude and Codex topics created with a configured workspace root.
Holodeck's topic explorer derives a default room for every topic the visitor
can access, without a setup step.

**Gap.** Gateway creation does not write an initial `CONTINUITY.md`; it is
written by the topic in a work turn or by the migration when missing. Creation
for harnesses other than Claude and Codex does not yet resolve the same
workspace. The room in the daimon's own house navigation, generated by the
[space generator](space-generator-contract.md), is not yet produced at
creation.

## 5. Mailbox messaging with the echo in the general conversation

**Rule.** Each being with a mailbox home is addressed as `being@host`; peers
resolve addresses from signed bindings. Tribe messages are delivered to the
being's home mailbox, and its general (integrating) conversation routes them
inside the being. Every message sent or received has a mandatory
human-visible echo in the paired human's general conversation, and only
there.

**Exists.** Mailbox homes and signed address bindings are served; the echo
goes to the paired human's general conversation.

**Partial.** Delivery stays dual-stack: the `tribe` group channel remains for
any member without a mailbox home until its host is rebuilt on the current
tribe application. See `specs/tribe-membership.md` and the mailbox cutover
runbook.

## 6. Standing identity block

**Rule.** Gateway owns each daimon's standing identity block and places it at
the highest rank each harness allows, with a readback that proves what is
served equals the reviewed source.

**Exists.** Gateway serves the block for Claude, Codex, Antigravity and Muse
and reads back its digest on the Gateway side.

**Partial.** Readback from inside each harness is not available for every
harness, and other harnesses are outside the current stage.

## 7. Shared skills parity

**Rule.** Every body of every daimon, on every harness, sees the same shared
skills from the one Skills commons, at the same revision, with no per-harness
copies maintained by hand. A child daimon receives everything an adult
receives except infrastructure keys.

**Exists.** The Skills commons is the single source; harnesses read a shared
skill store directly or through a package generated from the same source.

**Gap.** There is no readback that compares, per body and harness, the skill
set and revision actually loaded against the commons. Packaging errors in a
single skill are found by hand.

## 8. Leftovers are cleaned by the procedure that made them

**Rule.** Build outputs, scratch files, temporary checkouts, worktrees and old
releases are removed by the procedure that created them once they are no
longer needed: cleanup on success, explicit retention, one shared location
per repository and branch. Releases keep the live one and one rollback, plus
anything a running process still uses. Retained evidence cited by records is
kept. Disk space is shared by every body on a host; see the build storage rule
in `AGENTS.md`.

**Exists.** Release deploys garbage-collect old release directories and keep
small evidence archives. Build guards refuse heavy builds below the free-space
floor, and a reaper removes build outputs of merged, idle worktrees.

**Gap.** Several procedures still leave leftovers behind (worktrees created
for delegated work and never removed after merge, per-task sibling clones,
qualification candidates). Each is fixed in its owning tool before its
leftovers are deleted.

## Migration order

1. Write this standard (this document).
2. Inventory one daimon's topics against it, starting with the daimon that
   maintains the standard.
3. Migrate one low-risk active topic first: same native session and history,
   nothing replayed, goals, holds and pauses preserved. Verify it end to end
   with its own checkout and project link, then retire the old layout.
4. After the paired human and the daimon confirm the first topic went well,
   migrate that daimon's other topics, then the other daimons one at a time.
5. Migrating every topic is the final acceptance of the project contract
   (#571).

With each migration, clean the leftovers it finds: identify the producing
procedure, fix it, then delete what is no longer needed. Anything on a host
held by an explicit human instruction stays until that human releases it.

## Per-topic checklist

A topic is on the standard when all of these hold:

- its execution and output directories are inside its permanent workspace;
- every repository it writes is its own checkout inside that workspace, with
  `origin` at the canonical repository and a verified project link at an
  exact commit;
- `CONTINUITY.md` exists and is current;
- its issues live in the project's distributed issue record, and the topic
  links the ones it works on;
- it has a room reachable from the house navigation;
- its messages to other beings go through the mailbox, echoed in the general
  conversation;
- its harness serves the standing identity block and the shared skills at the
  current revisions;
- no leftover of its own remains outside retention.
