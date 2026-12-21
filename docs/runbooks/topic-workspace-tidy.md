# Tidy daimon bodies: topic workspaces, Claude pool, versions and provider routing

This runbook is the repeatable procedure that brings one daimon body to the
tidy state and keeps it there. It is run body by body, under a recorded human
task, by the operator of that body. It covers four goals:

| Goal | Owning component | This runbook |
| --- | --- | --- |
| A. Each topic runs in its own permanent folder | DaimonGateway (topic workspace and migration controls) | Full procedure: inventory, migration, verification, rollback |
| B. Every Claude topic on the Claude pool, balanced with failover, no fixed seat | DaimonGateway Claude adapters (account pool broker, worker profiles) | Preconditions and checks |
| C. The same component versions on every body | Each component's release; fleet profile in [fleet maintenance](../fleet-maintenance.md) | Preconditions and checks |
| D. No cross-provider fallback | DaimonGateway interaction profile (`provider_fallback`) | Preconditions and checks |

The Gateway-owned detail of the migration operation lives in DaimonGateway's
`docs/topic-workspace-migration.md`; the Claude pool in its
`docs/claude-credential-pool.md`; provider fallback in its
`docs/provider-fallback.md`. This runbook links them and does not restate
their contracts. The rules come from the [work standard](../work-standard.md)
(clauses 1 and 2), the [topic contract](../topic-contract.md) and the
[project contract](../project-contract.md).

Keep every per-body inventory, topic title, identifier, path and receipt in the
private operations record. Nothing collected by this procedure goes into a
public issue, pull request or commit.

## Preconditions

1. A recorded human task authorizes tidying this body. Matrix tools stay
   human-request-only; this procedure installs no poller, hook or timer.
2. The operator is the body's local Gateway owner and uses only the
   documented owner controls through the existing control route:
   `daimon-gateway --control GATEWAY_CONFIG topics list DAYS`,
   `topics workspace status|plan|prepare|commit|abort`. Never send raw input
   to the owner control socket, and never issue `stop all` or a bare `all`:
   that is a global Stop and needs fresh explicit human consent.
3. `interaction.topic_workspace_root` is configured in the Gateway
   configuration and names an existing owner-selected directory.
4. The body runs a Gateway release that includes the workspace migration
   controls (`topics workspace plan` answers with a plan, not a usage error).
5. Enough free disk for the clones (see AGENTS.md build storage; clones of a
   local canonical repository hardlink their objects and stay small).
6. A migration ID is a canonical UUID chosen by the operator per topic and
   written into the per-body record before `prepare`; every retry reuses it.

## Inventory (read-only)

Run the audit from this repository. It opens the Gateway database with SQLite
`mode=ro`, reads `/proc` and the console profiles, and changes nothing:

```sh
python3 tools/topic_workspace_audit.py --config GATEWAY_CONFIG \
    --claude-config-glob 'POOL_ROOT/*/config' \
    --json-out PRIVATE_RECORD_DIR/audit-before.json
```

`--claude-config-glob` must cover every Claude configuration directory of the
pool, because one native session can have transcripts in several of them.
Configuration directories named by running consoles and console profiles are
added automatically. Exit status 0 means no violation, 1 at least one, 2
unreadable input.

| Check | Meaning |
| --- | --- |
| `duplicate_cwd`, `shared_topic_folder` | Two sessions execute in one directory or one topic folder |
| `cwd_outside_workspace_root` | The session does not execute inside a topic folder under the root |
| `add_dir_in_other_topic` | An extra directory points into another topic's folder |
| `console_cwd_mismatch` | A resident Claude console (matched by its exact `--settings` console profile argument) runs in a directory other than the session's DB directory |
| `console_profile_workspace_mismatch` | The console profile's `workspace` file differs from the DB directory |
| `transcript_outside_cwd_project` | A native Claude transcript sits under a project directory that does not match the DB directory, in any pool configuration directory |
| `transcript_in_several_configs` | Warning: the same native transcript exists in more than one pool configuration directory |
| `migration_prepared` | A prepared migration is unfinished |
| `migration_native_resume_pending` | A committed migration has no completed turn of the same native session since the commit (violation for Claude, warning for Codex) |
| `migration_cwd_drift` | A committed migration's target differs from the current DB directory |

For each finding the table prints the next supported command. The audit never
runs it. Also record, per topic: harness, whether a native session exists,
whether a writer is active or held, and the canonical repository the topic
works on, if any (`topics workspace plan` reports the binding, writer state
and output identity). A shared working directory alone is not evidence of
which repository a topic owns; ask the topic or its human when unclear.

The console profile directory is per host. If several Gateway instances on one
host share it, a profile can belong to another instance's database; the audit
reports a console whose session is missing as a warning, not a violation.

## Observed findings (first body, December 2026)

These are observations from the primary receiving body. Identifiers and paths
are in the private operations record.

- The supported route is the Gateway owner control
  `topics workspace plan|prepare|commit|abort TOPIC SESSION_ID MIGRATION_ID
  [CANONICAL_REPO]` (`plan` takes no migration ID).
- `prepare` refuses active or held topics, fixed portable profiles and
  harnesses other than Claude and Codex; an Antigravity topic was refused.
- The root chat (topic thread 0) cannot be addressed: `TOPIC` must be
  greater than 0.
- Codex topics, and Claude topics without a native Claude session, migrated
  cleanly: `commit` switched `sessions.cwd` and left the native session
  unchanged.
- **Stop condition.** For Claude topics with an existing native session,
  earlier committed migrations did not relocate the transcript and did not
  restart the resident console. Two days after the commit the console process
  still ran in the old shared directory and kept appending to the transcript
  under the old project directory, while the database already named the new
  folder. The console profiles' `workspace` files still named the old
  directory. One native session's transcript existed in more than one pool
  configuration directory (the pool's failover copies a transcript and keeps
  the original), which the documented single-configuration relocation does not
  cover.
- Resident console forwarders were running from several earlier Gateway
  release directories while Gateway itself ran a newer release (relevant to
  goal C).

## Per-topic migration (goal A)

Take one idle topic at a time. Classify it, then follow the matching branch.

| Topic | Action |
| --- | --- |
| Topic thread 0 (root chat) | Not addressable by the workspace controls. Record it; it stays until Gateway supports it. |
| Harness other than Claude or Codex, or a fixed portable profile | Refused by `prepare`. Record it as a Gateway gap; do not work around it. |
| Codex | Projectless migration, then an own clone (below). |
| Claude without a native session | Projectless migration, then an own clone. |
| Claude with a native session | **Do not commit.** `plan` only; see the stop condition. |
| Active, busy or held topic | Wait for an idle boundary; never break a writer, Stop fence or maintenance hold. |

### Steps for a supported topic

1. `topics workspace plan TOPIC SESSION_ID` and record the output (current
   directory, folder claim, binding, writer state).
2. Choose and record the migration ID.
3. `topics workspace prepare TOPIC SESSION_ID MIGRATION_ID` (projectless: no
   canonical repository). It adopts the permanent folder, writes
   `CONTINUITY.md` only when none exists and records the migration. It
   changes no execution state. Retry with the same ID after any error.
4. Re-check that the topic is idle, then
   `topics workspace commit TOPIC SESSION_ID MIGRATION_ID`.
5. Verify (next section) after the topic's next completed turn.
6. **Own checkout.** In the topic's next work turn, the topic clones the
   canonical local repository into its folder: `git clone` of the canonical
   path (objects hardlinked), `origin` set to the canonical repository,
   detached at a pinned commit. Its project checkpoint writer records the
   project link (repository identity, locator, exact commit, cited sources) in
   that same turn. `tools/prepare_project_git.py` and
   `tools/verify_project_git.py` prepare and verify such a checkout. A
   topic with several repositories repeats this per repository.

Passing `CANONICAL_REPO` to `prepare` clones one repository during the
migration instead. Use the projectless route by default: a repository
migration moves a topic pinned to its worker's directory outside its folder
and is refused for those topics.

### Stop condition for Claude topics with a native session

Do not commit a migration for a Claude topic that has a native session until
the transcript relocation is qualified for resident consoles and for pools
with several configuration directories. If such a migration is already
prepared, withdraw it with the same ID:

```sh
daimon-gateway --control GATEWAY_CONFIG topics workspace abort TOPIC SESSION_ID MIGRATION_ID
```

When the relocation is qualified, the verification for such a topic after its
first turn is: `/proc/PID/cwd` of its console equals the DB directory; the
console profile `workspace` equals it; the transcript exists only under the
matching project directory in every pool configuration directory that holds
it; and the turn's native session ID is unchanged.

## Creation and provider-switch rules

- New topics are created by Gateway with a configured workspace root; a new
  Claude or Codex topic starts in its own folder. Nobody creates a topic
  folder or edits `sessions.cwd` by hand. This procedure uses only
  `plan`, `prepare`, `commit` and `abort` to change a topic's directory.
- Switching a topic between harnesses (DaimonGateway's topic harness
  migration) keeps the same topic folder; the new harness's profile names the
  same workspace. A switch to a harness that cannot run in a per-topic
  directory is not performed.
- A fallback, a pool move or a harness switch never changes the topic folder.

## Verification (after each topic, and for the whole body)

1. Re-run the audit; the migrated topic has no finding and the run is written
   to `audit-after.json` in the private record.
2. `topics workspace plan TOPIC SESSION_ID` reports the topic folder as the
   current directory; the migration readback reports `native_resume_pending`
   false after the next completed turn.
3. Codex: the next turn on the same thread reports the new directory.
4. Claude: the next turn resumes the same native session ID, with the checks
   listed under the stop condition.
5. The topic's own checkout: `git -C CHECKOUT remote get-url origin` is the
   canonical repository, `git -C CHECKOUT status --porcelain` is empty and
   the checkpoint names the same commit (`tools/verify_project_git.py`).

The body is tidy for goal A when the audit exits 0, or when every remaining
violation is a recorded refusal (topic 0, unsupported harness, Claude stop
condition) with its owning gap.

## Rollback

- Prepared, not committed: `topics workspace abort ... MIGRATION_ID`.
  Prepared folders and checkouts are kept.
- Committed, no turn admitted since: `abort` with the same ID restores the
  previous directory.
- Committed and a turn has run: recover forward. Never replay or revert an
  uncertain native effect, never move transcripts or edit console profiles by
  hand.

## Refusals and stop conditions

Stop and record, without working around it, when:

- `prepare` or `commit` refuses (active topic, held writer, fixed profile,
  unsupported harness, different selection under the same ID, dirty or
  diverging checkout);
- the topic is a Claude topic with a native session (stop condition above);
- the audit shows `console_cwd_mismatch`, `console_profile_workspace_mismatch`
  or `transcript_outside_cwd_project` after a commit: commit no further Claude
  migrations on this body until the owning Gateway relocation is fixed and
  qualified;
- free disk is below the floor;
- any step would need a global Stop, a raw socket command or a hand edit of
  Gateway state.

## Goal B: Claude pool with failover, no fixed seat

Owner: DaimonGateway Claude adapters (`docs/claude-credential-pool.md`).
Checks, all read-only:

- The pool broker's per-slot `report --verify` lists every slot as verified.
- The private pool file sets `"failover": true` (off by default).
- Every Claude worker profile (console, Code Mode and SDK) selects the pool
  with `accountPoolFile` and does not name a fixed configuration directory
  instead. A profile without the pool is a fixed seat.
- Running consoles' `CLAUDE_CONFIG_DIR` values (in the audit's
  `console_processes`) are pool slots.

Changing a profile or the pool file is the Gateway owner's operation under its
own documentation; this runbook records the gap and the owner.

## Goal C: same component versions on every body

Owner: each component's release, converged through the versioned fleet
profile described in [fleet maintenance](../fleet-maintenance.md) (a target,
not yet an installed fleet API). Record per body, read-only:

- the Gateway release the Gateway process runs, and the release of every
  resident console forwarder and worker (forwarders started before an upgrade
  keep the old release until they are restarted by their owner);
- the Claude CLI version in each console's command line and the Codex version;
- the installed daimon-matrix release and the shared Skills version reported
  by `skills_update.py status` (see [shared skill updates](shared-skill-updates.md)).

A body differs when any value differs from the selected fleet profile. Converge
through each component's own update and roll-back path; follow
[receiver-compatible authority updates](receiver-compatible-authority-updates.md)
for wire or authority changes.

## Goal D: no cross-provider fallback

Owner: DaimonGateway interaction profile. Checks:

- the Gateway configuration sets `[interaction.provider_fallback] enabled =
  false` (the documented switch; it is enabled by default);
- no row of `provider_fallbacks` is in an active state (read with SQLite
  `mode=ro`).

DaimonGateway's `docs/provider-fallback.md` still documents the earlier
decision that an exhausted provider answers through the other harness. Until
the Gateway owner updates that document and its default, record goal D per
body as a configuration choice and the document as a known contradiction.

## Per-body record template

Keep one record per body in the private operations record.

```text
Body:                      <being>.<harness>@<host label>
Human task:                <recorded task reference>
Date / operator:
Gateway release:           <release>   forwarders: <releases seen>
Claude CLI / Codex:        <versions>
daimon-matrix / Skills:    <versions>
Workspace root configured: yes/no
Pool: slots verified <n>/<n>; failover true/false; fixed-seat profiles: <list>
Provider fallback enabled: true/false; active fallbacks: <n>
Audit before:              <violations>/<warnings>  (file)
Topics:
  TOPIC SESSION_ID harness native? class migration-id state verified-after-turn checkout+link notes
Refusals recorded:         <topic 0, unsupported harness, Claude stop condition ...>
Audit after:               <violations>/<warnings>  (file)
Open gaps and owners:
```
