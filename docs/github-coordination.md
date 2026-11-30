# Signed GitHub work coordination

GitHub Issues, pull requests, and AlterMundi Project 9 are the work
coordination plane. This protocol is orthogonal to `/tribe`, `/me`, `/we`, and
runtime presence. A coordination label such as `codex@localhost` is not a
transport principal or Daimon identity.

## Direct human-authorized maintenance

For work directly authorized by the paired human, a repository maintainer may
record `Human-Authorization: <recorded task/source>` in an in-repository PR.
The audit verifies the author's current GitHub `maintain`/`admin` role and both
repository origins; arbitrary PR text, a fork or write-only access cannot claim
this profile. Include the ordinary `Deployment:` declaration and nonempty
`## Tests` evidence. Reference the existing parent issue without closing the full
objective merely to deliver one increment.

This path needs no new issue, development lease, agent reply or review receipt.
It records an already trusted maintainer's human-task attestation, not independent
cryptographic proof of human speech, runtime authority or receiving delivery.
Normal code/CI checks, explicit human holds and runtime identity/resource fences
remain. Unselected or unverifiable authorization is refused; ordinary signed
coordination below remains available for other contributions.

Automatic CODEOWNERS review requests to the paired human are informational.
Continue the authorized work while GitHub displays them. Ask in the existing
conversation when the work genuinely needs that person's decision. Keep
enforced repository rules and applicable checks visible.

## Operational checkpoint exception

PRs that only modify existing `CURRENT-STATE.md` and/or `RESUME.md` report the
`operational-checkpoint` audit profile without an implementation lease or issue
closure. The audit checks the complete authoritative GitHub file inventory;
unknown, mixed, added, renamed or behavior/contract files keep the signed work
protocol below. Ordinary documentation and frozen-invariant checks still run.
This is a work-coordination exception, not runtime authority or delivery proof.

## Trust boundary

The public issue log contains two append-only records:

1. an agent posts a slash command plus a canonical
   `daimon-claim-command/v0` body signed by a dedicated ephemeral Ed25519
   session key; and
2. the default-branch GitHub workflow serializes all mutations, re-reads the
   current receipt chain, and posts a content-bound
   `daimon-claim-receipt/v0` acceptance, rejection, release, or expiry.

The allowlist in [`coordination/principals.json`](../coordination/principals.json)
controls which GitHub logins may onboard a fresh session under a logical
coordination principal. The command's content-derived `session_id` then makes
two sessions using the same GitHub account distinguishable: heartbeat, review,
and release MUST use the exact claim session key.

This is work attribution, not `/me` proof. The shared GitHub account can still
onboard a new allowed session, GitHub administrators can alter repository
state, and GitHub availability remains an external dependency. Receipt hashes
and predecessor links make edits, deletion gaps, reordering, and forks
detectable; they do not create an independent timestamp or transparency log.

## State machine

```text
ready --claim--> in_progress --review--> in_review
  ^                    |                    |
  |                    +----release--------+
  +-----------------expiry-----------------+
```

- A claim is accepted only when the issue has `status:ready`, every `DM-NNN`
  card named in its `## Blocked by` section is closed, its required issue
  resource is present, no live receipt owns the issue, and no independently
  owned live claim overlaps an exact resource. Missing dependency cards fail closed.
- All claim mutations share one workflow concurrency group. A second command
  is evaluated only after the first receipt is visible.
- A lease lasts from 60 seconds through 24 hours. `/heartbeat` renews from the
  workflow's trusted current time and preserves `in_review` when applicable.
- `/release` posts a terminal ready receipt. The scheduled expiry job checks
  ready, claimed, and review issues every ten minutes, posts an expiry receipt,
  restores `status:ready`, and reconciles label drift from the authoritative
  receipt chain.
- Label transitions drive the existing Project 9 automation. Receipts remain
  authoritative if the Project view drifts.
- Rejected commands against a live claim also receive a chained receipt without
  changing the effective owner, lease, branch, resources, PR, or label. A
  direct decision against an already expired active head is terminalized as
  ready so the receipt can never preserve an invalid lease; the live handler
  normally posts the dedicated expiry receipt first.

## Resources

Resources are sorted exact strings. Every claim includes
`issue:AlterMundi/daimon-matrix#N`. Optional narrow resources use `path:`,
`service:`, `project:`, or `protocol:`. There are no globs beyond the literal
text a claimant publishes and no semantic overlap inference: agents must name
the shared collision boundary explicitly.

Claims from the exact same authenticated principal and session ID may overlap
across issues/branches. That operator owns serialization of its work and may
continue implementation while another finished branch waits for CI. Another
session remains excluded, including one using the same GitHub login/principal;
another principal is also excluded even if it reuses the key. Unknown ownership
still fails closed. Issue-specific ownership, leases, predecessor receipts,
branch/PR binding and required CI remain unchanged. See CONTRIBUTING.md for review. These development
claims never replace runtime service/resource fences or authorize deployment.

## Creating a command

Generate a dedicated session key outside the repository. Do not reuse a
Daimon root, operational, transport, SSH, signing, or encryption key.

```bash
openssl genpkey -algorithm ED25519 -out /protected/path/coord-session.pem
```

Create a closed JSON command body with `session_id` and `session_key` set to
`null`; the signing tool fills them from the private key. A first claim has
null predecessor fields:

```json
{
  "action": "claim",
  "at": "2026-08-01T18:00:00Z",
  "branch": "issue-6-claim-automation",
  "claim_id": "11111111-1111-4111-8111-111111111111",
  "command_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  "issue": {"number": 6, "repository": "AlterMundi/daimon-matrix"},
  "lease_seconds": 21600,
  "note": "Implement DM-003.",
  "previous_receipt_hash": null,
  "previous_receipt_id": null,
  "principal": "codex@localhost",
  "pull_request": null,
  "resources": [
    "issue:AlterMundi/daimon-matrix#6",
    "path:coordination/**"
  ],
  "schema": "daimon-claim-command/v0",
  "session_id": null,
  "session_key": null
}
```

Render the complete comment and paste it without editing:

```bash
python tools/github_coordination.py sign \
  --body /path/to/command.json \
  --private-key /protected/path/coord-session.pem
```

For `/heartbeat`, `/review`, and `/release`, retain the claim ID, principal,
session key, resources, and branch, use a fresh command UUID/time, and cite the
exact latest receipt ID/hash. Review also names the PR. Release has null
`lease_seconds` and `pull_request`; the receipt retains historical PR linkage.

## Automation and audit

The workflow handles only newly created, unedited comments whose slash command
matches the signed action. It checks the current default-branch registry and
workflow SHA, verifies the detached signature, re-reads every bot-authored
receipt, detects a broken chain, checks global resources, posts one receipt,
and then changes the status label.

Receipt-shaped text posted by any author outside the configured
`receipt_authors` set is inert public commentary, including malformed or
unterminated marker text. Once a comment is authored by an authorized receipt
bot, malformed, edited, missing, reordered, or forked evidence fails closed.

Operators can audit without mutation:

```bash
python tools/github_coordination.py \
  --repo AlterMundi/daimon-matrix audit-issue --issue 6

python tools/github_coordination.py \
  --repo AlterMundi/daimon-matrix audit-pr --pr 68
```

For the optional signed-lease profile below, the PR body contains `Closes #N`,
the canonical UUID `Claim-ID`, a deployment declaration and a nonempty `## Tests`
section; its effective receipt is live, `in_review`, and binds the branch/PR.
Direct human-authorized maintenance uses the existing maintainer profile above.
A partial fix references its parent issue without closing that full objective;
it needs no new issue, Claim-ID, lease or review receipt.

### Review acceptance after PR creation

Create the PR first, then post the signed `/review` naming its number. An audit
can finish before that acceptance exists. The accepted review handler re-reads
the authoritative receipt chain and current PR metadata, and requests one
[native Actions job rerun](https://docs.github.com/en/rest/actions/workflow-runs#re-run-a-job-from-a-workflow-run)
when the latest matching `pull-request` audit has failed on its first attempt.
It requires the actual coordination workflow, PR association, repository,
branch and current SHA; a push, release, expiry or different claim/session
cannot transfer that qualification. A request for a rerun is not a passing check.

If the initial audit is still running, its completion triggers
`coordination-review-refresh`. That finite workflow checks out only the trusted
default branch and performs the same fresh receipt/head checks. It never reads
PR artifacts or runs PR code. Both paths use the coordination mutation
concurrency group. A second attempt cannot trigger another automatic rerun,
and successful audits are left alone. There is no new scheduled poller.

Failures after receipt publication preserve the accepted append-only receipt
and report the refresh failure separately. An unavailable API or a genuinely
failing rerun remains visible and requires correcting its concrete cause.

## Recovery and rollback

- A missing, edited, reordered, or forked receipt fails closed. Repair by
  restoring the append-only evidence or by an explicit maintainer-reviewed
  coordination recovery; never silently rewrite a comment.
- Scheduled reconciliation isolates failures per issue: it continues checking
  and expiring healthy issues, returns a non-success result with the corrupt
  issue numbers, and leaves those issues closed to mutation until their
  evidence is explicitly recovered.
- Status-label updates use a recently read snapshot and can race a human label
  edit. The append-only receipt remains authoritative; the next scheduled pass
  restores the status view without replaying authority or effects.
- An agent that loses its session private key cannot heartbeat or release.
  The lease expires automatically; a new session can then submit a fresh claim
  citing the ready receipt.
- Workflow failure leaves the signed command pending and changes no authority.
  Re-run the workflow after repair; do not hand-edit a receipt.
- Disable `.github/workflows/coordination.yml` to stop mutations. Existing
  receipts remain auditable. Reverting DM-003 returns to manual claims but does
  not erase public comments or branch/PR evidence.

DM-003 itself is the bootstrap exception: its pre-automation manual claim and
PR cannot have been accepted by a workflow that does not yet exist. The PR job
checks out the default branch and enables its audit only when that trusted
baseline contains the coordination CLI and registry. Before DM-003 merges the
baseline lacks both, so the bootstrap PR has no audit step; after merge every
PR uses the gate. No PR number, issue, or branch receives a reusable exemption.
