# Contributing

## Language

Use English for documentation, issues, comments, commits, PRs, schemas, APIs,
and project metadata.

## One issue, one claim, one PR

Factual operational checkpoint updates limited to modifications of
`CURRENT-STATE.md` and/or `RESUME.md` do not require an implementation issue,
claim lease or issue closure. GitHub verifies the complete changed-file list;
renames, additions, mixed changes, code, contracts and `AGENTS.md` retain the
normal claim protocol. Documentation and frozen-invariant checks still apply.

An issue is claimable only when:

- it has `status:ready`;
- every `Blocked by` item is closed;
- no active lease exists;
- its acceptance criteria are complete.

Claims are processed by the signed GitHub coordination protocol in
[`docs/github-coordination.md`](docs/github-coordination.md). Generate and post
the complete signed comment; its visible first line is:

```text
/claim
```

The automation verifies the explicit enabled coordination principal, GitHub
login, detached per-session attestation, exact issue/resources, branch, and
current receipt head. Its content-bound receipt records the session, branch,
start, resources, and UTC expiration. Renew with a signed `/heartbeat` for at
most 24 hours, enter review with signed `/review`, and relinquish with signed
`/release`. Expired leases are released automatically with an auditable
receipt. A plain slash line or old manual receipt grants no post-DM-003
ownership.

Use `issue-<number>-<slug>` branches. A PR must identify its primary issue and
include `Closes #N`. Do not combine unrelated issues or silently expand scope.

## Cross-repository work

The central Project may contain work from several repositories. The
implementation issue must live in the repository that owns the changed code.
Link it to its Daimon Matrix parent issue and the `daimon-matrix` Project.

## Concurrent work

Before beginning implementation:

1. inspect active sessions, branches, and worktrees;
2. record overlapping files and contracts;
3. prefer preserving and adapting existing work;
4. do not ask another session to stop until the relevance audit has evidence;
5. release the claim when ownership or scope becomes uncertain.

## Review

The author can review the final diff, run the relevant checks and publish
directly. Delegate a focused review to a subagent when it can resolve a concrete
uncertainty. A separate session or reviewer approval is optional.

For security, identity, cryptography, migrations and persistent-state changes,
test the affected invariants and real I/O paths before publishing.

## Delivery cadence

One accountable owner carries a coherent change through implementation,
qualification, review, and its authorized rollout. A handoff transfers that
work; it does not restart design or erase previously verified evidence.

- Read current remote heads and the installed release separately. A stale local
  checkout, an approved PR, a merge, and a healthy deployment are different facts.
- Plan the complete implementation/test/documentation resource set in the signed
  claim. Renew a live lease; do not release/reclaim for each routine edit. If the
  protocol requires a successor for a real scope change, make one coherent scope
  update. Never impersonate the previous owner or ignore an active conflicting claim.
- Run focused regressions while editing and the relevant complete gates on the
  finished candidate. Use `python tools/qualify.py --help` for the isolated unit
  runner and exact contract preflight. Keep build, secrets, and external contract
  jobs: the unit runner does not replace them or prove a live deployment.
  A shallow checkout must first seed the legacy migration fixture with
  `git fetch --no-tags --depth=1 origin 915c56c8899fd53d683bd7c7c81c3465b600bed9`;
  missing fixture objects are a preflight failure, not a late test-time download.
- Review the qualified diff and recheck the invariants affected by fixes. Resolve
  evidenced blockers and track optional improvements separately.
- Before merge, verify the relevant CI checks passed on the candidate. A pending,
  cancelled, timed-out or skipped check does not qualify the behavior it covers.
- For a rollout, identify the actual deployment branch, exact dependency pin,
  startup configuration, required state migration, health probe, and rollback
  before changing the service. Bundle already-authorized steps. Ask again only
  for a material change of scope, risk, recipient, or authority.
- Maintain one short current-state handoff: installed/candidate SHAs, evidence,
  remaining blockers, next executable action. Link detailed logs instead of
  duplicating progress narratives. Report milestones and material risks to the
  human, not each claim heartbeat or command.

GitHub is the durable development coordination channel. Do not require Tribe
delivery or a new identity/custody ceremony merely to develop its replacement.
This does not change runtime identity, consent, or disclosure requirements.

### Public audience check

Pre-push scans the exact outgoing commit against the remote main branch,
including commit messages. It uses the pinned checker from the existing Skills
checkout. Set `DAIMON_AUDIENCE_SKILLS` when the checkout lives elsewhere.
Use the owner-held `DAIMON_PRIVATE_TERMS_FILE` or its default in the operator
configuration. To reproduce a PR check locally, run
`sh tools/check_public_audience.sh origin/main HEAD`.

The PR check fetches candidate objects without running candidate files. It
reads the reviewed base allowlist and uses the `DAIMON_PRIVATE_TERMS` Actions
secret. If the secret is unavailable, CI warns and checks address and credential
patterns. Public logs omit the findings. Only exact reviewed synthetic examples
belong in the allowlist.

The PR check runs on `pull_request_target` so that the trusted base workflow,
not the candidate, receives the owner-held terms. Since 2026-12-02 GitHub
blocks `pull_request_target` on public repositories unless an Actions event
policy allows it. Without that policy every run ends in `startup_failure` with
no job and no scan. A repository admin keeps one repository Actions policy that
allows `pull_request_target` for `.github/workflows/public-audience.yml`
only. Do not move the check to `pull_request`, because the candidate could then
change the checker that reads the terms.
