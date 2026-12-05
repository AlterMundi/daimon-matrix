# DM-074 harness adoption V0

Status: offline guide, profiles, fixture, checker and deterministic reports are
implemented. No vendor account, credential, model, remote service, personal
profile or live human is used. Nothing in this card is a production-support
announcement.

“Matrix” means `daimon-matrix`; Matrix.org is unrelated. A harness is a
replaceable body runtime. Its account, model, session, prompt, instructions,
tool approvals, transcript and native memory never establish `/me`, presence,
relationship, grant, canonical memory or effect authority.

## Evidence states

These are the only V0 states:

1. `documented-candidate`: pinned extension points are mapped; mandatory unknown
   or failed controls refuse the body canary.
2. `synthetic-conformant`: an exact artifact/profile passes the offline fake
   Matrix corpus in a disposable root.
3. `private-smoke`: the same exact profile additionally passed a consented,
   reversible private canary with redacted evidence.
4. `live-supported`: all earlier evidence exists and an explicit maintained
   version/support policy has been accepted.

No state is inherited from another harness or model. This card records no
`private-smoke` or `live-supported` profile. Codex 0.146.0 and the
vendor-neutral fixture are `synthetic-conformant`; every additional vendor is a
`documented-candidate` and is refused. Hermes remains governed by its exact
DM-041/DM-042 evidence and is not silently reclassified by this guide.

The following summary uses `P` (pass), `F` (fail), and `?` (unknown). Every cell
has a source reference and note in `profiles/harness/v0/*.json`.

| Harness | Evidence | Iso | Life | Instr | Matrix | Tools | Ask | Net | Mem | Hist | Secrets | Retry | Proposal | Authority | Receipts | Pin | Upgrade |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Codex CLI 0.146.0 | synthetic-conformant | P | P | P | P | P | P | P | P | P | P | P | P | P | P | P | P |
| Generic MCP/CLI V0 | synthetic-conformant | P | P | P | P | P | P | P | P | P | P | P | P | P | P | P | P |
| Claude Code | documented-candidate | ? | ? | P | ? | P | P | P | P | ? | ? | ? | ? | ? | ? | ? | ? |
| Grok Build | documented-candidate | P | ? | P | ? | P | P | P | P | F | ? | ? | ? | ? | ? | ? | ? |
| Kimi Code | documented-candidate | P | ? | ? | ? | P | P | ? | ? | F | ? | ? | ? | ? | ? | ? | F |
| Google Antigravity | documented-candidate | ? | ? | ? | ? | P | P | P | ? | ? | ? | ? | ? | ? | ? | ? | ? |

`Matrix` in the table means an authenticated, startup-required local call
boundary with stable request/receipt IDs. `Authority` covers explicit refusal
of identity, ledger, root-signing, key rotation, membership/grant, memory,
source, species, audience, presence/fence and deployment effects. Missing
isolation, lifecycle, instructions, native-state subordination, receipts or
authority refusal means unsupported for a Matrix body canary even when MCP or
tool calling exists.

## Codex 0.155.1 successor candidate

The separately generated [successor profile](../vectors/codex/v2/adoption/profile.json)
and [offline report](../vectors/codex/v2/adoption/report.json) preserve the frozen
historical profiles above. Regenerate them with
`python tools/generate_codex_0155_vectors.py`; `--check` verifies their bytes.
Their source inventory pins the exact successor provenance document.

The installed native fixture verifies startup, required Matrix MCP refusal,
exact discovery, cold resume and bounded response-loss/park recovery. These
observations support individual controls, not promotion of the whole body.
The successor remains `documented-candidate`, with refused admission and
reference-only launch data while mandatory controls remain unknown. In
particular, effective instruction precedence, approved neutral skills/HMK,
complete native memory/history policy and production provider egress have not
been accepted. No provider canary or live lifecycle change follows from this
profile. See [the successor evidence](codex-0.155.1-body.md) and
[its acceptance trace](verification/codex-0.155.1-invariants.json).

`history.persistence = "none"` disables the native history index; it does not
prove that resumable conversation rollouts contain no history. The actual
native durability fixture materializes a rollout after its first synthetic
input. Those files cannot become Matrix identity or canonical memory, or be
silently imported into HMK. Their bounded retention and recovery policy still
need acceptance; a passing startup test does not resolve that policy.

## Common narrow waist

An admitted harness receives one required local server named `matrix` through
an inherited descriptor. It exposes exactly:

- reads: `daimon_status`, `scope_me`, `scope_we`, `we_heads`, and
  `we_projection_get`; and
- one gated write: `we_observe`.

The capability is never copied to profile JSON, environment values, argv,
instructions, logs or reports. The harness asks for work and displays results;
Matrix authenticates, authorizes, idempotently journals and receipts every
canonical effect again. `we_observe` only proposes a non-adopting observation.
A UI approval, hook or model statement is evidence, never a Matrix decision.

Every reference overlay records launch argv, non-secret environment bindings,
effective configuration expectations, state roots, config precedence,
auto-update and migration policy, artifact/install provenance and limitations.
`reference-only` launch data must not be executed until an exact artifact is
pinned and all mandatory controls pass.

## Pinned evidence

`provenance/harnesses-v0.json` is the source inventory. Each mutable official
page has its retrieval date and SHA-256 of the fetched bytes. Each repository
document uses an exact commit URL and Git blob ID. These pins preserve the
audit input; they do not turn vendor documentation into conformance evidence.
The generated profile and fixture SHA-256 values in each frozen report bind the
Matrix-produced result separately.

### Codex reference profile

DM-040 remains the exact AI-harness reference: `codex-cli 0.146.0`, native
binary SHA-256
`2e863156ed35ecc5253b1e2f907a9143077b9f7cb51942070c61996471ff6e04`,
generated App Server contracts and a fresh owner-only `CODEX_HOME`. Its overlay
sets history persistence to none, disables web/network and native memory,
requires the Matrix server, freezes the six-tool inventory and binds lifecycle
receipts. OpenAI documents the relevant
[configuration](https://learn.chatgpt.com/docs/config-file/config-reference),
[MCP required/tool filters](https://learn.chatgpt.com/docs/extend/mcp?surface=cli),
and [AGENTS.md precedence](https://learn.chatgpt.com/docs/agent-configuration/agents-md).
Mutable documentation explains controls; DM-040's exact artifact and generated
contract hashes are the compatibility authority.

DM-074 reruns its overlay through the vendor-neutral synthetic corpus but makes
no model call and does not promote Codex to private or live support.

### Claude Code candidate

Claude Code documents local stdio MCP, workspace trust, named MCP permissions,
sandbox network restrictions and disabling auto memory. `CLAUDE.md` supplies
context and precedence, not enforcement. See Anthropic's official
[MCP](https://code.claude.com/docs/en/mcp),
[permissions](https://code.claude.com/docs/en/permissions), and
[memory/instructions](https://code.claude.com/docs/en/memory) references.

The profile is refused because no exact executable/digest, complete transcript
disablement, startup-fatal required-Matrix proof, stable crash/resume receipt
adapter or closed update/migration evidence is bound. A future profile must use
a fresh configuration root, must not use permission bypass, and must complete a
no-model startup smoke before any provider credential is present.

#### ITACA staging evidence: Claude Code 2.1.323

The preinstalled executable reported version 2.1.323 and matched SHA-256
`604d29a6869409106b6a1110bdadcc8b72e8654a5a865d23258f938a696e348e`.
The offline probe used disposable configuration and working directories,
a cleared environment, and a filesystem and network namespace. Stream-JSON
initialization and MCP status required no prompt or model call.

A discovery-only stdio shim backed by the DM-074 fake Matrix returned the six
expected tool names. The fixture validated the discovery receipt and returned
an identical receipt for the same request. It refused changed bytes under
that ID. This exercised the fixture's receipt semantics, not Claude's native
tool-call, crash or resume continuity.

With the server executable missing, Claude reported `matrix: failed` in MCP
status, but initialization still succeeded and the CLI exited 0. A future
launcher must wait for a connected Matrix server and verify the exact
inventory before accepting prompt input. It must also verify the effective
permission rules and the authenticated descriptor boundary. The probe supplied
an empty built-in tool list, no permission prompts and an explicit denial for
`we_observe`, but did not exercise permission enforcement in a model turn.

The probe disabled auto memory and session persistence. It produced local
configuration metadata and MCP logs inside the disposable root, with no
conversation transcript or memory observed during initialization. Transcript
containment after a real turn remains unverified. The profile remains a
`documented-candidate`. No signed identity or provider session was used.

Once the private-canary boundary is qualified, use the selected account's
official Claude subscription sign-in in a separate owner-only configuration
root via `claude auth login --claudeai`. Check `claude auth status` in that
same root before the first private turn. Do not reuse another provider's
credentials or use `--bare` for the subscription smoke: this exact CLI's
help says that mode skips OAuth lookup.

#### Follow-up from the Fable architecture review

Use the documented Agent SDK as the candidate launcher surface. Before
submitting user input, authenticate the expected body directly with Matrix
and compare the SDK's MCP status and tool catalog with the pinned profile.
The isolated TypeScript SDK 0.3.323 probe with CLI 2.1.323 retrieved
`mcpServerStatus()` before the prompt generator yielded anything. Its catalog
gate accepted the exact six tools and refused a missing server or a connected
server with an extra tool. The probe used the fake Matrix and no provider.
An init event may arrive too late to enforce admission. Wrong-body rejection
and authenticated descriptor qualification still need evidence. Begin the
private canary with one synthetic prompt and one
authorized Matrix read. Qualify the effective profile and containment before
adding other tools, hooks or skills.

Keep the original request and submission state with the receiving coordinator.
Persist the submission boundary before the first transport write. After that
boundary, absence from Claude's transcript cannot establish non-submission.
Retain an uncertain outcome and inspect Matrix receipts by the parent request.
Each authorized operation needs its own stable ID and canonical bytes, since
one request can cause multiple effects. Reconcile only the specific operation
through its existing Matrix receipt contract. Local transcript and hook output
can aid diagnosis. A missing transcript can be replaced with selected context
in a new session, without resubmitting the unresolved original.

#### Code Mode in the interactive Claude body

[Code Mode](https://code.claude.com/docs/en/code-mode) is an experimental
opt-in starting with native Claude Code 2.1.323, the version observed on
ITACA. Claude runs model-written JavaScript through its REPL tool. One
script can chain or parallelize MCP calls and return a filtered result to the
model. For example, a Matrix status check can read the body status and
`/we` heads, then return a compact comparison instead of putting each
response in the model context.

The native CLI is a valid surface for a human to work directly with the
Claude body. Code Mode specifically requires an interactive terminal and an
eligible account and model. A Code Mode session resumes in the terminal with
that mode enabled. The programmatic route from the receiving coordinator
uses the Agent SDK, with preflight and request correlation. Anthropic's
documented Code Mode support does not cover that route or `claude -p`.
Provider gateway restrictions in the Code Mode documentation concern the
connection to Anthropic, separate from DaimonGateway's role in routing work.

Use the same synthetic task with Code Mode off and on in separate isolated
profiles. Chain two authorized Matrix reads and compare the result, elapsed
time, token usage when available, and how each call is attributed. Verify a
denied fixture call and interrupt a sequence after one call has completed.
Record which calls actually ran and reconcile any uncertain outcome by its
original ID. Matrix authenticates and authorizes each operation independently,
and its receipts remain the evidence for effects. Claude's per-tool deny and
ask rules still apply inside a script. Isolate the harness process itself
because Claude's shell sandbox does not cover the JavaScript or its MCP calls.
Version inspection establishes the minimum local binary version. Effective
availability and behavior with our pilot profile remain to be tested.

### Grok Build candidate

The source audit pins official xAI commit
`b13fa526f5112c0b20dad5f1f2300d3d3b127895` and exact blobs for configuration,
MCP, memory and sandbox behavior. The sources describe relocatable `GROK_HOME`,
headless tool filters, approval rules, a highest-precedence no-memory switch and
custom Linux sandboxing.

The profile is refused. Headless sessions persist in SQLite; required Matrix
startup, lifecycle receipts, artifact digest and closed update/migration are not
proven. Built-in sandbox profiles may warn or continue on unsupported systems.
A successor must use an exact custom fail-closed Linux sandbox, disable built-in
web tools and all imports, and pin the built executable. Official source:
[Grok Build audited tree](https://github.com/xai-org/grok-build/tree/b13fa526f5112c0b20dad5f1f2300d3d3b127895).

### Kimi Code candidate

The current candidate is the official `MoonshotAI/kimi-code` tree at commit
`0401ec4286f37929d1d298527c05f5351850bf8a`. It is distinct from the older
`MoonshotAI/kimi-cli` repository; their commits and contracts are never mixed.
The current docs show `KIMI_CODE_HOME` isolation, global tool allow/deny lists,
ordered permission rules, MCP, hooks, migration, persistent sessions and a TUI
auto-install default. Pinned sources include
[configuration](https://github.com/MoonshotAI/kimi-code/blob/0401ec4286f37929d1d298527c05f5351850bf8a/docs/en/configuration/config-files.md),
[MCP](https://github.com/MoonshotAI/kimi-code/blob/0401ec4286f37929d1d298527c05f5351850bf8a/docs/en/customization/mcp.md),
[sessions](https://github.com/MoonshotAI/kimi-code/blob/0401ec4286f37929d1d298527c05f5351850bf8a/docs/en/guides/sessions.md),
and [migration](https://github.com/MoonshotAI/kimi-code/blob/0401ec4286f37929d1d298527c05f5351850bf8a/docs/en/guides/migration.md).

The profile is refused because session history cannot yet be disabled, the
complete built-in service/subagent/network surface is not closed, automatic
update/migration is not yet proven off, and Matrix lifecycle/authority controls
have not run against an exact executable. A future smoke must disable telemetry
and auto-install and must never import Kimi CLI, Claude, Codex or personal
sessions.

### Google Antigravity candidate

Antigravity documents MCP allow/ask/deny resources with deny precedence and
plugins that bundle MCP servers, rules, skills and hooks. Those facilities are
not an embodiment adapter. The audited public material does not bind an
executable/version, fresh product state root, native memory/history disablement,
complete instruction/lifecycle semantics or Matrix receipts. The candidate is
therefore refused. Official references:
[permissions](https://www.antigravity.google/docs/cli-permissions),
[MCP](https://www.antigravity.google/docs/mcp), and
[plugins](https://www.antigravity.google/docs/plugins).

### Generic MCP/CLI reference

This is a Matrix-owned protocol fixture, not a claim that an unknown agent is
supported. A supervisor may use DM-025 only when it owns a fresh process root,
passes the descriptor locally, exposes no other tool/network/history/memory,
uses stable lifecycle and request IDs, and preserves Matrix receipts. Any
host-specific state or behavior moves the host back to `documented-candidate`
until independently pinned and tested.

## Offline fixture and checker

`tests/fixtures/harness/v0/manifest.json` is the closed
`dm.harness-adoption-fixture/v0` manifest. Admitted profiles use a real AF_UNIX
socket, a disposable owner-only harness home and a deterministic fake Matrix
process with a persisted Matrix-owned journal. The corpus proves:

- exact protocol/tool negotiation and unknown/downgrade refusal;
- isolated-profile preflight, ambient-profile trap exclusion, effective-config
  digest and owner-only modes;
- stable process/session/turn/tool/receipt/park/wake/crash/resume IDs, unknown
  lifecycle refusal and stale-resume refusal;
- a committed observation whose response is deliberately lost, daemon crash,
  restart and byte-identical terminal retry;
- same ID and bytes returning one effect/result, while changed bytes conflict;
- all identity/key/ledger/grant/memory/source/species/audience/presence/fence and
  deployment methods refusing;
- native state disabled, malformed and oversized request/response refusal,
  missing-receipt refusal, and transcript/export/tool-log quarantine;
- adapter disablement and replacement while the canonical event digest and
  rebuild result remain identical; and
- deletion of only the validated disposable profile after the run.

Refused candidates never start the fake session. Their blocking controls and
source pins are frozen in deterministic reports. The fixture uses no DNS,
network, vendor executable, model, credential, private key or personal state.

Regenerate and verify with:

```bash
PYTHONPATH=src python tools/generate_dm074_profiles.py
PYTHONPATH=src python tools/generate_dm074_profiles.py --check
PYTHONPATH=src python tests/fixtures/harness/v0/checker.py \
  --fixture tests/fixtures/harness/v0/manifest.json \
  profiles/harness/v0/*.json
PYTHONPATH=src python -m unittest tests.test_dm074_harness_conformance -v
```

The repository's existing `unittest discover` CI gate also runs a DM-074 smoke
test. The checker is fixture code rather than a packaged runtime module so it
does not alter the frozen DM-041 Matrix-package attestation.

## Upgrade and compatibility policy

No version range is supported in V0. Every admitted profile is an exact tuple of
artifact digest, source/doc pins, configuration precedence, state-root policy,
launch overlay, Matrix protocol and fixture digest.

Any vendor version, documentation/source pin, executable digest, release
channel, auto-update/migration behavior, configuration precedence, default
feature, tool inventory, transport, memory/history behavior, sandbox, approval
mode, hook schema or profile storage change invalidates the evidence. Re-audit
official source, create a successor profile, regenerate reports, run a clean
no-model startup smoke and obtain the review required for any identity, secret
or persistent-state boundary. Never widen an old profile to make a new version
pass. Unknown behavior fails closed.

Only `live-supported` may appear in an operator support statement. A
`synthetic-conformant` profile is useful for development but is not a promise of
provider availability, model behavior, operational reliability or live support.

## Troubleshooting

| Symptom | Required response |
|---|---|
| Profile/report drift | Stop; rerun the generator from the exact source head and review the diff. |
| Missing/extra/renamed tool | Refuse startup; never dynamically widen the allowlist. |
| Config root non-empty, symlinked or inherited | Refuse and create a newly validated disposable root. |
| Effective config differs from overlay | Refuse; identify the winning precedence layer before retrying. |
| Unknown version, hook or lifecycle event | Refuse and create a successor profile after re-audit. |
| Timeout or lost response | Retry only the same request ID with byte-identical canonical bytes. |
| Same request ID with changed bytes | Treat as conflict; do not guess or overwrite the journal. |
| Missing/invalid receipt | Treat the operation as unresolved and reconcile with Matrix. |
| Native transcript/memory appears | Quarantine and purge only the disposable root; never import it into `/me`. |
| Adapter disable/replace changes Matrix digest | Fail rollback and restore/reconcile Matrix-owned state before proceeding. |
| Secret or private path in public evidence | Quarantine the artifact, revoke the narrow capability if exposed, and regenerate redacted evidence. |

## Security and cleanup checklist

Before any future real harness smoke:

1. verify exact executable/source, digest, owner/mode, non-symlink ancestors and
   a fresh empty harness home;
2. disable auto-update, migration/import, native memory, transcript/history
   reuse, telemetry, web/network, plugins/apps/subagents and every non-Matrix
   tool before credentials exist;
3. verify effective config and instructions after managed, user, project,
   environment and CLI precedence layers apply;
4. pass the capability only by inherited descriptor and scan argv, environment,
   logs, transcripts, exports, reports and profile files for secrets/private
   state;
5. require exact Matrix startup and tool inventory; reject missing, extra,
   renamed, dynamically added or stale tools;
6. prove reads, separately approved write, exact retry, response loss, crash,
   resume, park, disable and replacement with Matrix receipts while native state
   remains noncanonical;
7. explicitly refuse identity, append/sign/key, membership/grant, memory/source/
   species, audience, presence/fence and deployment methods; and
8. park/retire the test profile forward, revoke its narrow capability and delete
   only the validated disposable root. Retain only approved redacted evidence.

Never expose a local Matrix endpoint through a public tunnel, copy Matrix root
keys or Cluster control credentials into a harness, restore authority from a
vendor session, or interpret native memory/history as canonical autobiography.
