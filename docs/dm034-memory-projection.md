# DM-034 personal-memory projection

Status: normative for contract `memory-projection/v2`. The recall, checkpoint and
journal-status documents did not change and stay `/v1`.

“Matrix” in this document means the `daimon-matrix` component. Matrix.org is
unrelated and is not a dependency.

## Outcome and authority

DM-034 projects the current accepted heads of `/me` personal-memory lanes into
DaimonMemoryKit (DMK) for retrieval. The Matrix ledger remains the sole
authority for the being, author, memory ID, category, event order, corrections,
retractions, classification and policy decision. DMK is an untrusted,
disposable view plus effect evidence.

The projection accepts only these Matrix categories:

- `personal-experience`;
- `personal-insight`; and
- `personal-skill`.

The event subject and `author_me_id` must both equal the hosted being. Peer,
external, tribal, species and incarnation records never enter this namespace.
A DMK row, title, tag, search rank, model output or matching text cannot create
or alter Matrix memory.

The exact supported DMK dependency is commit
`e0d95fa50b6db69fffcb2079fae1faed5af40857`, API `2.0.0`, schema `1`, projector
`matrix:personal-memory-projector@1.0.0`. A different commit, API, schema,
projector or unknown field is unsupported rather than compatible by guess.

## Closed boundary

The DM-018 manifest advertises contract `memory-projection/v2` and these
capabilities:

```text
advance, inspect, project, rebuild-apply, rebuild-plan, retract, verify
```

The public adapter operation `project` maps an accepted Matrix assertion to the
DMK CLI's closed `apply` command. It is not a generic process runner. The
injected transport receives only one operation name and one canonical document;
it receives no path, SQL, database handle, endpoint, credential, private key,
session, prompt or unrelated evidence body.

Statement bytes cross the artifact boundary only after exact content-reference
validation. They must be NFC UTF-8 `text/plain` or `text/markdown`, between one
byte and 16 MiB, with the declared length and SHA-256. They remain inert data.

The stable DMK namespace identity is exactly:

```text
(source_instance, subject_me_id, projector_id, projector_version)
```

Projection identity adds `memory_id`. Domain-separated SHA-256 over canonical
JSON derives both IDs. Titles, slugs, shelves, tags, local chapter IDs, paths,
body sessions and semantic similarity never participate.

## Embodiment provenance after sync

An operational per-embodiment profile MUST use `source_instance` equal to
`matrix:` followed by the signed assertion event's `origin.embodiment_id`.
For example, origin `embodiment:<id>` maps to `matrix:embodiment:<id>`.
The receiver MUST NOT substitute its own embodiment, host, label or pathname.

For these profiles the adapter selects only memory lanes whose first accepted
`assert` event has that exact origin. Project, inspect, recall, verification and
rebuild use the same selection. A received memory cannot be projected into the
receiver's namespace; refusal precedes journal reservation and DMK effects.
A correction or retraction signed by another embodiment of the same being
retains the assertion's namespace and memory identity. The signed event chain
still records the origin of each correction; the namespace is not a claim that
one body authored every revision. A fork or gap remains an error, not a reason
to select whichever copy arrived last.

Existing generic DM-034 source-instance aliases retain their original namespace
semantics for compatibility with frozen profiles. They are not evidence of
per-embodiment attribution and MUST NOT be used for cross-host attributed
adoption. This change does not relabel or rewrite an existing DMK namespace.
The checkpoint remains the complete same-being personal-memory checkpoint;
receiving another lane can therefore require refreshing a namespace's checkpoint
even when its own selected statements did not change.

Sync receipts authenticate event intake, not content availability or local
projection. The operator MUST independently provide the statement bytes named
by the accepted event, require exact length/hash/media validation, and explicitly
perform local projection. Missing bytes are retryable unavailable content;
substituted bytes are a mismatch. Neither condition creates a retrieval row.

## Mapping and effect proof

An accepted Matrix `assert` maps to DMK `project`; `correct` maps to `advance`;
`retract` maps to `retract`. Every request binds:

- adapter and exact target versions;
- deterministic request ID and caller idempotency key;
- source instance, subject and author;
- memory ID and personal category;
- event ID, event content hash, sequence and exact predecessor;
- content reference or explicit retraction;
- projector identity; and
- the personal-memory-only Matrix checkpoint.

The checkpoint is derived from all known accepted personal-memory event
IDs/hashes for this being. Unrelated ledger events do not change it. A fork,
gap, regression, invariant change or incorrect predecessor makes the complete
personal lane unusable; the adapter never chooses a winner.

DMK returns a content-derived receipt. Matrix validates the complete request
hash, idempotency key, operation, target, namespace, projection, predecessor,
head, statement, checkpoint and DMK receipt ID. It then performs a fresh
`inspect` and compares current effect truth before persisting local success.

The resulting `dm.memory-projection.receipt/v2` repeats the source instance and
subject so its namespace and projection IDs can be recomputed without ambient
profile state. Its own ID content-addresses every field. Shape-valid substituted
IDs, heads or statement references fail before receipt-ID comparison.

## Recovery journal and concurrency

The owner-local SQLite journal stores exact canonical intent/request bytes and
either `pending` or `completed` state. It is recovery state, never memory
authority. Its parent, database and process-lock file must be regular,
owner-owned and inaccessible to group/other users.

An advisory file lock serializes projection/rebuild effects across threads and
processes sharing the journal. The operating system releases it after a crash.
SQLite uses `BEGIN IMMEDIATE`, `DELETE` journaling and `synchronous=FULL` for
durable state transitions.

| Failure point | Durable state | Recovery |
| --- | --- | --- |
| before journal reservation | no request | rebuild exact request from current head |
| after reservation, before DMK | `pending` | replay the byte-identical request |
| after DMK commit, before response | `pending` | DMK idempotency/effect truth, then fresh Matrix observation |
| after DMK response, before journal completion | `pending` | replay and re-observe; never trust cached response |
| after journal completion | `completed` | re-observe DMK and Matrix before returning cached receipt |
| DMK contradiction | either | return discrepancy; do not claim success |
| DMK unavailable | either | return retryable unverifiable state; do not claim success |

The same idempotency key with different event/intent/request bytes is a durable
conflict. An exact duplicate returns the same receipt only while current effect
truth still matches.

## Verified recall

Recall first verifies the complete namespace manifest against current Matrix
lanes, then inspects the requested projection and rechecks its current head.
Only an active exact match is presented. The returned origin states
`daimon-projection` and retains source instance, subject, author, memory,
category, event head, classification and projector.

Missing active, stale, deleted active, extra, content-drifted, checkpoint-ahead or
manifest-mismatched rows fail closed. Retrieval scores and embeddings do not
participate in verification. DMK keeps projection rows embedding-disabled and
generic DMK mutation/publication paths refuse them at the pinned boundary.
A retracted lane may have no DMK row after an active-head rebuild. If an inactive
row remains, its current retraction head, statement reference and namespace MUST
still match the signed lane. Active rows remain mandatory; duplicated, extra or
resurrected rows remain discrepancies.

## Deterministic rebuild

`rebuild-plan` is non-mutating. It resolves current Matrix content, sorts active
heads by memory ID and asks DMK to produce a closed plan for one exact
namespace. The Matrix wrapper binds its checkpoint, expected manifest hash,
the canonical DMK plan hash and a content-derived Matrix plan ID.

Immediately before `rebuild-apply`, Matrix:

1. revalidates the wrapper and embedded DMK plan;
2. reconstructs the expected DMK request from the current ledger and content;
3. requires the same Matrix checkpoint and manifest;
4. recomputes target, namespace, entries and DMK plan identity;
5. applies through DMK's atomic namespace transaction; and
6. verifies the resulting complete namespace again.

An identical checkpoint/projector produces the same logical manifest even when
DMK's local generation advances. Rebuild replaces only the exact Daimon
namespace. It does not select a shelf, author, database or filesystem root and
does not touch DMK-native, Wiki-index, collective-memory or other projector
records.

## Existing-DMK dry run and cutover

DM-034 performs no live migration. Before a later canary, an operator uses an
isolated copy or synthetic workspace and follows this order:

1. Verify that the DMK checkout contains the pinned commit and that the logical
   target instance is the configured instance.
2. Initialize/upgrade DMK through its supported command, then capture
   `memoryctl.py stats`. Do not publish its `db_path`.
3. Take a SQLite backup through the backup API. On the backup, require
   `integrity_check=ok`, no foreign-key violations, record count-only origin
   classes and compute only backup byte length/SHA-256 for evidence.
4. Confirm the DMK projection `verify` query returns either the expected exact
   namespace or `projection_namespace_unknown`. On a fully initialized pinned
   database, both `stats` and an unknown-namespace `verify` leave database bytes
   unchanged; the integration test asserts this property.
5. Keep the LLM Wiki authoritative paths and the generated DMK projection-vault
   path disjoint. Refuse unresolved origin, title/namespace or path overlap.
6. Build the Matrix/DMK rebuild plan. `prior=null` is the expected first
   cutover. Planning must leave the source database digest unchanged.
7. Apply only into the dedicated derived namespace, verify the full manifest,
   and query a synthetic projected item through verified recall.
8. Re-run native/Wiki retrieval and count/integrity checks. No pre-existing row
   may disappear, change authority class or become a Daimon projection.

Existing DMK-native and Wiki-index rows are deliberately not imported into
personal lanes: they lack canonical `/me` authorship. A future import must use
the separate quarantine/source-decision protocol; it cannot be hidden in this
cutover.

Public evidence contains counts, booleans, stable IDs and hashes only—never
private statement text, paths, credentials, live database bytes or host
configuration. The checked-in vectors use synthetic text and identities.

## Rollback

Before any projection, rollback disables the adapter and retains/restores the
verified pre-cutover SQLite backup. After a projection has existed, do not drop
or reinterpret its DMK provenance/history tables. Disable the writer, preserve
the database as audit evidence and use a forward migration. If retrieval must
be cleared, apply a verified empty rebuild to the exact namespace or explicit
Matrix retractions; never delete by shelf/path/title.

Restoring the pre-cutover backup affects only DMK's disposable view. Matrix
events and decisions remain unchanged and can rebuild later. A failed or
partial rollback never makes DMK authoritative.

## From v1

Contract v1 was the same projection under the kit's former name. The kit from v4 on
does not speak it and this library no longer writes, reads or verifies it:

- The rows are in the kit. Its own converter gives them the v2 identifiers in place,
  after checking each namespace against its manifest, and keeps a pre-image. Records,
  text and chapters stay.
- A v1 recovery journal is refused (`projection_journal_schema_unsupported`). Finish
  or discard what it has pending with the release that wrote it, keep it as it is, and
  start a new journal. The next projection of a memory verifies and advances the
  converted row.
- Replaying a request that v1 already applied is refused
  (`projection_idempotency_conflict`): its effect is there, and `verify` shows it.
- No signed or ledger document contains a v1 projection identifier, so none is
  rewritten.

## Public artifacts and verification

Closed Draft 2020-12 contracts are in
`schemas/memory-projection/v2/contracts.schema.json`. Deterministic Matrix/DMK
interop vectors are in `vectors/memory-projection/v2/` and bind the DMK commit
in their index. Regenerate with:

```bash
python tools/generate_dm034_vectors.py
```

The real integration test invokes the pinned DMK CLI against temporary SQLite;
there is no mock or direct-SQL success path. Fault injection uses deliberate
SQLite corruption/deletion only to prove detection and repair. It covers
assert/correct/retract/recall, response loss, concurrent duplicates, conflicts,
effect-truth drift, rebuild deletion, pre-cutover backup/restore, native-row
survival, closed schemas and environment-independent vectors.

This card's deployment status is `N/A`: synthetic isolated DMK integration
only. Live CompAII state/cutover remains gated by later canary cards.
