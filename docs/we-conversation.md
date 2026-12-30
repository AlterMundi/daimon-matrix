# Intra-being conversation: the `/we` lane

Status: normative for the lane implemented by `daimon_matrix.we_messaging`.

**2026-12-06 (Nicolás):** communication between a being's bodies happens through
*encargos*, attributed handoffs between organized topics, not between harnesses.
`being@host` is that host's integrating conversation; another body sends it an
encargo, it routes it to the right topic and the result returns with its
authorship. Harness is never part of an address or routing key. The
per-embodiment addressee of this lane, and its label resolution, are removal
candidates for the `/we` unification planned after the membership v2 rollout
([membership v2 §6.1](../specs/tribe-membership.md)); nothing is removed yet.

One being can be embodied in several harnesses and hosts at once. Those
embodiments converse through the `/we` lane, whose authority is root-validated
same-being membership. A being has one will, so there is no second consent to
record: this lane never involves a relationship, a tribe, a membership episode or
a grant, and none may be synthesized to fill a field. That is why
`relationship_requires_distinct_beings` stays exactly as it is while siblings still
talk to each other.

## Audience and addressee are different things

Three ideas stay separate, and only the last two belong to this lane.

- **Carrier set**: DM-054 resolves `/we` to every active embodiment of the being,
  the author included, and the sealed delivery profile authorizes exactly that
  list. One envelope therefore carries one wrapped key per active embodiment. Who
  can decrypt is not a choice this lane makes: it consumes the resolution the
  resolver already signs, and re-derives the same set from it on the receiving
  side, so an envelope can neither redirect a message nor widen who hears it.
- **Audience**: the carrier set minus the author. These are the embodiments a
  message may be addressed to. Hearing is not a request to answer.
- **Addressee**: an explicit, sorted, deduplicated set of embodiment IDs inside the
  audience. Only the addressee is expected to answer. A reply names the addressee
  it answers, so an off-address response is visible as such instead of being
  silently ambiguous.

Being-level addressing — a message to the being that any embodiment may take — is a
later additive form of the same field, not a rewrite.

## Fail-closed rules

- A resolution target that is not `scope_kind=we` with `recipient_type=embodiment`,
  or whose receipt origin differs from its recipient, is rejected.
- Duplicated audience members, an empty audience after excluding the sender, and an
  audience larger than the recipient bound are rejected. A message to nobody is not
  a conversation; a note to self belongs in the ledger lane.
- An empty, duplicated or out-of-audience addressee set is rejected, and an
  addressee is never inferred from route, alias, transport, harness or
  configuration.
- An embodiment that is not active in the bound manifest, or whose credential is
  not root-authorized, cannot be a recipient.
- The author holds a wrapped key for its own message and is still refused intake.
  A message to yourself is a ledger note, not a conversation, and that refusal is
  an explicit rule rather than a narrower seal the authorization would reject.

## Delivery and evidence

One message is one ordinary signed ledger event, and its audience is one signed
`/we` resolution that names it as a causal parent. Both are authored idempotently
under a caller-supplied request id, so an exact retry says the same thing once
instead of repeating it. The pair is sealed with the existing root-bound delivery
profile into a single envelope with one wrapped key per embodiment in the carrier
set.

Each recipient authors its own receipt, so authorship stays per body, and the
sender keeps every sibling receipt it receives, which is how one being can see
which of its bodies heard a message. A receipt's identity covers everything but
the instant it was observed, so a retried intake returns the same signed receipt.

Receiving conversation evidence does not require synchronizing unrelated earlier
experiences. The authenticated message and frozen audience are atomically retained
in the protected ledger's separate `conversation_evidence` table; returned sibling
receipts use that same path. Every signature is verified. Event IDs and origin
positions must agree byte-for-byte with both retained conversation evidence and
any existing or subsequently imported history. Evidence does not advance a chain
head, known-event feed, peer sync cursor, adoption or causal completeness.

The recipient's receipt is an ordinary idempotent local signed event. Its payload
binds the exact message and resolution IDs/hashes, recipient, thread, outcome and
observation time; these references attest durable speech retention, not history
uptake. New receipts therefore do not require the remote message as a known
causal parent. Previously authored receipts and their original causal edges are
preserved and returned unchanged on exact retry.

The sparse evidence reservoir rejects a new intake before acknowledgment if it
would exceed 10000 events or64MiB of canonical event bytes. Exact repeats consume
no additional capacity. A later valid full sync reclaims only a redundant sparse
copy once the exact original is known in history; the original and conversation
read position remain intact. No automatic history fetch, eviction, archive,
background reader or model activation is involved. Capacity/integrity failures
retain a bounded reason code in the existing runtime journal; carrier rejection
alone never establishes whether a recipient already retained speech.

The randomized sealed payload is persisted before transport. Exact retry recovers
the same payload; an expired saved inner payload is not silently resealed. The
existing peer outbox may renew an outer carrier only while the original inner
payload remains valid. Its deadline may not outlive the shortest credential
validity in the carrier set. Nothing here widens resource authority, and nothing
creates relationship, membership or grant evidence.

## Visibility

The lane is inventoried in `docs/mandatory-telegram-visibility.md` as intra-being.
It carries no inter-daimon message, so the mandatory inter-daimon mirror does not
apply; the lane remains authorized, digest-bound and journaled as egress
operations. Received speech stays in the being's protected conversation evidence
until full-history synchronization owns those exact bytes; the conversation
reader covers both stores. Cross-being conversation keeps its confirmed echo.

`we.conversation.page` stable pagination uses a store-bound
`dm.we.conversation-cursor/v1` over retained intake order. It includes known local
events and independently retained speech without presenting the same event again
when a later full sync makes it known. Existing `dm.we.known-cursor/v1` reader
cursors are verified against their original boundary and translated to the same
event in the conversation feed. They are not interpreted as arbitrary positions
in a different feed. Wrong-store, restored-away and malformed boundaries reject.
The older timestamp reader remains available; new integrations should use stable
cursor pagination, which also discovers late arrivals with older origin dates.
The generic known-event reader and sync cursor semantics remain unchanged.

An authenticated local reader can inspect the addressed recipient of one
previously submitted local request without reading the message or retransmitting
it. Pass a closed `retained_delivery` selector with the original
`request_id`, exact `thread_id` and selected `recipient_id` to
`we.conversation.page`. This variant returns `dm.we.retained-delivery/v1`.
A delivered result contains the immutable message ID and hash and the signed
recipient's receipt event ID. When that exact receipt is unavailable the result
is unconfirmed. A different thread or an unaddressed sibling cannot satisfy the
lookup, even if another sibling received the same carrier.

## Surface

The lane is reachable only through the local authenticated API, and only when a
human asks:

- `we.converse` — MCP tool `we_converse`, CLI `daimon we converse`. Authors, seals
  and delivers one message. The audience is resolved by DM-054 at send time, so a
  sibling enrolled since the last message is included in the next one
  automatically, with nothing to reconfigure and nobody to grant anything.
- `we.conversation.page` — MCP tool `we_conversation_page`, CLI `daimon we
  conversation-page`. Reads this being's own conversation back, optionally filtered
  by thread and paged by a cursor. It authors nothing and belongs to the observe
  profile.

`we.converse` sits in the peer capability profile because it uses the carrier;
`we.conversation.page` sits in the observe profile. Neither is reachable without a
capability that names it, and no capability is ever minted for the whole surface.

Addressees may be given as embodiment ids or as owner-local labels of the form
`<being>.<harness>@<host>`. A being-level label — just `<being>` — resolves to
every embodiment of that being, which is how a message is addressed to a sibling
without depending on which harness or host it happens to be running in today.
Read results carry both the id and the rendered label.

Labels come from an owner-local `labels.json` in the runtime state root, are
derived from signed manifest facts plus an owner-chosen name, and authorize
nothing: every id a label resolves to is still checked against the root manifest
and the signed audience, so a stale or tampered registry can misname a body or
fail a request and cannot widen one. The file is optional — without it the surface
speaks ids — and when present it is refused unless it is a regular owner-only file
with a valid closed registry. A label-shaped name that resolves to nothing fails
loudly instead of being silently reinterpreted as an id.

### Rollout consequence, stated plainly

A capability profile bounds what a stored capability may carry, and a stored
capability that predates a method added to its profile is **accepted**: holding
less authority than the profile allows is least authority, not drift. What is
refused is the other direction — a method the profile no longer names, or a
profile or slot that does not match.

So `we.converse` joining the `weave` profile and `we.conversation.page` joining
`observe` does not make an older bundle unloadable. A runtime bundled before this
change loads and serves normally; it simply cannot reach the lane, and the refusal
arrives at request authentication rather than at load. Observed on two live bodies
of one being, both bundled before the change: each carries five of the six current
`weave` methods, missing exactly `we.converse`, and both load and answer
`runtime.status`, `scope.we` and `memory.execute`.

**There is no in-place re-mint.** Signed capabilities are immutable and no tool
refreshes one: capability sets are created by genesis, by the first embodiment and
by rebirth, and `runtime.py` states the rule directly — bundles advance only by
rebirth. `daimon_matrix.operator_runtime_upgrade` is not a general remedy. It is a
legacy conversion pinned to one exact source revision and to an exact SHA-256 over
all 48 files of that source tree, and it refuses any other source, so it cannot
re-mint a body bundled from a later commit.

The operational rule is therefore:

- a host that must reach the lane is **born from a current bundle**;
- an existing body that must reach the lane needs a **new embodiment, through
  rebirth**, because bundle creation is the only thing that makes a capability set.

A new *incarnation* of the same embodiment is not enough, and the difference decides
whether a plan works. An authority epoch retires the previous incarnation's row and
adds an active one for the same embodiment, the same body ref and the same embodiment
credential, with fresh incarnation custody — but it carries the existing capability
set forward unchanged. Capability sets are created at bundle creation alone, so a
re-incarnated body still cannot reach the lane.

Plan for one of those two. Do not plan a re-mint step, because there is no such
step to take, and discovering that at the host mid-rollout is the expensive way to
learn it.

Putting the lane in its own new profile was considered and rejected: the bundle
schemas pin the capability count at exactly twelve for both v7 and v8, so a new
role would need a v9 bundle schema, its vectors and its ceremony, and would still
leave every older bundle unable to reach the lane. No capability is ever widened in
place, and the lane stays unreachable with an older capability — which is the
fail-closed behaviour wanted here rather than a defect to route around.

## Human-request-only

Reading, sending and replying on this lane happen only when a human asks. No inbox
polling, startup or turn hooks, timers, notifications, wakeups, automatic reads or
autonomous replies are installed, and receiving a message never authorizes
answering it.

This is about the conversation. State convergence between bodies of one being
(`we.sync.peer-pull`) is regular and needs no request: where the being configures
it, each body pulls from its siblings when its sleep ends
([DMK, `we-exchange.md`](https://github.com/AlterMundi/daimon-memory-kit/blob/main/docs/we-exchange.md)).
It reads no inbox, wakes nobody and adopts nothing.

## Delivery outcomes and manual recovery

A successful owner RPC is not proof every sibling received the message. Inspect
`deliveries`: `delivered` carries the sibling's authenticated signed receipt;
`rejected` records a definite carrier refusal; `undetermined` records a timeout
or ambiguous carrier result. Local busy/conflicting requests are also
`undetermined`: they cannot prove what an earlier attempt delivered. An unavailable sibling does not interrupt attempts
to the remaining signed audience. Malformed or forged receipts still fail closed.
No status authorizes a reply or an automatic retry.

The sender persists the first sealed conversation payload in its existing owner
RPC journal before transport. An exact manual retry, including after a cold
restart, reuses that payload and the original signed message/resolution. Live
carriers reuse their confirmed mirrors and original receipt. Expired carriers can
use the peer outbox's existing generation recovery while the inner message remains
valid; a new encrypted carrier can require a separate mirror confirmation. An
expired inner message, changed request, authority mismatch or tampered saved
payload refuses before delivery; it is never silently reauthored or resealed.

Older attempts without a saved payload do not gain a reconstructed retry artifact.
Retain their native outcomes and confirmed echoes; do not reset their outbox or
hide an undetermined delivery with a fresh message ID. A definite rejected attempt
may be followed by an explicitly bounded new message after correcting its cause.

If a recipient reports a signed sequence gap, converge its missing history through
the official `we.sync.peer-pull` operation before conversation recovery, without
waiting for the next regular pull. This is state convergence, not an inbox read, an agent reply or a mirror
post. Preserve the original author's sequence and all existing embodiments.
