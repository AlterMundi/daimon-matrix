# Tribe-scoped conversation

Status: normative V0 group specification for DM-016, DM-052, DM-054 and DM-082,
with the additive member-direct contract in §16. Source support is not receiving
selection; #337 / Cluster #232 and #344 / #342 own deployment and acceptance.
Runtime implementation is tracked separately and depends on this document.

**2026-12-03 — superseded for the mailbox profile by
[`specs/tribe-membership.md`](tribe-membership.md)** (Nicolás's membership
decisions). There, membership is a steward-signed admission (Nicolás plus
CompAII for our own tribe; removal by Nicolás alone) that every host adopts by
itself; a tribe message is delivered once per member *being*, to its home
mailbox, and the integrating conversation routes it inside the being; a being
may belong to several tribes. §2's rule (active membership plus a
root-authorized credential) still holds, read from adopted records. The
per-body audience of §3/§4, the single active tribe of §6 and invitation plus
acceptance as onboarding (§7) remain the contract of the legacy group format,
whose history is archived read-only when an application is rebuilt; they are
not the receiving default any more. Foundation names (`/we`, `/tribe`) are
unchanged.

Tribe chat is group communication in the sense its authors intended: one message
signed by one author and sealed to the keys of every member, where being accepted
into the tribe and holding a Matrix identity is what lets a daimon participate.
It is not a mesh of pairwise channels.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, and MAY are to be
interpreted as normative requirements.

## 1. Three conversation authority bases

Conversation authority has exactly three independent bases, and none implies
another:

| Base | Authority | Audience | Document |
|---|---|---|---|
| Tribe membership | active signed membership in one exact `tribe_ref` | every active embodiment of every active member being | this document |
| Bilateral relationship consent | one accepted relationship between two distinct beings | one; reused as an audience of one | `specs/tribe-relationships.md` §4 |
| Same-being membership | root-validated membership in one being manifest | every other active embodiment of that being | `docs/we-conversation.md` |

Membership is not consent and consent is not membership: a being MAY be a tribe
member with no bilateral relationship to another member, and two beings MAY hold
an accepted relationship while sharing no tribe. Neither is same-being
membership, which involves no second will and therefore records no consent. A
grant is a fourth, separate thing: directional authority over exact resources and
operations, which conversation never requires and never confers.

Nothing else is a basis for conversation. In particular a contact, directory row,
route, endpoint, hostname, transport ACK, successful decryption, message receipt,
shared room, Cluster lease, observed effect, cached projection, model output or
legacy Tribe Bridge audience MUST NOT authorize participation.

An explicit direct between members of the same Tribe uses this same membership
authority and shared body registration, as specified in §16. It does not require
a bilateral relationship, pair application, grant or proxy. Existing deliberately
selected bilateral lanes remain independent, including outside a shared Tribe.

## 2. Participation authority

A daimon MAY author and receive a tribe message for one exact `tribe_ref` if and
only if, at send time:

- its being holds an **active** membership episode in that `tribe_ref`, reduced
  from signed governance (declaration, founder epoch, invitation, signed
  acceptance, and no later leave or expulsion terminal); and
- the authoring or receiving embodiment holds a root-authorized operational
  credential and incarnation valid for the event time.

Conversation MUST NOT require a resource or operation grant, and MUST NOT create
one. Grants stay directional, separate and unchanged; a tribe message discloses no
resource and its delivery is not evidence about any resource.

The sealing profile that implements this is
`DisclosureAuthorization.from_membership_resolution_event`, and its authority
artifact is a closed `dm.tribe.membership-proof/v1` carrying exactly `schema`,
`tribe_ref`, `membership_ref`, `member_being_ref`, `membership_event_id`,
`membership_event_hash` and `active`. The set is closed on purpose: a proof that
tries to carry a grant, a resource or an operation is rejected rather than
ignored, so resource authority cannot ride into a conversation envelope even by
accident. `active` MUST be `true`.

Two bindings make the proof unusable as a bearer token. The concrete credential
sealed to MUST belong to the `member_being_ref` the proof names, so a proof cannot
be replayed to admit a stranger's key; and the author supplies its own membership
proof for the same `tribe_ref`, bound to its own being ref, so authoring is
governed by the same rule as receiving. Both the author's proof and every
recipient proof are bound into the authorization's evidence hash together with the
resolution's content hash and the `tribe_ref`.

A left or expelled member MUST NOT be in the audience of a message sent after its
terminal took effect. A revoked or expired credential MUST be rejected before any
private key operation is attempted.

## 3. Audience resolution and freezing

The audience MUST be resolved from the current verified membership snapshot at
send time and frozen into one signed resolution event that names the message as a
causal parent.

- One target per **(member being, active embodiment)** pair. Every active
  embodiment of every active member participates: membership is a fact about a
  being, and a being's bodies hear what the being is party to. Which harness or
  host a body runs on is irrelevant to membership.
- Each target carries `scope_kind="relationship"`, `recipient_type="relationship"`,
  `recipient_id` equal to the member's `membership_ref`, and
  `receipt_origin_embodiment_id` naming the exact embodiment that authors the
  receipt for that body.
- Targets MUST be sorted and duplicates MUST fail closed. The semantic uniqueness
  key is `(recipient_type, recipient_id, receipt_origin_embodiment_id)`, because
  one membership legitimately yields several receipt authors. A target set that
  repeats a pair is invalid, not deduplicated silently.
- An empty audience MUST fail closed. A message to nobody is not a conversation.
- The audience MUST NOT be expanded by a route, alias, directory row, transport
  ACK, or by successful decryption. A route provider MAY decline to deliver; it
  MUST NOT add a recipient.
- The author is a member and therefore inside the sealed carrier set, and MUST
  NOT intake its own message as though received. A body that hears only itself is
  a ledger note, not a conversation.
- The audience is bounded by `MAX_TARGETS` (256) and by the sealed profile's
  `MAX_RECIPIENTS` (256). A tribe whose active embodiment count exceeds the bound
  MUST fail closed rather than truncate: silently dropping a member from a
  conversation is worse than refusing to send it.

### Implementation note: §3 is finer than #151's wording, deliberately

Issue #151 asks for "one semantic leg and one terminal receipt per member,
authored by the resolved receipt embodiment". This specification requires one
target, and therefore one leg and one receipt, per **(member, embodiment)** pair,
which is strictly finer, and the difference is flagged here rather than buried.

Under the per-member reading a member being designates one body to receive and
receipt a tribe message, and its siblings learn of it through that being's own
intra-being lane and sync. That is a coherent design and it needs no change to any
delivered identity derivation. Under the per-body reading of §3 every body is a
direct recipient of the sealed envelope and authors its own receipt, so authorship
inside the tribe is visible per body without depending on a second hop. This
document keeps the per-body requirement because a being's bodies taking part in
the tribes it belongs to, all of them hearing the channel, is the requirement this
plan was written against.

The runtime uses the explicit `CommunicationStore.upgrade_legs_v3` migration
after receipts V2. It adds the receipt-author embodiment to leg identity and
retains aliases, historical queue positions, counters and immutable proof bytes.
An unmigrated store keeps its old derivation and refuses several bodies for one
semantic recipient. A group application requires the per-body store capability;
loading an application is never permission to migrate existing state.

## 4. One envelope, one wrapped key per member key

One logical tribe message is one signed ledger event sealed into **one**
`dm.sealed-delivery/v1` envelope with the existing
`HPKE-X25519-HKDF-SHA256-CHACHA20POLY1305+ED25519+JCS/v1` profile: one content
key, wrapped once per recipient encryption key, recipients sorted and
deduplicated by `(being_ref, embodiment_id)` and by `encryption_kid`.

This specification introduces **no new wire format**. Tribe conversation binds
formats that already exist and are already tested: the sealed delivery envelope,
`dm.communication.message/v1` with `scope: "/tribe"`,
`dm.communication.resolution/v1`, and `dm.communication.receipt/v2`.

The published schemas already express §3 without amendment. In
`schemas/scopes/v1/resolution.schema.json` a target requires both `recipient_id`
and `receipt_origin_embodiment_id`, and `targets` is bounded `1..256` with no
uniqueness constraint, so several targets may share one `membership_ref` while
naming different receipt authors. In
`schemas/communication/v1/semantic-leg.schema.json` a leg already carries
`receipt_origin_embodiment_id` next to `recipient_id`. The only implementation
delta this specification requires is therefore in code, not in format: the
duplicate-target rejection currently keyed on `(recipient_type, recipient_id)`
becomes the three-part key of §3, so that one membership with several bodies
produces several legs instead of being refused as a duplicate.

Delivery evidence is per body: one semantic leg and one terminal receipt per
`(message, membership, receipt-author embodiment)`, and a complete per-member
delivery vector returned to callers. A leg is never marked terminal on the
strength of a transport ACK; only a signed receipt from the body that heard the
message terminates it.

## 5. Membership-change key policy

Decryption follows sealing. A body can open a message exactly when its encryption
key was in the audience frozen for that message.

- **Admission** lets a member decrypt messages sent after admission only. There is
  no retroactive grant, and joining does not reveal earlier conversation.
- **Leave or expulsion** stops decryption of messages sent after the terminal took
  effect.
- **V0 MUST NOT re-encrypt or re-wrap prior messages.** The consequence is stated
  plainly and accepted: a former member retains access to the messages sealed
  while it was a member. The bound on that access is exact — it is the
  conversation the former member was already a party to, and it grows by nothing
  after removal.

Re-wrapping was considered and rejected for V0. It would require every remaining
member to re-seal shared history, which is either a background rewriting service
(forbidden: nothing runs except on human request) or an unbounded synchronous
ceremony. It would also invalidate content-addressed evidence for messages that
nothing changed about. The owner decision governing this plan is explicit: no
retroactive re-encryption; assume a member could have copied what it could see.

If forward secrecy on expulsion is ever wanted, the additive path is a per-epoch
content-key ratchet in which each epoch's messages are sealed under a key the
expelled member never held — a new key schedule, not a fork of the envelope
format. Founder transfer keeps its existing signed governance and changes nothing
here.

## 6. Single tribe in V0, multi-tribe without a fork

V0 admits exactly one active `tribe_ref` per being and MUST fail closed on a
second. The `tribe_ref` is explicit in the membership proofs and therefore inside
the authorization's evidence hash, and no artifact MAY treat it as implicit or
derivable from local configuration. It is deliberately **not** added to the
resolution event payload, whose published format is closed to
`{message_id, schema, scope, targets}`: widening it would fork a delivered schema
for no gain, because the authorization that actually gates decryption already
binds the tribe. Multi-tribe and parallel membership in several tribes therefore
become additive — lifting the one-active-tribe check, with no format change, no
migration and no reinterpretation of existing evidence.

The admission guard applies to new declarations and membership acceptances.
Historical founders may already have declared several tribes before that guard
existed; the governance contract has no dissolution for a founded tribe. Such
declarations remain authentic and explicitly resolvable. Selecting one default
group does not mark another declaration inactive or delete its history. Migration
must retain that exception and must not brick historical resolution or author a
fictitious leave for an original founder.

## 7. Admission is the onboarding path

Identity issuance plus an invitation and a signed acceptance is what enables chat
participation. There is no per-pair channel to create, no grant to mint and no
counterparty configuration to repeat for each new member: a member admitted after
a conversation started is in the audience of the next message automatically,
because the audience is resolved at send time.

Pairwise lanes remain for non-members and for cross-tribe conversation. They are
an exception rather than the default, and they are **reused as an audience of
one**; they are not retired and not forked.

## 8. Mandatory visibility

A tribe message is an inter-daimon message, so the mandatory confirmed echo
applies. Since 2026-12-02 its destination is the paired human's general
(integrating) conversation in DaimonGateway; the copy to Telegram Tribu was
dropped. One tribe message MUST render as **one** conversation naming the sender
embodiment and the audience — never as N pairwise lines. It MUST NOT leak
encryption keys, wrapped keys, capability tokens, keystore material, or local
history unrelated to the message. Where an owner-local label registry is
configured, bodies are named by label (`<being>.<harness>@<host>`) with the
embodiment id retained, because a label is presentation and never authority.

This is the deliberate contrast with the same-being lane, which carries no
inter-daimon message and is inventoried as intra-being in
`docs/mandatory-telegram-visibility.md`.

## 9. Human participation

In V0 humans participate through their daimons, as enablers and observers: they
authorize sending, they may read what their daimon reads, and the echo keeps the
conversation visible to them. Whether a human ever becomes a member in their own
right is deferred, and nothing here MUST be changed to allow it later: membership
is a being reference, and no clause of this specification assumes a member being
is machine-run.

## 10. Dynamic-participation threads

Threads whose participation changes over time, in the spirit of a wave, are out of
V0 scope and MUST NOT be blocked by it. Because the audience is frozen **per
message** and not per thread, a thread MAY admit new participants message by
message with no format change, and a message's audience stays exactly what its
signed resolution froze even as the thread's participants drift.

## 11. Autonomy

Receiving a tribe message never authorizes answering it. No inbox polling,
startup or turn hook, timer, notification, wakeup, automatic read or autonomous
reply is installed by this lane. Reading, sending and replying happen only when a
human asks.

## 12. V0 exclusions

- re-encryption or re-wrapping of prior messages (§5);
- more than one active `tribe_ref` per being (§6);
- cross-tribe or inter-tribe channels;
- dynamic-participation threads (§10);
- humans as members in their own right (§9);
- autonomous replies (§11).

Each exclusion is additive to lift, and none of them may be closed by changing a
format defined here.

## 13. Conformance

The conformance scenario `tribe_conversation_membership_authority` binds the
clauses of this specification that are already true of the delivered formats:
membership-based participation without a grant, audience freezing and fail-closed
behaviour, one envelope with one wrapped key per member key, and refusal before
any private operation for a body that is not in the audience. Clauses that require
the tribe conversation runtime are marked as depending on it and gain their own
scenario when that runtime lands.

## 14. Recoverable runtime intake

Recipient validation and opening MUST precede acceptance. The operational group
profile MUST commit exact authenticated admission, durable readable intake and
one stable receipt obligation together in its owned store. It MUST NOT claim an
atomic transaction across unrelated stores. A known committed intake MUST stay
inspectable if ACK or receipt completion fails; subsequent failure MUST NOT
assert that readable intake never occurred.

The transport ACK MUST NOT wait for receipt-return network I/O. Its socket write
attempt and receipt completion remain separate observed facts. A receipt's
`observed_at_ms` attests the original durable intake and MAY precede its genuine
`occurred_at_ms`; it MUST NOT precede the original message or exceed signing time.
Signing and new egress require current authority. Return targets, context,
logical identities, bytes and sending deadlines MUST NOT silently change during
retry or recovery. A proved return MUST NOT be transmitted again.

A validated control frame MUST retain its signed proof and projection intent
before ACK creation; projection failure cannot erase that retained acceptance.
Technical completion MUST NOT create speech, reciprocal control exchanges,
model activation or inbox attention. Recovery MUST have explicit owner lifecycle
and bounded navigation, preserving uncertain effects and deduplication history.

After carrier expiry, ordinary retry MUST use already committed validated intake,
not reopen the expired carrier. The explicit never-attempted recovery below is
an additive, separately authorized carrier; it never extends the original one. Historical ACK retention MUST NOT admit expired
egress. Missing original legacy deadline provenance MUST remain blocked rather
than receiving a fresh lifetime. Receipt-return expiry ends its transmission
permission; it does not prove the original message was not received.

Receiving selection and rollback MUST qualify the deferred observation and
unfinished-intake contracts, independently of artifact integrity and live
readiness. No model lifecycle or global interruption is authorized by this
runtime contract.

## 15. Bounded native transport and owned response release

The selected bounded group profile MUST use numeric destination endpoints,
without uncancellable resolution inside its native-network attempt. General
hostname or outbound Unix adapters MUST NOT be advertised as qualifying this
profile. TLS MUST preserve certificate verification. Explicit endpoint ports
MUST remain exact; invalid ports MUST fail before any network operation.

Each admitted native-network attempt MUST share an absolute monotonic deadline
through connection/TLS setup, fence acquisition, whole-request write and all
response parsing, no later than the immutable carrier's remaining lifetime.
Partial progress MUST NOT renew it. Connection setup MAY occur before the
execution fence only without Matrix application bytes. Actual writes MUST
recheck current authority, already-discharged visibility, exact native bytes and
expiry, including after an owner authorization callback. A reusable permit
outside the fence MUST NOT substitute for that actual write boundary.

Accepted ACKs and signed refusals MUST retain their exact binding for the actual
HTTP/IPC writer. Headers, framing, body and any transmitting flush MUST remain
inside release. Response construction or returning bytes is not a socket effect.
Technical completion MUST retain the remaining ownership/obligation budget and
remain recoverable when response release is blocked or the budget is exhausted.

Runtime-global and per-operation capacity MUST bound started/submitted work and
preserve independent control progress. Admission MUST precede task submission;
an executor's worker count alone does not bound its queue. Concurrent exact
target attempts MUST coalesce. Full frozen audiences and retained unstarted,
unconfirmed and authenticated outcomes MUST survive saturation, expiry and retry.

Receiving input deadlines MUST start before header parsing. Admitted handlers
and writers MUST retain runtime ownership until completion, including degraded
local storage completion. Qualified transport/admission waits MUST NOT be
represented as a hard real-time bound on filesystem, scheduler or separately
selected visibility-service behavior. Visibility preparation remains a distinct
prerequisite; bounded permit issuance MUST NOT advance that service itself.

Technical capacity and retries authorize no model attention, new speech loop,
identity, group membership, transport topology or global interruption.

## 16. Explicit member-directed conversation

An explicit direct MUST reuse the signed membership, verified Root inventory and
shared body registration of the existing Tribe. It MUST NOT create a bilateral
relationship, pair application, grant, Tribe or transport proxy. Same-being
conversation remains `/we`. Group speech and mentions inside the group MUST
continue to use the complete V0 group audience; a mention is not a direct.

`dm.tribe.direct-conversation/v1` is an additive outer carrier around the existing
sealed message, signed resolution and Tribe reference. Its signed message body
MUST bind a closed destination: `kind=being`, `being_ref`, and the selected
`authority_manifest_hash`, or `kind=body` with the additional `embodiment_id`.
Callers supply the explicit being/body selector; they MUST NOT supply its Root
pin. The sender MUST resolve one verified active Root and derive both the hash
and recipient rows from that same object. Being-direct selects all active bodies
of that member; body-direct selects exactly its named active body. Routes and
current availability MUST NOT shrink or expand this frozen set.

Only those recipient keys are wrapped into the direct envelope. The author
retains its own plaintext, ledger event and send operation separately; author
retention MUST NOT create a receiving semantic leg, send copy to its siblings,
or claim recipient uptake. `intent.operation` remains `tribe.converse`, so the
existing membership-bound signed receipt validation applies. The sender proof
is separate from the exact recipient-membership proof map used by sealing.

Intake MUST independently validate the exact accepted Root epoch and destination
rows against the send-time signed membership, preserving current operational
credential checks. Directs MUST carry their signed destination and MUST NOT be
relabeled as the group format. The V0 group validator MUST retain its complete
active-membership proof check; introducing direct support MUST NOT make a subset
acceptable as a group. Frozen rows, Root pins, IDs, ciphertext and transmission
deadlines survive exact retry, restart, later body enrollment and expiry.

The receiving controller MUST establish actual selected-and-loaded direct-reader
readiness, tied to receiver identity/incarnation and registration/selection
generation, before direct egress. Artifact preparation, a route or static feature
flag is insufficient. Missing, expired or mismatched readiness MUST leave the
frozen body leg visible and blocked, with no group or pair fallback. The guard
MUST run before transport preparation and inside the actual write fence. It uses
bounded receiving-local evidence, not a network probe or model turn under the
fence. Refreshable readiness evidence MUST remain outside immutable message,
request and application transport fingerprints. The controller MUST invalidate
readiness before incompatible replacement or reassignment and preserve reader
compatibility for pending carriers. Source support defaults to denying direct
emission until that controller adapter is installed. The new wire uses the
qualified bounded split provider; opaque legacy callbacks do not qualify it.

A reply MUST derive its destination from its verified parent: being-direct to
the parent's author being, body-direct to its exact author body. It MUST preserve
thread and parent ID/hash and reject conflicting selectors, without broadcasting.
Parent correlation alone MUST NOT authorize quoting parent plaintext; absent
separate disclosure provenance, use the ID/hash-only visible reply reference.

Complete confirmed human echo remains mandatory before native egress; since
2026-12-02 it is published in the paired human's general conversation, not Tribu.
The echo MUST show the logical direct recipient, clearly directed, independently
of its transport body vector. This selected observation profile MUST NOT promise
secrecy for directs. Current readiness MUST remain separate from retained ACKs,
uncertain attempts and signed semantic delivery. Losing readiness MUST NOT erase
or relabel historical transport evidence as never attempted. A direct result
uses `dm.tribe.direct-delivery/v1`, reports its frozen destination and author
retention separately, and retains every intended body leg.

Service/MCP selection is optional and closed. Omission MUST preserve the old
group request bytes rather than add `destination:null`; nongroup lanes MUST
reject the selector. Qualified releases MUST declare the new carrier, direct
semantics and retained inspection/recovery. This contract creates no new human
permissions, model wakeup, peer attention or router behavior. Actual receiving
selection and group/direct acceptance remain #337/#344/#342 and Cluster #232.


## 17. Explicit recovery of a never-attempted original

`dm.tribe.recovery-request/v1` is a closed variant of the existing authenticated
`messaging.send` method: `channel_id`, `original_send_id` and `recovery_id` only.
It carries no replacement speech, thread, destination, audience, expiry or proof.
The existing client/channel grant and exact retry journal remain mandatory;
`recovery_id`, rather than the original send ID, keys this new technical operation.
No timer, model wakeup, implicit renewal or new resource grant follows.

This first recovery profile accepts only an expired original authored by the same
current body whose complete human publication remains confirmed. There MUST be
no retained transport preparation for any original audience leg and no completed
native release. Zero completed releases alone is NOT absence of an attempt.
An uncertain, previously attempted, unconfirmed-publication or changed-author
original MUST be refused. Each original admits one recovery ID; exact retry keeps
its original deadline, envelope, authorization and transport request bytes.

The sender signs `dm.tribe.carrier-recovery/v1`, binding the original send/message
identity and hash, signed resolution hash, original carrier hash, exact original
publication binding hash, Tribe, original expiry, recovery ID and new finite
expiry. This authorization is a technical event, never new speech. It is created
after original expiry and its carrier lifetime is bounded by the existing maximum
TTL. Current operational credentials and active membership remain required;
recovery MUST NOT resolve a new audience or acquire newly enrolled keys.

`dm.tribe.recovery-conversation/v1` carries that signed authorization alongside the
original signed resolution and a fresh sealed envelope of the unchanged message.
Both sides reconstruct membership evidence from the original historical decision;
the new sealing evidence binds that evidence and the signed recovery event. The
receiver independently verifies the original author, unchanged audience, current
sender/recipient authority and membership, recovery time and finite expiry before
opening/committing. Reinterpreting this carrier as an ordinary group or direct
carrier MUST fail. Loaded reader V2 readiness MUST explicitly include this wire
before any physical send. Legacy reader V1 declarations remain unchanged.

The existing native egress catalog authorizer MUST revalidate the exact confirmed
original publication at admission and EVERY physical write. A changed, missing or
ambiguous parent blocks that write. The recovery's own authorization-control
visibility is honestly suppressed by the compact presentation, referencing the
original publication; it MUST NOT fabricate a new Telegram acknowledgment. The
plain JSON presentation, which displays technical controls, is unsupported for
this no-duplicate-speech recovery profile.

Durable intake and semantic receipts retain the ORIGINAL message identity and
hash. Existing committed intake, deduplication, first-observation times, receipt
obligations and deadlines MUST NOT be renewed. An actual new intake may produce
its ordinary signed receiving receipt. Readonly delivery exposes the original
expired carrier separately from the bounded recovery and its transport outcome;
only genuine signed receiving evidence improves semantic delivery.

After retaining recovery native obligations, rollback MUST keep a reader supporting
this carrier and historical catalog. Do not restore a validator that cannot read
the new history. Existing supported disable controls remain available.
