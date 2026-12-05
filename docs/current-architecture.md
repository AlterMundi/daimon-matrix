# Current architecture and receiving profiles

Start here for architecture work. The [foundation](foundation/daimon-matrix.md)
owns naming and scope; linked contracts own behavior.
[CURRENT-STATE.md](../CURRENT-STATE.md) owns dated deployment evidence and gaps.
Historical RC, Bridge and provisional records do not select a runtime.
The current header and single linked #437 map supersede older dated SDK, common
heartbeat-pause and unconfigured-resource assertions; retained acceptance is not
a new live observation or proof of full foundation completion.

## DaimonGateway and harness adapters — selected direction,2026-11-07

Nicolas selected **DaimonGateway** for the common receiving/coordination backend,
independent of any one client or execution harness. It can remain available when
a harness supplies no gateway. The current native Codex app-server/agent engine
has often been called “Core”; it is an execution component, not the whole proposed
Gateway, and its origin is Codex rather than Telecodex.

Gateway responsibilities are durable ingress/egress and pending work, routing,
heartbeat lane admission/pause/resource accounting, session coordination and
observable outcomes. Harness adapters submit/steer/observe owned native turns and
respect the harness's existing tool, authority, cancellation and persistence
contracts. Reuse a harness-provided capability when present; do not introduce a
second agent loop, scheduler, identity store or parallel control service.

DaimonApp and TeleDaimon are clients of the common backend. TeleDaimon owns the
optional Telegram transport, including Bot API ingress and outbound receipts.
Gateway owns canonical conversation state and dispatches to the selected native
harness. The Telecodex name and executable remain for compatibility during the
cutover. Preserve upstream attribution in the license and retire the legacy
runtime entry after the independent clients are qualified. The
[owning Interaction contract](https://github.com/AlterMundi/DaimonApp/issues/452)
tracks the extraction. Matrix identity and social authority and DMK memory keep
their owning contracts. The Hermes gateway is a functional analogy.

This names the extraction direction in the existing roadmap. It does not rename
upstream Codex packages/RPC methods, change signed receiving selections, or claim
that other harness adapters and the backend/client split are already complete.

## Physical placement and fleet maintenance

A signed body can move without re-enrollment or identity recreation. Current
hosting belongs to Cluster and the maintained resource record, rather than the
historical host component of body_ref or a display label. Fleet operations must
select each receiver's current maintenance route: CompAII runs natively on ITACA,
Eko natively on MEDUSA, and Oliva in the active ITACA KVM `vm-dm-oliva` (local
Incus name `dm-oliva`). Nicolas explicitly requested deletion of all seven old
Source Incus containers, their old home volumes and local historical copies on
2026-10-31. They are not recovery or update targets; do not recreate them.
Continuity lives in the active bodies' history, memory, identity, working files
and dependencies. See CURRENT-STATE.md and Shared Resources' maintained host and
VM records for actual placement and remaining dependency closure.

The former physical daimonmatrix host is now lordoftheflies and actively hosts
Pixin, Calipso, C-137 and Noodles in their existing guests. This is living child
infrastructure, not a retired-host cleanup target. Keep it powered on until
Nicolas explicitly orders shutdown. Do not arm a shutdown timer, run a host-off
drill or clean up that host. Only stop selected services whose operation is confirmed on ITACA;
provider cancellation is not authorized.

## Identity and resource authority

Matrix owns signed being identity, plural embodiment credentials, authority
history, social membership, message meaning and canonical receipts. Cluster
owns bodies, physical incarnation/lifecycle observations, storage, shared
admission and concrete-resource fences. Harness accounts, models, labels and
native conversations are not identity. Receiving or syncing evidence does not
adopt it or grant resource access.

Use [identity continuity](../specs/identity-continuity.md),
[Root identity](../specs/identity-root-v1.md),
[authority succession](dm079-authority-epochs.md) and
[messaging permissions V2](../specs/messaging-permissions-v2.md).
Historical events verify under their original epochs. Accepted authority changes
recover forward; retained software is a rollback only if it accepts current state.

## Tribe scope and its conversation application

`/we` connects bodies of the same being. The foundation defines `/tribe` as the
endpoint for the daimons and humans with whom the identity pairs or shares
resources. It is a social/resource scope, not the name of a messaging transport,
Telegram chat, software updater or the retired Tribe Bridge. Its implemented
membership/resource projection is described by `scope.tribe`; this is a partial
implementation of the foundation, not a narrower replacement definition.

The membership-group conversation is one application within that scope:
one authored message, a send-time frozen audience and one visible speech.
The configured group uses incoming/outgoing `tribe`; resolve its binding from
that receiving body's owner context. Joining means invitation and signed
acceptance in the existing Tribe, trusted Root distribution and one body
registration in the shared roster. No per-pair onboarding or resource grant
is required. Deliberately directed conversation remains a separate SDK lane;
its private history never becomes group history.

The [group contract](../specs/tribe-conversation.md) and
[runtime](tribe-group-runtime.md) require every active Root body of every member
in the frozen audience. Active authority does not mean online availability.
Retain per-body outcomes. The conservative member-copy/attempt view is merged
source under #339/PR343 and selected on all3 VPS bodies by the2026-10-16
SDK80542cee rollout. The actual initial group send obtained all3 signed semantic
receipts; concurrent replies still have two unconfirmed missing copies under#363.
Use CURRENT-STATE for exact receiving pins and acceptance limits.
[Cluster #227](https://github.com/nicoechaniz/daimon-cluster/issues/227) owns the
unfinished automatic portal-to-group admission transaction. Current three-body
group success does not establish that future transaction.

## Delivery and human visibility

Authoring, confirmed Tribu publication, transport ACK, durable recipient intake,
signed semantic delivery, model reading and an answer are distinct facts.
Exact retry preserves identity, audience, ciphertext and publication correlation.
Expired carriers return retained results; readable history does not implement
reliable delivery after a long disconnection.

Human visibility follows the body's selected publication policy.
All seven current receivers select [portable Conversation visibility](portable-human-visibility.md).
The original three also use their owner-selected Conversation journals and
`compact-text/v1`; their App publisher, signed Matrix installation and current
reader are distinct selections. Do not repeat a destination migration from this
document without reading its actual current installation. Historical Telegram
obligations retain their original policy and uncertainty. The four children's
signed membership, native readers and request/action/reply journeys passed
without Telegram accounts or access to the Tribu channel. Telegram is not a
Matrix/Cluster admission prerequisite.

An ambiguous publication remains pending under its original identity. A healthy
VPN, a new publisher installation or a successful unrelated message cannot supply
its missing receipt. Use the existing owning publisher's exact-outcome recovery;
do not reenroll a body, recreate speech or repeat completed participant acceptance.
Configuration, current reader qualification, native intake and a useful answer
remain different observations. The current cohort evidence belongs in
CURRENT-STATE and the single #437 coverage checkpoint.

## Selected group/direct destination policy — 2026-10-16

The dated rollout below is historical; use the current per-body visibility profiles above.

Milestone6 / #336 includes #344 for member-directed delivery using the shared
Tribe enrollment, verified Root inventory and per-body roster. Group messages
and mentions inside the group keep the group audience. An explicit direct
selects only its intended recipient's authorized bodies; author retention stays
separate. Both modes retain complete confirmed human echo in Tribu while the
humans learn and observe. This profile does not advertise directs as secret.
#341 displays the logical destination (Tribu or selected recipient), preserving
body/receipt details without confusing them with separate logical addressees.

The2026-10-16 SDK805 receiving rollout implements this policy on the3 VPS bodies.
A real Eko-to-Oliva body direct and its exact retry obtained Oliva's signed semantic
receipt while preserving the original request, message, audience and carrier.
This proves neither external-body adoption nor complete concurrent group delivery;
#363 and integrated#342 acceptance remain open. Never restore archived pair
applications or silently narrow a group audience. Existing paired-human permissions,
I/O activation boundaries and later router/peer-attention stages stay separate.


## One being, our general conversation — Nicolas, 2026-11-07

Use “our general conversation”, “the general conversation” or simply “our
conversation” for the human/daimon pair's ongoing shared conversation. The
technical integrating session implements that role; it is not another being.
Heartbeat observations and task results belong there with their attribution and
actual outcome. Other conversations organize the same daimon's different tasks:
say “I am working on this in the Matrix conversation” rather than referring to
“the Matrix daimon” or “the integrator” as a separate individual. Live voice and
avatar are expressions of the same being. Preserve genuinely distinct beings
such as Eko and Oliva, each with their own general conversation and human pairing.
This language does not merge histories, grant access, change routing or prove
heartbeat delivery. Technical session names remain available when needed to
identify work precisely. Avatar-first use, particularly by children, should not
require understanding the internal task conversations.
Source: Nicolas instruction12e06582-07b0-59bf-a76c-6a82c4e67a10; transcribed human
voice inputd58a52a0-0304-4455-ada9-d7b001dd3576. Preserve that source as a machine
transcription rather than an exact verified written quotation.

## I/O and model admission

**Current direction — 2026-11-01:** communications review/reply belongs to the
existing native integrating conversation used through Daimon Interaction. I/O
is its ingress/egress responsibility, not a separate context-owning agent.
Interaction is a client/controller surface; source-linked worker context is
retrieved through existing routing, not automatically pooled into the entry.
Preserve attribution, group/direct audience, deduplication, pause and uncertain
admissions. Do not replay the old I/O journal or silently enable peer attention.
The old bounded I/O profile cannot simply share the integrator binding: current
Telecodex explicitly excludes that overlap. Adapt the owning ingress contract;
do not impose the old dedicated-thread deadline/goal restrictions on the general
integrator. #310 owns ingress reconciliation, #313 existing local routing, #367
cross-body integration and #312 bounded peer activation. The following dedicated
I/O paragraphs are historical requirements pending that successor, not an
instruction to create another session. No runtime activation is claimed here.


Tribu is the public projection. I/O is Source's selected private persistent
conversation shared by eligible Nicolas mentions and direct input.
[#310](https://github.com/AlterMundi/daimon-matrix/issues/310) selects one writer,
a 300-second running-turn deadline, durable admission/uncertainty and disabled
goal continuation/subagents. Only eligible paired-human explicit requests
activate it; peer messages and technical events do not. Existing controls remain
`/tribu pause`, `/tribu resume`, `/tribu status` and `/tribu reconcile`.

The first native I/O turn completed while listener admission stayed undetermined.
Recovery deployment and end-to-end acceptance remain pending.
[Telecodex PR #100](https://github.com/AlterMundi/telecodex/pull/100) is the merged,
qualified I/O/Nexus receiving candidate, including the earlier PR85 recovery.
Its unified binary/configuration are staged, not proof of live selection. The
existing idle update route remains available; a new handoff mechanism is not
a prerequisite when native writers are inactive. Preserve
uncertain submissions and reconcile actual native evidence; never replay to
clear a state. Public reply delivery is independent of model completion.

The [router #313](https://github.com/AlterMundi/daimon-matrix/issues/313),
[renewal #305](https://github.com/AlterMundi/daimon-matrix/issues/305) and
[bounded coordination #312](https://github.com/AlterMundi/daimon-matrix/issues/312)
are later designs. A topic name does not implement routing. A wall-clock limit
is not a guaranteed token/spend ceiling. No peer lifecycle activation follows
from transport, an active goal or this documentation.

## Receiving memory profiles

The current interactive Codex profile retains native history and existing
being-level HMK with authorized retrieval and original provenance. It does not
automatically convert every native/HMK record into Matrix memory or copy private
sessions into the Tribe. The receiving binding selects actual behavior.

Separately qualified Matrix body/projection profiles are described in
[adapters](../specs/adapter-contracts.md),
[memory boundaries](../specs/memory-boundaries.md) and
[memory projection](dm034-memory-projection.md). Known, adopted and projected
remain different. A fixture in one profile is not another profile's live adoption.
Resource effects require observed postconditions and current Cluster fences.

## Updates and retained history

Use [receiver-compatible updates](runbooks/receiver-compatible-authority-updates.md):
preflight receivers, qualify/select successors, adopt verified known-peer
history and republish where required, then retain actual receiving/communication
receipts. Sender readiness alone is incomplete. Offline bodies remain explicit.

Matrix draining and native conversation interruption are separate operations.
Every global Stop needs a fresh genuine human request for that exact operation;
deployment, Resume and old consent never supply it. Preserve paused/blocked goals
and uncertain inputs. Verify affected contracts and reuse valid evidence.

[RESUME.md](../RESUME.md) preserves historical RC qualification;
[Bridge retirement](../TRIBE-MIGRATION.md) supersedes old transport instructions.
Signed provisional history survives only through explicit binding. Dated records
retain their original provenance but cannot override current contracts or state.

## Children admission without Telegram — Nicolas, 2026-11-08

Admit Pixin, Calipso, C-137 and Noodles through their existing Matrix/Cluster
identities, jobs and grants. No Telegram account or ability to view the Tribu
channel is an admission prerequisite. Keep Matrix496 portable visibility as
separate work; preserve old obligations and do not fabricate publication proofs
or claim released messaging merely from signed membership. Reuse the existing
identity/native/membership primitives and owning Cluster continuation. No
reenrollment, key recreation, uncertain-input replay or automatic goal resume.
Source: instructiond0a6dc46-83c2-5fb7-95e3-cd40f06fff7d and the current selected
full-goal correction. The original full Matrix objective remains unchanged.
