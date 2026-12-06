# Mailbox cutover (daimon@host)

Moves one host's tribe receiving runtime to its `daimon@host` mailbox
(daimon-matrix #585/#588). The group application gains a `mailbox` block; the
tribe channel is then served by `MailboxChannel`, which keeps the replaced
reader-gated group for its old intake, egress, receiving controller and
authority views until every peer has a mailbox (migration dual-stack).

First done on 2026-12-02 for one being's general-conversation body.

## Addresses (2026-12-02)

Seven beings have mailbox homes, each addressed as `being@host`; the concrete
address list stays in the owner-held deployment records, not this public file.
Intake is `/dm-mailbox/v1/intake`; peers resolve addresses through
`GET /dm-mailbox/v1/bindings`. Members without a mailbox home are still reached
through the membership group channel `tribe`. **2026-12-05:** Emma now also has
a mailbox home serving its binding, so no current member is known to depend on
the group channel alone.

**2026-12-06 (Nicolás):** one address per being per host. `being@host` names
that being's integrating conversation on that host, harness-independent; the
body that serves it signs the binding, and a sibling mailbox is only an address
the being signed for itself ([membership v2 §6.1](../../specs/tribe-membership.md)).

**2026-12-03:** superseded by the v4 rebuild
(`operator_messaging.rebuild_tribe_application`, [membership v2](../../specs/tribe-membership.md)):
once the rebuild release is installed a v3 application with a mailbox block is
refused at load (`messaging_application_rebuild_required`) until rebuilt. The
steps below remain the record of the 2026-12-02 cutover.

## Leaves untouched

Identities, keys, credentials, membership, authorship, stored history, the
old intake, Gateway's reader cursor and its `messaging.inbox` contract.

## Before

1. Release = the deployed daimon-matrix commit plus the mailbox commits
   (do not jump to an unqualified main). Build the SDK with daimon-cluster
   `tools.build_onboarding_sdk`, stage it root-owned, build the code
   successor with `onboarding_code_successor.build` (current selection as
   `current`), prepare it with `rebirth_native.prepare_profile_sdk`.
2. Qualify: messaging suites and `tests/test_mailbox.py`; cluster tests with
   the release source on a strict-mode copy (umask 022) compared with a
   baseline run of the deployed source.
3. Choose one consumer per `daimon@host` (one runtime per address).
4. Back up `tribe/application/publication.json`, `tribe/selection.json`,
   `tribe/visibility/installation.json` and the native profile byte-exact
   with SHA256SUMS. Announce the window to the paired human.

## Code switch

Use cluster `onboarding_managed --spec <native-profile maintenance spec>`
(`--check-only` first). If the running runtime cannot be observed, stop the
unit, verify `Source.views()` with the candidate code offline, then select
the profile with `python -m clusterctl.rebirth_native --profile-selection`
and start the unit.

## Mailbox block

With the unit stopped and the runtime writer held:

1. Read `sequence_floor` from `records.sqlite`
   (`SELECT seq FROM sqlite_sequence WHERE name='tribe_records'`).
2. Mailbox block: `address`, `listen` (the host's overlay address and a free
   port), stores, `bindings`, `homes`, `routes`, `sequence_floor` and
   `echo` (socket, surface and audience of the paired human's general
   (integrating) conversation in DaimonGateway; since 2026-12-02 the echo goes
   only there, no longer to Telegram Tribu).
3. `operator_messaging.configure_group_mailbox(...)` with the expected
   application digest and the visibility installation, then cluster
   `onboarding_peer.republish_group_selection(...)` with a new operation id.
4. Before starting: compose `Source.views()` with the selected code; the
   tribe view must have a mailbox and a receiving context.
5. Start. Evidence: unit active; intake listening; `GET
   /dm-mailbox/v1/bindings` returns the host's signed binding; Gateway's next
   messaging check succeeds with its cursor unchanged; cluster
   `--owner-status` observes the tribe reader gate.

## Peer authority adoption

When a sender's signed manifest advances (for example, new sibling bodies),
every receiver must adopt it or it refuses that sender's mail
(`intake_failure_unknown`, observed 2026-12-01/02). Adopt with
`operator_messaging adopt-peer` plus `republish` for a direct peer, or cluster
`onboarding_peer` republish with `peer_history` for a group-only peer. Then
re-select the reader gates (owner `runtime.reader-selection` revoke and select,
reusing the gate's `operation_id`); an unselected gate blocks sends with
`tribe_reader_unconfirmed`. See
[receiver-compatible authority updates](receiver-compatible-authority-updates.md).

## Rollback

Stop the unit, restore the backed-up files byte-exact (check SHA256SUMS),
start. The mailbox stores stay on disk; mail received meanwhile is read from
them, never resent.

## Alerts

daimon-alerts `attention_heartbeat` (Gateway attention stopped or stale) and
`mailbox_backlog` (delivered, not taken within five minutes), added with the
monitor's `--extend-to` operation. The mailbox store also carries the durable
echo jobs: an echo `failed` in the last day or `pending` for more than 15
minutes is the closed state `dm.monitor.mailbox-echo/v1`
(`Mailbox.echo_health`); the monitor reads it from the same read-only store.
Never resend a message because its echo failed.
