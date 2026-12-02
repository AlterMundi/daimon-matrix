# Mailbox cutover (daimon@host)

Moves one host's tribe receiving runtime to its `daimon@host` mailbox
(daimon-matrix #585/#588). The group application gains a `mailbox` block; the
tribe channel is then served by `MailboxChannel`, which keeps the replaced
reader-gated group for its old intake, egress, receiving controller and
authority views until every peer has a mailbox (migration dual-stack).

First done on 2026-12-02 for one being's general-conversation body.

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
   `echo` (socket, surface and audience from the tribe visibility
   installation, so the echo keeps today's destination).
3. `operator_messaging.configure_group_mailbox(...)` with the expected
   application digest and the visibility installation, then cluster
   `onboarding_peer.republish_group_selection(...)` with a new operation id.
4. Before starting: compose `Source.views()` with the selected code; the
   tribe view must have a mailbox and a receiving context.
5. Start. Evidence: unit active; intake listening; `GET
   /dm-mailbox/v1/bindings` returns the host's signed binding; Gateway's next
   messaging check succeeds with its cursor unchanged; cluster
   `--owner-status` observes the tribe reader gate.

## Rollback

Stop the unit, restore the backed-up files byte-exact (check SHA256SUMS),
start. The mailbox stores stay on disk; mail received meanwhile is read from
them, never resent.

## Alerts

daimon-alerts `attention_heartbeat` (Gateway attention stopped or stale) and
`mailbox_backlog` (delivered, not taken within five minutes), added with the
monitor's `--extend-to` operation.
