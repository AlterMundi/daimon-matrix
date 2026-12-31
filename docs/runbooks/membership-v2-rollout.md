# Membership v2 rollout (receiver-compatible)

Rollout plan for [tribe membership v2](../../specs/tribe-membership.md),
following [receiver-compatible authority updates](receiver-compatible-authority-updates.md).
It deploys nothing by itself. Concrete hosts, addresses and units stay in the
owner-held deployment records; this file names beings and roles only.

## What must exist first

1. Matrix release with `tribe_membership`, envelope v2, application v4 and
   `rebuild_tribe_application`, built per base family like the mailbox release,
   and qualified (messaging suites, `tests.test_mailbox`,
   `tests.test_mailbox_authority`, `tests.test_tribe_membership`,
   `tests.test_operator_messaging`).
2. Cluster release with `select_rebuilt_tribe_application` and the v3 selector,
   with its Matrix pin moved to the Matrix release above.
3. Nicolás's steward key, generated and kept outside every body's custody.
   Only its public key enters applications. With a passkey (specification
   §3.1) it is generated on his phone by the signing page's **Register my key**
   action; he sends back the public registration and the operator pins it:
   `python -m daimon_matrix.steward_passkey key --registration <file>
   --rp-id <host> --origin https://<host>` prints the descriptor for
   `membership.steward` and its `steward_kid`. Nobody generates or holds this
   key for him.
4. Signed once, identical for every host (the human signing step):
   - our tribe's policy, signed by Nicolás and co-signed by an active CompAII
     body;
   - one admission per current member being (every being with signed membership), each signed by Nicolás and co-signed by
     CompAII, pinning the being's current manifest hash and its home
     `being@host`.
   These go into every application's `membership` (`policies`, `records`).
   With a passkey this is one biometric touch for the whole set:
   - `python -m daimon_matrix.steward_passkey request --key <descriptor>
     --tribe-ref <tribe> --co-signer-being-ref <CompAII> --members <file>
     --issued-at-ms <now>` prepares the signing request (policy and one
     admission per member, `{being_ref, authority_manifest_hash, home,
     endpoint}` each); publish it from CompAII's Home with the paired-human
     audience;
   - Nicolás opens the signing page with `?pedido=<same-origin path of the
     request>`, reads the policy and the member addresses, signs, and sends
     back the assertion (public data);
   - `python -m daimon_matrix.steward_passkey attach --request <file>
     --assertion <file>` verifies it and prints the steward-signed records;
     CompAII adds its co-signature to each with
     `tribe_membership.co_sign(record, embodiment_id, signer)` under its
     body key, and the records are verified once more by composing an
     application offline before distribution.
   The signing page is static (`tools/steward_passkey_page/`), served from a
   path of CompAII's Home origin that allows WebAuthn; ordinary Home works are
   sandboxed and cannot run it.
   The co-signing CompAII body must be active in the CompAII authority every
   receiver already trusts (adopted per #595); otherwise its co-signature is
   refused and the rebuild fails closed on that host.

## Order of bodies

Mixed cohorts keep working: a rebuilt host still sends v1 envelopes for its
own tribe, which old receivers accept, and it accepts v1 from every member in
its seed records. So the order limits risk rather than enabling delivery.

1. **Canary**: one single-body being whose integrating conversation is lightly
   used. Rebuild, start, prove one scoped probe in each direction.
2. **CompAII's integrating body** (the founder's general conversation). From
   here on the admissions are also published by the founder host.
3. **Every other receiving body**, one at a time, adults' beings first and
   then the children's beings, following the owner-held inventory. A body
   that is offline stays explicitly pending.
4. **CompAII's other bodies** last: they keep receiving through the
   integrating conversation (delivery is to the being).
5. Only after every receiver is rebuilt: v2 envelopes (other tribes) and
   the first new admission through the founder pair.

## Per body (writer held, unit stopped)

1. Back up byte-exact with SHA256SUMS: `tribe/application/publication.json`,
   `tribe/selection.json`, `tribe/visibility/installation.json`, the mailbox,
   outbox and legacy group stores, and the native profile.
2. Install the code successor through the existing Cluster maintenance path.
3. `operator_messaging.rebuild_tribe_application(runtime, app_dir, membership,
   expected_application_sha256=<current v3 digest>, installation=<installation>)`.
4. Cluster `select_rebuilt_tribe_application(hosted, tribe_root,
   operation_id=<new uuid>, expected_selection_sha256=<current selector digest>)`.
5. Before starting, compose the selected views offline: the tribe channel is a
   `MailboxChannel` without legacy group, with archive and registry.
6. Start and verify: intake listening; `GET /dm-mailbox/v1/bindings` shows the
   binding, the authority and the membership records; the integrator's next
   inbox read succeeds with its cursor unchanged.

A retry of steps 3 and 4 with the same inputs recovers the same generation and
selector; never edit the stores by hand.

A rebuilt body starts with closed native visibility, exactly like a new
being: the v4 application sends only through its mailbox outbox and its echo
goes to the paired human's general conversation through the owner's journal.
Its host may still hand the application view the earlier published
`tribe/visibility/installation.json`; that installation is retired from the
serving path and is not read, and its files and history are kept, never
deleted. Install the code with the unit stopped and in this order (backup,
code successor, rebuild, select, offline compose, start): a combined code
update that restarts on the new code before the rebuild is refused at load
(`messaging_application_rebuild_required`).

## A new being (no v3 predecessor)

A being admitted after the rollout has no group application to rebuild. Its
tribe application is provisioned directly as v4 and served by its admitted
native daemon (writer held, unit stopped):

1. Build the v4 specification: `tribe`, `relationship_mode` of the runtime,
   `mailbox` (its `being@host`, listener, stores, echo, and a `routes` hint
   to at least one member host such as the founder's) and `membership`
   (`steward` public key, the tribe's `policies`, `store`) and `records`
   (§7 of the specification):
   - Always carry all the records a current host has adopted, as its
     `GET /dm-mailbox/v1/bindings` lists them under `membership`. Leave none
     out: admissions depend on the steward key changes, and a removal left out
     can be lost, since the new host may later accept from a peer the admission
     and not its removal.
   - A record whose signer retired is signed again over the same text (§2.2),
     if a current host does not publish it so already. For a co-signer body, an
     active one signs (`co_sign` over the record with only its steward
     signature; the steward signs nothing). For a steward key, see
     [Retiring a steward key](#retiring-a-steward-key).
   - Put the policies in `policies` and all the others in `records`.
   - If `prepare` still refuses, stop. Do not drop records until it passes.
2. Prior trust in the co-signer (§2.1 of the specification): when the policy
   names a co-signer this runtime does not already trust, put that being's
   published authority (`{document, history}` as its
   `GET /dm-mailbox/v1/bindings` lists it under `authorities`) in
   `membership.co_signers`. It is accepted only for the being a
   steward-signed policy names, through its self-certifying chain; without it
   the policy cannot be pinned (`messaging_mailbox_rejected`). Take the
   co-signer's present authority, with its retirements in `history`.
3. `operator_messaging prepare --spec <spec> --app-dir <tribe>/application`
   (no `--secret-dir`: v4 has no transport secret files), or
   `operator_messaging.prepare(runtime, app_dir, spec, secret_sources={})`.
   A specification with an `archive` is refused: only the rebuild makes one.
   `messaging_signature_inactive: <record id> (<signer>), ...` means that the
   body (`co_signer`) or the steward key (`steward`) that signed those records
   is not active for this host: no application was published. Have them signed
   again as in step 1 and prepare again. It does not report other defects, such
   as a missing steward key addition (`messaging_mailbox_rejected`), nor the
   records that peers will publish.
4. Cluster `select_new_tribe_application(hosted, tribe_root,
   operation_id=<new uuid>)` writes the v3 selector for it; start the unit.
   A host without a Cluster admitted unit serves it with Matrix's native
   `operator_messaging run --app-dir <tribe>/application`: a v4 application
   needs no visibility installation (closed native visibility; the mailbox
   echo goes to the owner's journal). Older applications still require one.
5. Verify as in step 6 above, plus the co-signer adoption receipt
   (`anchor: policy`) and, after the first refresh, the adopted admissions
   (`anchor: admission` on the founder side for the new being's authority).

## Changing the home or endpoint of a member

An admission is never edited: the change is a removal and a new admission. Have
both signed in the same request and give them to one current host together, so
that every host adopts them in one reading. Adopted apart, the being is not a
member between the two: a message that is retried then ends as
`recipient_removed`, and does not come back with the new admission.

## Retiring a steward key

Sign again what the key had signed, then retire it: a host that arrives later,
or that was off, does not accept a retired key (§2.2 and §3.2 of the
specification). A lost key, or one that someone else has, is retired at once and
the admissions are reviewed afterwards.

1. `python -m daimon_matrix.steward_passkey retire --key <descriptor of an active
   key> --retire <key to retire> --pinned <key in membership.steward>
   --publication <bindings of a current host of the co-signer> --tribe-ref
   <tribe> --issued-at-ms <now>` prepares one signing request with the
   retirement, the removals and the other key changes that key had signed. It
   first names what is pending already, and goes on: the retirement never waits.
   It names the admissions, which it does not include: add `--with-admissions`
   once the steward has looked at them. If they do not fit in one request it
   refuses, and `--key-only` signs the retirement alone; the removals then go to
   the steward as pending work at that moment.
2. Sign and `attach` as in step 4 of "What must exist first". An admission needs
   CompAII's co-signature again (`co_sign`); so does the addition of a key when
   that same key signs it. Removals and the retirement carry the steward's
   signature alone.
3. One current host adopts the resulting records, the way it adopts a new
   admission (`MembershipRegistry.adopt_all` on its membership store, writer held
   and unit stopped; there is no operator command for it). The others, also
   those that were off, take them when they read it.
4. `python -m daimon_matrix.steward_passkey check --pinned <key in
   membership.steward> --publication <its bindings, read again>` names each
   record that still has to be signed again and by whom (`co_signer`: an active
   CompAII body, with no act of the steward; `steward`: an active key), and ends
   with 0 when there is none. The publication must be of a host of the
   co-signer, which is the one that publishes the co-signer's authority.
5. Read `GET /dm-mailbox/v1/bindings` of every member host. A removal is in force
   on a host only when that host lists it. Until each one does, say that it is
   pending there and name the host: a host that was off may keep a removed
   member, also when `check` ended with 0. What that host sends to
   the removed member fails while an endpoint it reads publishes the removal, and its
   `scope.tribe` says so in `peer_readings` (§4.1 of the specification).

## Receipts to retain (per body)

- rebuild result: generation, `application_sha256`, predecessor digest and the
  archive receipt (rows, first/last sequence, `history_sha256`, files);
- the archive's `SHA256SUMS` and the read-only archive directory itself;
- the Cluster selection result and its retained operation file;
- membership adoption receipts (`membership_adoption`: policy and seed
  admissions) and authority adoption receipts (`authority_adoption`);
- the bindings readback after start;
- for the scoped probe Nicolás authorizes: the sender's `entregado` receipt,
  the echo in the paired human's general conversation and the integrator's
  `tomado`.

The cohort is current only when every required receiver has these; an offline
or failed body is recorded as pending, never healthy.

## Rollback (per body)

Stop the unit, reinstall the previous code generation, restore the backed-up
`publication.json`, `selection.json` and `installation.json` byte-exact
(check SHA256SUMS) and start. The v3 generation is retained as the rebuilt
generation's predecessor; the archive, membership store and mailbox stores
stay on disk, so mail received under v4 is still read from the mailbox and
nothing is resent. Do not roll back a body after v2 envelopes are in use:
older code refuses them and they wait in the sender's outbox instead.

## Additional steward devices and recovery

The steward may register more keys (specification §3.2). From a device that
already signs, the signing page prepares a `dm.tribe.steward-credential/v1`
addition; from a new device with no registered one, the recovery page
(`recuperar.html`, served next to the signing page with its API behind the same
origin) mails a single-use link to the owner-configured address, registers the
device, holds it 24 hours with notices and a cancel link, and accepts an
immediate approval from a registered passkey. The service
(`python -m daimon_matrix.steward_recovery --config <owner file> serve`) keeps
its state, receipts and `credentials.json` (the active keys and their records)
in an owner-only directory. Records marked `needs_co_signature` are co-signed
by CompAII under its body key (`tribe_membership.co_sign`) before they join
`membership.records` or a host's publication. `approve-joint --pending <id>`
activates a held key at once when Nicolás asks CompAII explicitly (§3.3).

## Not decided here

Who signs a member's voluntary leave, whether the admitted being must also
sign an acceptance, and expulsion beyond Nicolás's removal remain open
(specification §8).


## After the rollout: legacy removal plan (prepared 2026-12-06, not executed)

Nothing below runs until every member body runs the v4 tribe application and a
soak period has passed with no v3 load. Each step is an ordinary PR with tests;
history stays readable and nothing is deleted from body state.

Observed before planning (read-only, one host, private record kept with the
operations notes): the sealed `/we` lane (`we.converse`) authored its last
messages and receipts on 2026-11-28, with none after the mailbox cutover of
2026-12-02; the passive human Tribu ingress process is still running on that
host, but its last recorded human event is from 2026-10-31. Other hosts must be
checked the same way before their step.

1. **Gate.** Confirm on every body: v4 application loaded, no
   `messaging_application_rebuild_required`, mailbox echo health `healthy`.
2. **Dual-stack branches in `mailbox.py`.** Remove `sync_legacy`,
   `legacy_targets`, the legacy legs of `MailboxChannel.send` and the snapshot
   fallback of `LaneDirectory.is_member`; `tribe_group()` returns nothing for a
   mailbox channel. v3 composition stays only behind the rebuild and archive
   readers.
3. **`/tribe` scope.** The DM-082 snapshot path of `ScopeResolver` serves
   history and hosts without a registry only; once none remain, `/tribe` reads
   the registry alone.
4. **Telegram Tribu projection.** Move `telegram_mirror` and the Tribu parts of
   `mandatory_echo` to a legacy module kept for verifying historical posts.
   Before touching `human_tribu`, stop its process with a byte-exact backup of
   its state, only after confirming on each host that no human mention arrived
   since 2026-10-31 and that no receiving selection still names it.
5. **`/we` unification** (with membership v2 §6.1: one address per being per
   host, encargos between topics, harness never an address). Retire
   `we.converse` as a live lane, keeping its ledger events readable; carry
   being-to-being-body handoffs through the mailbox `we` scope and
   `messaging_route`, adding the addressee topic and a per-recipient receipt to
   the `we` envelope first. Remove harness/body routing: label resolution for
   `/we` addressees, the embodiment local-handoff target, the `body`
   destination of direct sends and body-label Tribu mentions.
6. **One `/we` sync family.** Keep `we.*`; make `scope.we.diff` and
   `scope.we.sync-plan` views of it; remove `ScopeFanout` or give it a caller;
   move `local_we.py` under conformance.
